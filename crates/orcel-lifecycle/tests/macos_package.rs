//! The macOS development tarball as an installable release, on the hosted
//! macOS runner (MACOS_M0_READINESS.md, activation checklist item 4, and the
//! macOS M1 activation, SG-000136). CI builds the tarball with
//! `distribution/macos/package-dev.sh` and names it in
//! `ORCEL_MACOS_PACKAGE_TARBALL`; this test unpacks it and drives the
//! per-user install from that folder through the real `orcel` binaries of
//! the tarball and of the install, each run with only `HOME` and `PATH`:
//!
//! - `host_platform()` is the macOS per-user install;
//! - the folder verifies as a release (the manifest the Windows release
//!   has, with this OS's names); `orcel install` installs it, writes and
//!   loads the launchd agent for its `orceld`, and the installed `orcel
//!   self-check` verifies it;
//! - `orcel mcp stdio` through the installed `bin/orcel` answers
//!   `initialize`, `tools/list` and a `system_status` call from the installed
//!   `orceld`, with no Full User runtime session, since `MacosPlatform` opens
//!   none until the macOS activation spec (the MAC-M2-01 lease is in the
//!   library, inert); a Full User tool (`fc_fs_write`) refuses with its typed error
//!   (`AUTHORITY_UNAVAILABLE`), audited, and writes nothing;
//! - `orcel doctor`'s install checks pass;
//! - `orcel update` refuses a build whose `orceld` does not match its
//!   manifest; to a build whose own `orcel self-check` fails, it fails
//!   closed, restores the first version and points the agent back at it;
//!   then it updates to a second build (its self-check runs the new
//!   `orcel` with the caller's `HOME`) and rewrites the agent for it;
//!   `orcel rollback` goes back to the first;
//! - `orcel uninstall` unloads and removes the agent and the payload and
//!   keeps the data; `--purge-data` is refused without `--yes`, and with it
//!   removes the data; the root folder and `lifecycle.lock` stay.
//!
//! The agent is loaded under its real label (`ai.orcel.orceld`) in the
//! runner user's `gui/<uid>` domain, so this test runs only where CI asks
//! for it (the tarball variable) and alone. Each step prints a
//! `MAC-PKG-EVIDENCE` line after its assertions, and CI requires each line.
//! With `ORCEL_REQUIRE_MACOS_PACKAGE=1` (CI), a missing tarball or Node.js
//! fails instead of skipping. Real Mac hardware: UNVERIFIED.
#![cfg(target_os = "macos")]

use orcel_lifecycle::config::{Config, WorkspaceEntry};
use orcel_lifecycle::install::Installer;
use orcel_lifecycle::launchd;
use orcel_lifecycle::layout::Layout;
use orcel_lifecycle::manifest::{self, sha256_bytes, Manifest, MANIFEST_FILE, REQUIRED_FILES};
use orcel_lifecycle::platform::find_node_on_path;
use orcel_lifecycle::unix_install::MacosPlatform;
use orcel_lifecycle::update::{self, UpdateState};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Besides `REQUIRED_FILES`: the helper and its pin beside `orceld`, the
/// launcher for running the folder without an install, and the documents.
const ALSO_SHIPPED: &[&str] = &[
    "orcel-contain",
    "orcel-contain.sha256",
    "bin/orcel-mcp",
    "THIRD_PARTY_NOTICES.txt",
    "README.md",
];
const EXECUTABLES: &[&str] = &[
    "orcel",
    "orcel-mcp-host",
    "orceld",
    "orcel-contain",
    "bin/orcel-mcp",
];
/// Longer than macOS's own 120 s approval prompt, as in
/// scripts/dev-build-mcp-check.py; no call here asks for one.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(180);

fn required() -> bool {
    std::env::var_os("ORCEL_REQUIRE_MACOS_PACKAGE").is_some()
}

fn unique(label: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "orcel-mac-pkg-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).unwrap().mode() & 0o777
}

/// Unpacks the tarball as the README says, and returns its one top folder.
fn unpack(tarball: &Path) -> PathBuf {
    let dir = unique("unpacked");
    let status = Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(tarball)
        .arg("-C")
        .arg(&dir)
        .status()
        .expect("run tar");
    assert!(status.success(), "tar -xzf {}", tarball.display());
    let entries: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "one top folder: {entries:?}");
    entries[0].clone()
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            // Keeps the mode, so the binaries stay executable.
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A second build of the same payload under the next patch version, as the
/// Windows release qualification derives one (`derived_release`).
fn second_build(release: &Path, version: &str) -> PathBuf {
    let dir = unique("second").join("release");
    copy_tree(release, &dir);
    let path = dir.join(MANIFEST_FILE);
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest.version = version.to_owned();
    fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    dir
}

/// A second build whose `orcel` is a script that exits 1, listed in its
/// manifest with its own size and hash: the build verifies and installs,
/// but its own `orcel self-check` fails.
fn failing_self_check_build(release: &Path, version: &str) -> PathBuf {
    let dir = second_build(release, version);
    let script = b"#!/bin/sh\nexit 1\n";
    fs::write(dir.join("orcel"), script).unwrap();
    fs::set_permissions(dir.join("orcel"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.join(MANIFEST_FILE);
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let entry = manifest
        .files
        .iter_mut()
        .find(|file| file.path == "orcel")
        .expect("the manifest lists orcel");
    entry.size = script.len() as u64;
    entry.sha256 = sha256_bytes(script);
    fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    dir
}

fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).unwrap().ino()
}

fn next_patch(version: &str) -> String {
    let core = version.split('-').next().unwrap();
    let parts: Vec<u64> = core.split('.').map(|part| part.parse().unwrap()).collect();
    assert_eq!(parts.len(), 3, "{version}");
    format!("{}.{}.{}", parts[0], parts[1], parts[2] + 1)
}

/// The JSON an `orcel ... --json` command printed.
fn json_of(text: &str) -> Value {
    serde_json::from_str(text.trim()).unwrap_or_else(|error| panic!("{error}: {text}"))
}

/// Runs an `orcel` with only `HOME` and `PATH`, and returns
/// whether it succeeded, its standard output and its standard error.
fn orcel(cli: &Path, home: &Path, args: &[&str]) -> (bool, String, String) {
    let output = Command::new(cli)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .expect("run orcel");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The installed version `orcel self-check --json` verifies, through the
/// installed `bin/orcel`.
fn self_check(cli: &Path, home: &Path) -> String {
    let (ok, stdout, stderr) = orcel(cli, home, &["self-check", "--json"]);
    assert!(ok, "{stdout}{stderr}");
    let answer = json_of(&stdout);
    assert_eq!(answer["ok"], json!(true), "{answer}");
    answer["active"]
        .as_str()
        .expect("the active version")
        .to_owned()
}

fn agent_loaded() -> bool {
    let uid = orcel_platform::session::effective_uid().unwrap();
    Command::new("/bin/launchctl")
        .args(["print", &format!("gui/{uid}/{}", launchd::LABEL)])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Unloads `ai.orcel.orceld` when dropped, so a test that fails half-way
/// leaves no agent loaded for the next run (errors are ignored: on success
/// the uninstall has unloaded it already).
struct AgentGuard;

impl Drop for AgentGuard {
    fn drop(&mut self) {
        if let Some(uid) = orcel_platform::session::effective_uid() {
            let _ = std::process::Command::new("/bin/launchctl")
                .args([
                    "bootout",
                    &format!("gui/{uid}/{}", orcel_lifecycle::launchd::LABEL),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

/// The agent serves: a `system.status` request through its socket (in the
/// per-user runtime directory) is answered by an `orceld` on macOS, and,
/// while that connection is still open, the process that answered (the
/// answer's `result.pid`) runs the executable at `orceld`, the expected
/// version's.
fn agent_answers_from(orceld: &Path) {
    let runtime = orcel_platform::paths::macos_per_user_runtime_dir()
        .expect("the per-user runtime directory");
    let socket = launchd::socket_path(&runtime);
    let stream = std::os::unix::net::UnixStream::connect(&socket).expect("connect to the agent");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let request = json!({
        "version": 1,
        "request_id": "mac-pkg-agent",
        "client_session_id": "mac-pkg-agent",
        "workspace_id": "ci",
        "capability": "system.status",
        "operation": "get",
        "target": null,
        "arguments": {},
    });
    let mut line = request.to_string();
    line.push('\n');
    (&stream).write_all(line.as_bytes()).unwrap();
    let mut answer = String::new();
    BufReader::new(&stream).read_line(&mut answer).unwrap();
    let response: Value =
        serde_json::from_str(&answer).unwrap_or_else(|error| panic!("{error}: {answer:?}"));
    assert_eq!(response["ok"], json!(true), "{response}");
    assert_eq!(response["result"]["os"], json!("macos"), "{response}");
    // The connection is still open, so the orceld that answered still runs.
    // The socket's peer pid (`LOCAL_PEERPID`) is not used: launchd makes the
    // listening socket for the agent (`Sockets` in the plist), and the peer
    // credentials of a connection come from whoever listened.
    let pid = response["result"]["pid"]
        .as_u64()
        .and_then(|pid| libc::c_int::try_from(pid).ok())
        .filter(|pid| *pid > 0)
        .unwrap_or_else(|| panic!("the answer names its pid: {response}"));
    let running = executable_of(pid)
        .unwrap_or_else(|| panic!("the orceld that answered (pid {pid}) is not running"));
    let expected =
        fs::canonicalize(orceld).unwrap_or_else(|error| panic!("{}: {error}", orceld.display()));
    let running = fs::canonicalize(&running).unwrap_or(running);
    assert_eq!(
        running, expected,
        "the orceld that answered (pid {pid}) is not the expected version's"
    );
    drop(stream);
}

/// The executable a running process was started from (`proc_pidpath`), or
/// `None` when there is no such process.
fn executable_of(pid: libc::c_int) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buffer` is writable for the length passed, and the call writes
    // at most that many bytes.
    let length = unsafe {
        libc::proc_pidpath(
            pid,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
            buffer.len() as u32,
        )
    };
    let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(
        &buffer[..length],
    )))
}

/// The `orceld` the agent's plist starts.
fn agent_orceld(plist: &Path) -> String {
    let text = fs::read_to_string(plist).expect("the agent's plist");
    let marker = "/versions/";
    let start = text
        .find(marker)
        .expect("the plist names a version's orceld");
    let rest = &text[start + marker.len()..];
    let end = rest.find("/orceld").expect("the version's orceld");
    rest[..end].to_owned()
}

/// One stdio MCP session, line by line, as a local client speaks it.
struct Session {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    lines: mpsc::Receiver<std::io::Result<String>>,
    next_id: u64,
}

impl Session {
    /// `orcel mcp stdio`, through the installed `bin/orcel`, with only
    /// `HOME` and `PATH`.
    fn start(cli: &Path, home: &Path) -> Self {
        let mut child = Command::new(cli)
            .args(["mcp", "stdio"])
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start orcel mcp stdio");
        let stdout = child.stdout.take().unwrap();
        let stdin = child.stdin.take();
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            next_id: 0,
        }
    }

    fn send(&mut self, message: Value) {
        let mut line = message.to_string();
        line.push('\n');
        let stdin = self.stdin.as_mut().expect("the session is open");
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .expect("the server answers in time")
                .expect("read the server's output");
            let message: Value = serde_json::from_str(&line).expect("one JSON message per line");
            if message["id"] == json!(id) {
                assert!(message.get("error").is_none(), "{method}: {message}");
                return message["result"].clone();
            }
        }
    }

    /// Ends the input and waits for the server to exit; returns its code.
    fn close(mut self) -> Option<i32> {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn check_status(doctor: &Value, name: &str) -> Option<String> {
    doctor["checks"]
        .as_array()?
        .iter()
        .find(|check| check["name"] == json!(name))
        .and_then(|check| check["status"].as_str())
        .map(str::to_owned)
}

#[test]
fn the_dev_tarball_installs_serves_mcp_updates_rolls_back_and_uninstalls() {
    let Some(tarball) = std::env::var_os("ORCEL_MACOS_PACKAGE_TARBALL").map(PathBuf::from) else {
        assert!(
            !required(),
            "ORCEL_MACOS_PACKAGE_TARBALL must name the built tarball"
        );
        eprintln!("MAC-PKG skipped: no ORCEL_MACOS_PACKAGE_TARBALL");
        return;
    };
    let Some(node) = find_node_on_path() else {
        assert!(!required(), "Node.js is required on this runner");
        eprintln!("MAC-PKG skipped: no Node.js on PATH");
        return;
    };
    // The macOS M1 activation (SG-000136): host_platform() is the macOS
    // per-user install.
    let host = orcel_lifecycle::host_platform();
    host.check_lifecycle_supported()
        .expect("the per-user install is activated on macOS");
    assert_eq!(host.os(), orcel_lifecycle::per_os::Os::MacOs);
    println!("MAC-PKG-EVIDENCE host_platform activated=true os=macos");
    // This test loads the agent under its real label in this user's
    // gui/<uid> domain; an earlier run left none behind.
    assert!(
        !agent_loaded(),
        "an agent is already loaded before the test"
    );
    let _agent = AgentGuard;

    // The tarball and its folder.
    let name = tarball.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(
        name.starts_with("orcel-") && name.ends_with("-unsigned-dev.tar.gz"),
        "the name says unsigned-dev: {name}"
    );
    let release = unpack(&tarball);
    let verified =
        manifest::verify_release(&release).expect("the folder is an installable release");
    let version = verified.manifest.version.clone();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        release.file_name().unwrap().to_str().unwrap(),
        name.trim_end_matches(".tar.gz")
    );
    let listed: BTreeSet<&str> = verified
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    for path in REQUIRED_FILES.iter().chain(ALSO_SHIPPED) {
        assert!(listed.contains(path), "{path} is a manifest file");
    }
    assert!(
        !listed.iter().any(|path| path.ends_with(".exe")),
        "no Windows names: {listed:?}"
    );
    for path in EXECUTABLES {
        assert_ne!(mode(&release.join(path)) & 0o100, 0, "{path} is executable");
    }
    let helper = fs::read(release.join("orcel-contain")).unwrap();
    assert_eq!(
        fs::read_to_string(release.join("orcel-contain.sha256")).unwrap(),
        format!("{}\n", sha256_bytes(&helper)),
        "the pin names the helper beside orceld"
    );
    println!(
        "MAC-PKG-EVIDENCE tarball name={name} version={version} files={} required={} contain_pin=match no_exe=true",
        listed.len(),
        REQUIRED_FILES.len()
    );

    // A fresh HOME, and the Orcel root inside it, where XP-01 puts it. Every
    // `orcel` below runs with only this HOME and PATH.
    let home = unique("home");
    let root = home
        .join("Library")
        .join("Application Support")
        .join("Orcel");
    assert_eq!(
        orcel_platform::paths::state_root_from(&|name| match name {
            "HOME" => Some(home.clone().into_os_string()),
            _ => None,
        })
        .unwrap(),
        root
    );
    let workspace = home.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let layout = Layout::new(&root);
    Config {
        workspaces: vec![WorkspaceEntry {
            id: "ci".into(),
            root: workspace,
        }],
        ..Config::default()
    }
    .save(&layout)
    .unwrap();
    let plist = launchd::launch_agents_dir(&home).join(format!("{}.plist", launchd::LABEL));

    // `orcel install` from the unpacked folder, run from that folder.
    let release_cli = release.join("orcel");
    let (installed, stdout, stderr) = orcel(
        &release_cli,
        &home,
        &[
            "install",
            "--source",
            release.to_str().unwrap(),
            "--node",
            node.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(installed, "{stdout}{stderr}");
    let report = json_of(&stdout);
    assert_eq!(report["install"]["version"], json!(version), "{report}");
    assert_eq!(
        report["install"]["path_entry_added"],
        json!(false),
        "macOS PATH is never edited"
    );
    let version_dir = root.join("versions").join(&version);
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&version_dir.join("orceld")), 0o700);
    assert_eq!(mode(&version_dir.join("orcel-contain")), 0o700);
    let cli = root.join("bin").join("orcel");
    assert_eq!(mode(&cli), 0o700);
    // verify: the installed CLI verifies its own install, and the library
    // agrees.
    assert_eq!(self_check(&cli, &home), version);
    let platform = MacosPlatform::without_agent();
    let installer = Installer::new(layout.clone(), &platform);
    let state = installer.verify().expect("verify");
    assert_eq!(state.active.version, version);
    assert_eq!(state.manifest, verified.manifest);
    let (ran, text, _) = orcel(&cli, &home, &["version"]);
    assert!(
        ran && text.contains(&format!("installed: {version}")),
        "{text}"
    );
    // The agent is written and loaded, for this version's orceld.
    assert!(agent_loaded(), "the agent is loaded after install");
    assert_eq!(mode(&plist), 0o600);
    assert_eq!(agent_orceld(&plist), version);
    println!(
        "MAC-PKG-EVIDENCE install cli=orcel version={version} self_check=ok verified=true files={} root_mode=700 agent_loaded=true agent_version={version}",
        state.manifest.files.len()
    );

    // `orcel mcp stdio` through the installed `bin/orcel`. macOS has no Full
    // User runtime session (MAC-M2-01), so none is opened or recorded, and a
    // Full User tool refuses.
    let mut session = Session::start(&cli, &home);
    let initialized = session.request(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "orcel-macos-package-check", "version": "1"},
        }),
    );
    assert!(initialized["serverInfo"].is_object(), "{initialized}");
    session.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let session_recorded = orcel_lifecycle::full_control::session_record_path(&layout).exists();
    assert!(!session_recorded, "no runtime session is recorded");
    let tools: Vec<String> = session.request("tools/list", json!({}))["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
        .collect();
    for tool in ["system_status", "fs_read", "fc_fs_write"] {
        assert!(tools.iter().any(|name| name == tool), "{tool}: {tools:?}");
    }
    let called = session.request(
        "tools/call",
        json!({"name": "system_status", "arguments": {}}),
    );
    assert_ne!(called["isError"], json!(true), "{called}");
    let text = called["content"][0]["text"]
        .as_str()
        .expect("a text result");
    let status: Value = serde_json::from_str(text).expect("a JSON status");
    let os = status
        .get("os")
        .or_else(|| status["result"].get("os"))
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(os, json!("macos"), "orceld answered on macOS: {status}");
    // A Full User tool: a file write the lease would cover on Windows. The
    // tool's schema takes drive paths only (the Full Control worker is
    // Windows-only), so the probe names one; orceld refuses it before any
    // path is touched: no authority service and no lease exist on macOS.
    let refused = session.request(
        "tools/call",
        json!({
            "name": "fc_fs_write",
            "arguments": {"path": "C:\\orcel-macos-probe\\fc-probe.txt", "text": "x"},
        }),
    );
    assert_eq!(refused["isError"], json!(true), "{refused}");
    let refusal: Value = serde_json::from_str(
        refused["content"][0]["text"]
            .as_str()
            .expect("a text refusal"),
    )
    .expect("a JSON refusal");
    let fc_code = refusal["error"]["code"].as_str().unwrap_or("").to_owned();
    assert_eq!(fc_code, "AUTHORITY_UNAVAILABLE", "{refusal}");
    let exit = session.close();
    assert_eq!(exit, Some(0), "the session ends with its input");
    assert!(
        !orcel_lifecycle::full_control::session_record_path(&layout).exists(),
        "no runtime session is left"
    );
    // orceld itself refused it (the code is orceld's), and audited it.
    let audit = fs::read_to_string(root.join("audit.jsonl")).expect("orceld's audit log");
    let fc_lines: Vec<&str> = audit
        .lines()
        .filter(|line| line.contains("\"fc.fs\""))
        .collect();
    assert!(!fc_lines.is_empty(), "{audit}");
    assert!(
        !fc_lines.iter().any(|line| line.contains("\"SUCCESS\"")),
        "{audit}"
    );
    println!(
        "MAC-PKG-EVIDENCE mcp_stdio cli=installed_orcel initialize=ok tools={} system_status_os=macos exit=0",
        tools.len()
    );
    println!(
        "MAC-PKG-EVIDENCE mcp_stdio full_user_session=none session_recorded=false fc_fs_write={fc_code} audited={} succeeded=false",
        fc_lines.len()
    );

    // `orcel doctor` through the installed `bin/orcel`.
    let (_, stdout, stderr) = orcel(&cli, &home, &["doctor", "--json"]);
    let report = json_of(&stdout);
    let doctor = &report["doctor"];
    let summary: Vec<String> = doctor["checks"]
        .as_array()
        .unwrap_or_else(|| panic!("doctor checks: {report}{stderr}"))
        .iter()
        .map(|check| format!("{}={}", check["name"], check["status"]))
        .collect();
    for name in [
        "platform",
        "elevation",
        "install_integrity",
        "version_consistency",
        "node_runtime",
        "workspaces",
        "ipc",
        "mcp_stdio_entrypoint",
        "update_state",
    ] {
        assert_eq!(
            check_status(doctor, name).as_deref(),
            Some("pass"),
            "{name}: {summary:?}"
        );
    }
    println!(
        "MAC-PKG-EVIDENCE doctor cli=installed_orcel platform=pass elevation=pass install_integrity=pass version_consistency=pass node_runtime=pass workspaces=pass ipc=pass mcp_stdio_entrypoint=pass update_state=pass healthy={} all={}",
        doctor["healthy"],
        summary.join(",")
    );

    // A build whose orceld does not match its manifest: `orcel update`
    // refuses it before anything changes.
    let next = next_patch(&version);
    let tampered = second_build(&release, &next);
    let mut bytes = fs::read(tampered.join("orceld")).unwrap();
    bytes.push(0);
    fs::write(tampered.join("orceld"), &bytes).unwrap();
    let (updated, stdout, stderr) = orcel(
        &cli,
        &home,
        &["update", "--source", tampered.to_str().unwrap(), "--json"],
    );
    assert!(!updated, "a tampered build is refused: {stdout}{stderr}");
    assert!(
        !root.join("versions").join(&next).exists(),
        "nothing of the tampered build is staged"
    );
    assert_eq!(self_check(&cli, &home), version);
    assert_eq!(agent_orceld(&plist), version);
    println!("MAC-PKG-EVIDENCE update_refused tampered=true active={version} staged_left=false");

    // `orcel update` to a build that verifies and is activated, but whose
    // own `orcel self-check` fails: the update fails closed, restores the
    // first version (its bin/orcel and its current.json) and points the
    // agent back at that version's orceld.
    let failing = failing_self_check_build(&release, &next);
    manifest::verify_release(&failing).expect("the failing build is a release");
    let plist_before = inode(&plist);
    let (updated, stdout, stderr) = orcel(
        &cli,
        &home,
        &["update", "--source", failing.to_str().unwrap()],
    );
    assert!(!updated, "the new self-check fails: {stdout}{stderr}");
    assert!(
        stderr.contains("the new version's self-check failed"),
        "the self-check ran and failed, not timed out: {stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "the update to {next} failed and Orcel {version} was restored"
        )),
        "{stderr}"
    );
    let marker = update::read_marker(&layout)
        .expect("read the update marker")
        .expect("a failed update leaves its marker");
    assert_eq!(marker.state, UpdateState::Failed);
    assert_eq!(marker.to, next);
    assert!(
        marker
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("the new version's self-check failed")),
        "the marker records why: {:?}",
        marker.reason
    );
    assert!(
        !root.join("versions").join(&next).exists(),
        "the staged version is gone"
    );
    assert_eq!(
        fs::read(&cli).unwrap(),
        fs::read(version_dir.join("orcel")).unwrap(),
        "bin/orcel is the first version's again"
    );
    assert_eq!(self_check(&cli, &home), version);
    let state = installer.verify().expect("the first version verifies");
    assert_eq!(state.active.version, version);
    assert_eq!(state.record.previous, None);
    assert!(agent_loaded(), "the agent is loaded after the restore");
    assert_eq!(agent_orceld(&plist), version);
    assert_ne!(
        inode(&plist),
        plist_before,
        "the agent's plist was replaced"
    );
    agent_answers_from(&version_dir.join("orceld"));
    println!(
        "MAC-PKG-EVIDENCE update_failed_self_check to={next} outcome=failed_closed reason=self_check_failed marker_reason=self_check_failed restored={version} marker=failed staged_left=false cli_restored=true agent_loaded=true agent_version={version} plist_replaced=true agent_answered=true"
    );

    // `orcel update` to a second build. Its last step runs the new
    // version's `orcel self-check` with the caller's HOME, which now
    // verifies; the agent is rewritten for the new orceld.
    let second = second_build(&release, &next);
    manifest::verify_release(&second).expect("the second build is a release");
    let (updated, stdout, stderr) = orcel(
        &cli,
        &home,
        &["update", "--source", second.to_str().unwrap(), "--json"],
    );
    assert!(updated, "{stdout}{stderr}");
    let report = json_of(&stdout);
    assert_eq!(report["update"]["outcome"], json!("updated"), "{report}");
    assert_eq!(report["update"]["from"], json!(version), "{report}");
    assert_eq!(report["update"]["to"], json!(next), "{report}");
    assert_eq!(self_check(&cli, &home), next);
    let state = installer.verify().expect("the new version verifies");
    assert_eq!(state.active.version, next);
    assert_eq!(state.record.previous.as_deref(), Some(version.as_str()));
    let marker = update::read_marker(&layout).expect("read the update marker");
    assert!(
        !matches!(&marker, Some(marker) if marker.state == UpdateState::Pending),
        "no update is left pending"
    );
    assert!(agent_loaded(), "the agent is loaded after the update");
    assert_eq!(agent_orceld(&plist), next);
    agent_answers_from(&root.join("versions").join(&next).join("orceld"));
    println!(
        "MAC-PKG-EVIDENCE update cli=installed_orcel outcome=updated from={version} to={next} self_check=ok previous={version} agent_loaded=true agent_version={next} agent_answered=true"
    );

    // `orcel rollback` goes back to the first version.
    let (rolled, stdout, stderr) = orcel(&cli, &home, &["rollback", "--json"]);
    assert!(rolled, "{stdout}{stderr}");
    let report = json_of(&stdout);
    assert_eq!(report["rollback"]["from"], json!(next), "{report}");
    assert_eq!(report["rollback"]["to"], json!(version), "{report}");
    assert_eq!(self_check(&cli, &home), version);
    assert_eq!(installer.verify().expect("verify").active.version, version);
    assert!(agent_loaded(), "the agent is loaded after the rollback");
    assert_eq!(agent_orceld(&plist), version);
    agent_answers_from(&version_dir.join("orceld"));
    println!(
        "MAC-PKG-EVIDENCE rollback cli=installed_orcel outcome=rolled_back from={next} to={version} self_check=ok agent_loaded=true agent_version={version} agent_answered=true"
    );

    // `orcel uninstall` through the installed `bin/orcel` removes the agent
    // and the payload and keeps the data.
    let (removed, stdout, stderr) = orcel(&cli, &home, &["uninstall", "--json"]);
    assert!(removed, "{stdout}{stderr}");
    let report = json_of(&stdout)["uninstall"].clone();
    let residual = report["residual"].as_array().cloned().unwrap_or_default();
    assert!(residual.is_empty(), "{report}");
    for gone in ["versions", "bin", "current.json", "install.json"] {
        assert!(!root.join(gone).exists(), "{gone} remains after uninstall");
    }
    assert!(!agent_loaded(), "the agent is unloaded");
    assert!(!plist.exists(), "the plist is removed");
    let config_file = layout.config_file();
    assert!(config_file.exists(), "the configuration is kept");
    let (_, stdout, _) = orcel(&release_cli, &home, &["self-check", "--json"]);
    assert_eq!(
        json_of(&stdout)["error"]["kind"],
        json!("not_installed"),
        "{stdout}"
    );
    println!(
        "MAC-PKG-EVIDENCE uninstall cli=installed_orcel removed={} retained={} residual=0 payload_left=false agent_loaded=false plist_left=false config_kept=true",
        report["removed"].as_array().map_or(0, Vec::len),
        report["retained"].as_array().map_or(0, Vec::len)
    );

    // Without --yes a purge is refused, and names the folder.
    let (purged, stdout, stderr) = orcel(&release_cli, &home, &["uninstall", "--purge-data"]);
    assert!(!purged, "{stdout}{stderr}");
    assert!(
        stderr.contains("Library/Application Support/Orcel"),
        "{stderr}"
    );
    assert!(config_file.exists(), "nothing was purged without --yes");
    // With it, the data goes too; the folder and lifecycle.lock stay
    // (the command holds the lock on that file).
    let (purged, stdout, stderr) = orcel(
        &release_cli,
        &home,
        &["uninstall", "--purge-data", "--yes", "--json"],
    );
    assert!(purged, "{stdout}{stderr}");
    let report = json_of(&stdout)["uninstall"].clone();
    let residual = report["residual"].as_array().cloned().unwrap_or_default();
    assert!(residual.is_empty(), "{report}");
    assert!(!config_file.exists(), "the configuration is gone");
    let lock = layout.lifecycle_lock();
    let left: Vec<PathBuf> = fs::read_dir(&root)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    let unexpected: Vec<&PathBuf> = left.iter().filter(|path| **path != lock).collect();
    assert!(unexpected.is_empty(), "left under the root: {left:?}");
    assert!(left.contains(&lock), "lifecycle.lock stays: {left:?}");
    assert!(root.is_dir(), "the root folder stays");
    println!(
        "MAC-PKG-EVIDENCE purge cli=orcel purged={} residual=0 left_under_root=0 lock_kept=true root_left=true refused_without_yes=true",
        report["purged"].as_array().map_or(0, Vec::len)
    );
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(release.parent().unwrap());
    let _ = fs::remove_dir_all(second.parent().unwrap());
    let _ = fs::remove_dir_all(tampered.parent().unwrap());
    let _ = fs::remove_dir_all(failing.parent().unwrap());
}
