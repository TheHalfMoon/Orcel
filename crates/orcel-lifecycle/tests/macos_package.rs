//! The macOS development tarball as an installable release, on the hosted
//! macOS runner (MACOS_M0_READINESS.md, activation checklist item 4, as far
//! as it goes before the switch). CI builds the tarball with
//! `distribution/macos/package-dev.sh` and names it in
//! `ORCEL_MACOS_PACKAGE_TARBALL`; this test unpacks it and drives the
//! per-user install from that folder through the real `Installer`,
//! `Updater` and host operations (`MacosPlatform`), as
//! `tests/macos_install.rs` does with a synthetic release:
//!
//! - the folder verifies as a release (the manifest the Windows release
//!   has, with this OS's names) and installs; the install verifies;
//! - the installed `orcel` runs, and refuses `orcel mcp stdio` and
//!   `orcel self-check` as not activated, since `host_platform()` is still
//!   the unsupported platform on macOS;
//! - the launch `orcel mcp stdio` resolves (`mcp::resolve_stdio_launch`,
//!   with `MacosPlatform`) runs, with the environment `orcel mcp stdio`
//!   gives it (`mcp::session_environment`): no Full User runtime session,
//!   since macOS has none until MAC-M2-01. It answers `initialize`,
//!   `tools/list` and a `system_status` call from the installed `orceld`,
//!   and a Full User tool (`fc_fs_write`) refuses with its typed error
//!   (`AUTHORITY_UNAVAILABLE`) and writes nothing;
//! - `orcel doctor`'s checks pass for the install;
//! - an update to a second build stops at the new version's self-check
//!   (the installed CLI, refused before activation) and restores the first;
//!   a rollback then has no earlier version to go back to;
//! - uninstall removes the payload and keeps the data, and uninstall with
//!   purge removes the data too.
//!
//! What waits for the activation PR is in distribution/macos/README.md and
//! MACOS_M0_READINESS.md. Each step prints a `MAC-PKG-EVIDENCE` line after
//! its assertions, and CI requires each line. With
//! `ORCEL_REQUIRE_MACOS_PACKAGE=1` (CI), a missing tarball or Node.js
//! fails instead of skipping. Real Mac hardware: UNVERIFIED.
#![cfg(target_os = "macos")]

use orcel_lifecycle::config::{Config, WorkspaceEntry};
use orcel_lifecycle::doctor::{self, CheckStatus};
use orcel_lifecycle::install::{InstallOptions, Installer, UninstallOptions};
use orcel_lifecycle::layout::Layout;
use orcel_lifecycle::manifest::{self, sha256_bytes, Manifest, MANIFEST_FILE, REQUIRED_FILES};
use orcel_lifecycle::platform::find_node_on_path;
use orcel_lifecycle::unix_install::MacosPlatform;
use orcel_lifecycle::update::{self, UpdateOptions, UpdateState, Updater};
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
const NOT_ACTIVATED: &str = "not activated on macOS";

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

fn next_patch(version: &str) -> String {
    let core = version.split('-').next().unwrap();
    let parts: Vec<u64> = core.split('.').map(|part| part.parse().unwrap()).collect();
    assert_eq!(parts.len(), 3, "{version}");
    format!("{}.{}.{}", parts[0], parts[1], parts[2] + 1)
}

/// Runs the installed `orcel` with only `HOME` and `PATH`, and returns its
/// exit status and its standard output and error together.
fn installed_cli(cli: &Path, home: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new(cli)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .expect("run the installed orcel");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// One stdio MCP session, line by line, as a local client speaks it.
struct Session {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    lines: mpsc::Receiver<std::io::Result<String>>,
    next_id: u64,
}

impl Session {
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

fn check_status(report: &doctor::DoctorReport, name: &str) -> Option<CheckStatus> {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .map(|check| check.status)
}

#[test]
fn the_dev_tarball_installs_serves_mcp_and_uninstalls() {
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
    // macOS stays off: this test shows the install from the tarball without
    // the switch, and the activation PR changes what it expects.
    let activation = orcel_lifecycle::host_platform()
        .check_lifecycle_supported()
        .expect_err("host_platform() is still the unsupported platform on macOS");
    assert!(
        activation.message.contains(NOT_ACTIVATED),
        "{}",
        activation.message
    );
    println!("MAC-PKG-EVIDENCE host_platform activated=false");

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

    // A fresh HOME, and the Orcel root inside it, where XP-01 puts it. HOME
    // is this process's too, before any thread starts, so the update's
    // self-check (which inherits this environment) reads this install.
    let home = unique("home");
    std::env::set_var("HOME", &home);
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

    // Install from the unpacked folder, and verify.
    let platform = MacosPlatform::without_agent();
    let installer = Installer::new(layout.clone(), &platform);
    let report = installer
        .install(
            &release,
            &InstallOptions {
                node: Some(node.clone()),
                add_to_path: false,
            },
        )
        .expect("install from the tarball");
    assert_eq!(report.version, version);
    assert!(!report.path_entry_added, "macOS PATH is never edited");
    let state = installer.verify().expect("verify");
    assert_eq!(state.active.version, version);
    assert_eq!(state.manifest, verified.manifest);
    let version_dir = root.join("versions").join(&version);
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&version_dir.join("orceld")), 0o700);
    assert_eq!(mode(&version_dir.join("orcel-contain")), 0o700);
    let cli = root.join("bin").join("orcel");
    assert_eq!(mode(&cli), 0o700);
    let (ran, text) = installed_cli(&cli, &home, &["version"]);
    assert!(ran, "{text}");
    assert!(text.contains(&format!("installed: {version}")), "{text}");
    // The commands that need a verified install refuse before activation,
    // and say why.
    let (served, mcp_text) = installed_cli(&cli, &home, &["mcp", "stdio"]);
    assert!(!served, "{mcp_text}");
    assert!(mcp_text.contains(NOT_ACTIVATED), "{mcp_text}");
    let (checked, self_check_text) = installed_cli(&cli, &home, &["self-check", "--json"]);
    assert!(!checked, "{self_check_text}");
    assert!(self_check_text.contains(NOT_ACTIVATED), "{self_check_text}");
    println!(
        "MAC-PKG-EVIDENCE install version={version} verified=true files={} root_mode=700 cli_ran=true cli_mcp_stdio=not_activated cli_self_check=not_activated",
        state.manifest.files.len()
    );

    // The launch `orcel mcp stdio` resolves, run as it runs it, with the
    // environment it gives the session. macOS has no Full User runtime
    // session (MAC-M2-01), so none is opened, recorded or named.
    let (launch, config) = orcel_lifecycle::mcp::resolve_stdio_launch(&layout, &platform)
        .expect("resolve the stdio launch");
    assert_eq!(launch.orceld, version_dir.join("orceld"));
    assert_eq!(
        launch.script,
        version_dir
            .join("app")
            .join("orcel-mcp")
            .join("dist")
            .join("index.js")
    );
    let (mut environment, runtime_session) =
        orcel_lifecycle::mcp::session_environment(&layout, &platform, &launch.orceld, &config)
            .expect("an MCP session starts on macOS without a Full User session");
    assert_eq!(runtime_session, None, "no Full User session on macOS");
    assert!(
        !environment.contains_key(orcel_lifecycle::full_control::RUNTIME_SESSION_ENV),
        "no runtime session id is passed on"
    );
    assert!(
        !orcel_lifecycle::full_control::session_record_path(&layout).exists(),
        "no runtime session is recorded"
    );
    assert_eq!(
        environment.get("ORCEL_DAEMON").map(String::as_str),
        launch.orceld.to_str()
    );
    environment.insert("HOME".into(), home.to_str().unwrap().to_owned());
    let mut child = Command::new(&launch.node)
        .arg(&launch.script)
        .env_clear()
        .envs(&environment)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start the installed MCP app");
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
    let mut session = Session {
        child,
        stdin,
        lines,
        next_id: 0,
    };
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
    orcel_lifecycle::mcp::end_session(&layout, runtime_session.as_ref());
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
        "MAC-PKG-EVIDENCE mcp_stdio launch=resolved initialize=ok tools={} system_status_os=macos exit=0",
        tools.len()
    );
    println!(
        "MAC-PKG-EVIDENCE mcp_stdio full_user_session=none session_id_passed=false fc_fs_write={fc_code} audited={} succeeded=false",
        fc_lines.len()
    );

    // orcel doctor's checks for this install.
    let report =
        doctor::run_with_approval_history(&layout, &platform, &root.join("approval-history.jsonl"));
    let summary: Vec<String> = report
        .checks
        .iter()
        .map(|check| format!("{}={:?}", check.name, check.status))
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
            check_status(&report, name),
            Some(CheckStatus::Pass),
            "{name}: {summary:?}"
        );
    }
    println!(
        "MAC-PKG-EVIDENCE doctor platform=pass elevation=pass install_integrity=pass version_consistency=pass node_runtime=pass workspaces=pass ipc=pass mcp_stdio_entrypoint=pass update_state=pass all={}",
        summary.join(",")
    );

    // An update to a second build. Its last step runs the new version's
    // `orcel self-check` (the same binary as the installed one, which refused
    // above as not activated); the update discards the child's output, so
    // this shows the self-check failed, and that the update failed closed and
    // restored the first version.
    let next = next_patch(&version);
    let second = second_build(&release, &next);
    manifest::verify_release(&second).expect("the second build is a release");
    let updater = Updater::new(layout.clone(), &platform);
    let error = updater
        .update(&second, &UpdateOptions::default())
        .expect_err("the update stops at the self-check before activation");
    assert!(error.message.contains("self-check"), "{}", error.message);
    assert!(
        error.message.contains(&format!(
            "the update to {next} failed and Orcel {version} was restored"
        )),
        "{}",
        error.message
    );
    let marker = update::read_marker(&layout)
        .expect("read the update marker")
        .expect("a failed update leaves its marker");
    assert_eq!(marker.state, UpdateState::Failed);
    assert_eq!(marker.to, next);
    assert!(
        !root.join("versions").join(&next).exists(),
        "the staged version is gone"
    );
    let state = installer.verify().expect("the first version verifies");
    assert_eq!(state.active.version, version);
    assert_eq!(state.record.previous, None);
    let (ran, text) = installed_cli(&cli, &home, &["version"]);
    assert!(
        ran && text.contains(&format!("installed: {version}")),
        "{text}"
    );
    println!(
        "MAC-PKG-EVIDENCE update to={next} outcome=failed_closed reason=self_check_failed restored={version} marker=failed staged_left=false"
    );

    // With no update done, there is nothing to roll back to.
    let error = updater.rollback().expect_err("no earlier version is kept");
    assert!(
        error.message.contains("no previous version is retained"),
        "{}",
        error.message
    );
    assert_eq!(installer.verify().expect("verify").active.version, version);
    println!("MAC-PKG-EVIDENCE rollback outcome=refused reason=no_previous active={version}");

    // Uninstall removes the payload and keeps the data.
    let report = installer
        .uninstall(&UninstallOptions::default())
        .expect("uninstall");
    assert!(report.residual.is_empty(), "{:?}", report.residual);
    for gone in ["versions", "bin", "current.json", "install.json"] {
        assert!(!root.join(gone).exists(), "{gone} remains after uninstall");
    }
    // Uninstall reports the top-level stores it keeps (the configuration is
    // in `state`), not each file.
    let config_file = layout.config_file();
    assert!(config_file.exists(), "the configuration is kept");
    assert!(
        report
            .retained
            .iter()
            .any(|kept| config_file.starts_with(kept)),
        "{config_file:?} in {:?}",
        report.retained
    );
    assert_eq!(
        installer.verify().unwrap_err().kind,
        orcel_lifecycle::ErrorKind::NotInstalled
    );
    println!(
        "MAC-PKG-EVIDENCE uninstall removed={} retained={} residual=0 payload_left=false config_kept=true",
        report.removed.len(),
        report.retained.len()
    );

    // And with purge, the data goes too.
    let report = installer
        .uninstall(&UninstallOptions { purge_data: true })
        .expect("uninstall with purge");
    assert!(report.residual.is_empty(), "{:?}", report.residual);
    assert!(
        report
            .purged
            .iter()
            .any(|purged| config_file.starts_with(purged)),
        "{config_file:?} in {:?}",
        report.purged
    );
    assert!(!config_file.exists(), "the configuration is gone");
    // Nothing is left under the root. The lifecycle lock is the one file a
    // purge keeps, and only when it exists (the `orcel` command holds it;
    // this test calls the installer directly and takes no lock).
    let lock = layout.lifecycle_lock();
    let left: Vec<PathBuf> = fs::read_dir(&root)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default();
    let unexpected: Vec<&PathBuf> = left.iter().filter(|path| **path != lock).collect();
    assert!(unexpected.is_empty(), "left under the root: {left:?}");
    let lock_kept = left.contains(&lock);
    assert!(
        !lock_kept || report.retained.contains(&lock),
        "a kept lock is reported: {:?}",
        report.retained
    );
    assert_eq!(
        root.exists(),
        lock_kept,
        "the root goes with everything in it"
    );
    println!(
        "MAC-PKG-EVIDENCE purge purged={} residual=0 left_under_root=0 lock_kept={lock_kept} root_left={}",
        report.purged.len(),
        root.exists()
    );
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(release.parent().unwrap());
    let _ = fs::remove_dir_all(second.parent().unwrap());
}
