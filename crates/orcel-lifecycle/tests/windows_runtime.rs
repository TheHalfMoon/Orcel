//! Windows-native lifecycle qualification with real binaries: `orcel`,
//! `orcel-mcp-host`, `orceld`, and Node.js. The tunnel client is the
//! `fake_tunnel_client` example, which stands in for the official OpenAI
//! client only; real ChatGPT connectivity is outside this test.
#![cfg(windows)]

use orcel_lifecycle::manifest::{
    sha256_bytes, ConfigSchemaRange, Manifest, ManifestFile, MANIFEST_FILE, MANIFEST_SCHEMA,
};
use orcel_lifecycle::platform::find_node_on_path;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const SECRET: &str = "sk-e2e-runtime-key-0123456789abcdef";
const TUNNEL_ID: &str = "tunnel_0123456789abcdefghijklmnopqrstuv";

const FAKE_APP: &str = r#"import { spawn } from "node:child_process";
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const request = JSON.parse(line);
  if (request.id === undefined) return;
  const child = spawn(process.env.ORCEL_DAEMON, [], { stdio: ["pipe", "pipe", "ignore"], env: process.env });
  let buffer = "";
  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString();
    const newline = buffer.indexOf("\n");
    if (newline < 0) return;
    const response = JSON.parse(buffer.slice(0, newline));
    const secretish = Object.keys(process.env).filter((name) => /KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL/i.test(name));
    const result = { orceld_ok: response.ok, name: response.result && response.result.name, secretish };
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: request.id, result }) + "\n");
    child.stdin.end();
  });
  child.stdin.write(JSON.stringify({ version: 1, request_id: "e2e", client_session_id: "e2e", workspace_id: process.env.ORCEL_DEFAULT_WORKSPACE, capability: "system.status", operation: "get", target: null, arguments: {} }) + "\n");
});
"#;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("orcel-rt-{label}-{}", orcel_lifecycle::nonce()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds (if needed) and returns `orceld.exe` or the tunnel fixture from
/// the same target directory and profile as this test. `cargo test` does not
/// produce `orceld.exe` itself because orceld's tests are unit tests.
fn built(name: &str) -> PathBuf {
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_orcel"));
    let dir = cli.parent().unwrap().to_path_buf();
    let (path, args): (PathBuf, &[&str]) = if name == "orceld.exe" {
        (
            dir.join(name),
            &["build", "-p", "orceld", "--bin", "orceld"],
        )
    } else {
        (
            dir.join("examples").join(name),
            &[
                "build",
                "-p",
                "orcel-lifecycle",
                "--example",
                "fake_tunnel_client",
            ],
        )
    };
    let mut command = Command::new(env!("CARGO"));
    command
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_TARGET_DIR", dir.parent().unwrap());
    if !cfg!(debug_assertions) {
        command.arg("--release");
    }
    let status = command.status().unwrap();
    assert!(status.success(), "building {name} failed");
    assert!(path.is_file(), "{} was not produced", path.display());
    path
}

/// Stops any runtime left by a failed assertion and removes temporary
/// directories, so a red run leaves no processes or state behind.
struct Cleanup {
    local: PathBuf,
    dirs: Vec<PathBuf>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let cli = self.local.join(".orcel").join("bin").join("orcel.exe");
        if cli.is_file() {
            let _ = Command::new(&cli)
                .args(["stop", "--json"])
                .env("USERPROFILE", &self.local)
                // Not the real machine's %LOCALAPPDATA%\Orcel, which the earlier-state gate reads.
                .env(
                    "LOCALAPPDATA",
                    std::path::Path::new(&self.local)
                        .join("AppData")
                        .join("Local"),
                )
                .output();
        }
        for dir in self.dirs.iter().chain(std::iter::once(&self.local)) {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn release() -> PathBuf {
    let dir = temp_dir("release");
    let payload: Vec<(&str, Vec<u8>)> = vec![
        ("orcel.exe", fs::read(env!("CARGO_BIN_EXE_orcel")).unwrap()),
        (
            "orcel-mcp-host.exe",
            fs::read(env!("CARGO_BIN_EXE_orcel-mcp-host")).unwrap(),
        ),
        ("orceld.exe", fs::read(built("orceld.exe")).unwrap()),
        ("LICENSE", b"Apache-2.0 test payload".to_vec()),
        (
            "app/orcel-mcp/package.json",
            br#"{"name":"@orcel/mcp","version":"0.0.0","private":true,"type":"module"}"#.to_vec(),
        ),
        ("app/orcel-mcp/dist/index.js", FAKE_APP.as_bytes().to_vec()),
    ];
    let mut files = Vec::new();
    for (path, bytes) in payload {
        let target = orcel_lifecycle::manifest::join_relative(&dir, path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, &bytes).unwrap();
        files.push(ManifestFile {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: sha256_bytes(&bytes),
        });
    }
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        config_schema: ConfigSchemaRange { min: 1, max: 1 },
        files,
    };
    fs::write(
        dir.join(MANIFEST_FILE),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    dir
}

fn orcel(exe: &Path, local: &Path, args: &[&str]) -> Output {
    Command::new(exe)
        .args(args)
        .env("USERPROFILE", local)
        // Not the real machine's %LOCALAPPDATA%\Orcel, which the earlier-state gate reads.
        .env(
            "LOCALAPPDATA",
            std::path::Path::new(local).join("AppData").join("Local"),
        )
        .output()
        .unwrap()
}

#[track_caller]
fn json_ok(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "status {:?}\nstdout {text}\nstderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!text.contains(SECRET), "secret leaked into CLI output");
    serde_json::from_str(&text).unwrap()
}

fn wait_for_log(path: &Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "{needle} not logged; log:\n{text}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn install_configure_start_status_doctor_stop_restart_and_uninstall() {
    let node = find_node_on_path().expect("Node.js is required on PATH for this qualification");
    let fake_tunnel = built("fake_tunnel_client.exe");
    let release = release();
    let local = temp_dir("local");
    let root = local.join(".orcel");
    let project = temp_dir("project");
    let key_dir = temp_dir("key");
    let key_file = key_dir.join("runtime.key");
    fs::write(&key_file, format!("{SECRET}\n")).unwrap();
    let _cleanup = Cleanup {
        local: local.clone(),
        dirs: vec![release.clone(), project.clone(), key_dir.clone()],
    };
    let exe = release.join("orcel.exe");

    json_ok(&orcel(
        &exe,
        &local,
        &[
            "install",
            "--no-path",
            "--node",
            node.to_str().unwrap(),
            "--json",
        ],
    ));
    let cli = root.join("bin").join("orcel.exe");

    // Starting before configuration fails closed.
    let unconfigured = orcel(&cli, &local, &["start", "--wait", "120", "--json"]);
    assert_eq!(unconfigured.status.code(), Some(7), "{unconfigured:?}");

    // A workspace overlapping protected state is refused.
    let refused = orcel(
        &cli,
        &local,
        &["workspace", "add", "bad", root.to_str().unwrap(), "--json"],
    );
    assert!(!refused.status.success());
    json_ok(&orcel(
        &cli,
        &local,
        &[
            "workspace",
            "add",
            "default",
            project.to_str().unwrap(),
            "--json",
        ],
    ));
    json_ok(&orcel(
        &cli,
        &local,
        &[
            "tunnel",
            "setup",
            "--client",
            fake_tunnel.to_str().unwrap(),
            "--tunnel-id",
            TUNNEL_ID,
            "--key-file",
            key_file.to_str().unwrap(),
            "--json",
        ],
    ));
    let shown = json_ok(&orcel(&cli, &local, &["tunnel", "show", "--json"]));
    assert_eq!(shown["runtime_key_present"], true);

    let started = json_ok(&orcel(&cli, &local, &["start", "--wait", "120", "--json"]));
    assert_eq!(started["status"]["state"], "running", "{started}");

    let log = wait_for_log(&root.join("logs").join("tunnel.log"), "mcp-call");
    assert!(log.contains("fake-tunnel: key-file-read=true"), "{log}");
    assert!(log.contains("fake-tunnel: env-clean=true"), "{log}");
    assert!(log.contains("api_key=[REDACTED]"), "{log}");
    assert!(log.contains(r#""orceld_ok":true"#), "{log}");
    assert!(log.contains(r#""name":"orceld""#), "{log}");
    assert!(log.contains(r#""secretish":[]"#), "{log}");
    assert!(
        !log.contains(SECRET),
        "runtime key leaked into the tunnel log"
    );

    let already = orcel(&cli, &local, &["start", "--wait", "120", "--json"]);
    assert_eq!(already.status.code(), Some(6));

    // SG-000135 OB-09: while it runs, a setup that changes the tunnel id, the
    // profile or the key is refused and changes nothing; an unchanged one is
    // not refused.
    let other_key = key_dir.join("other.key");
    fs::write(&other_key, "sk-e2e-other-key\n").unwrap();
    let config_file = root.join("state").join("config.json");
    let stored_key = root
        .join("state")
        .join("secrets")
        .join("tunnel-runtime-key");
    let setup_id = root.join("state").join("tunnel-setup-id");
    let saved = || [&config_file, &stored_key, &setup_id].map(|path| fs::read(path).unwrap());
    let before = saved();
    let other_id = "tunnel_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    let while_running = |id: &str, profile: &str, key: &Path| {
        orcel(
            &cli,
            &local,
            &[
                "tunnel",
                "setup",
                "--client",
                fake_tunnel.to_str().unwrap(),
                "--tunnel-id",
                id,
                "--key-file",
                key.to_str().unwrap(),
                "--profile",
                profile,
                "--json",
            ],
        )
    };
    for (id, profile, key) in [
        (other_id, "core", &key_file),
        (TUNNEL_ID, "browser_full", &key_file),
        (TUNNEL_ID, "core", &other_key),
    ] {
        let refused = while_running(id, profile, key);
        assert_eq!(refused.status.code(), Some(6), "{refused:?}");
        let said = String::from_utf8_lossy(&refused.stdout).into_owned();
        assert!(
            said.contains("cannot be changed, and nothing was"),
            "{said}"
        );
        assert!(said.contains("orcel stop"), "{said}");
        assert!(before == saved(), "a refused setup changed something");
    }
    json_ok(&while_running(TUNNEL_ID, "core", &key_file));
    assert!(before == saved(), "an unchanged setup changed something");
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert_eq!(status["runtime"]["state"], "running", "{status}");
    // The MCP host does not serve a client that the supervisor did not launch.
    let host = root
        .join("versions")
        .join(env!("CARGO_PKG_VERSION"))
        .join("orcel-mcp-host.exe");
    let unpinned = Command::new(&host)
        .env("USERPROFILE", &local)
        .env("LOCALAPPDATA", local.join("AppData").join("Local"))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(unpinned.status.code(), Some(2), "{unpinned:?}");
    let said = String::from_utf8_lossy(&unpinned.stderr).into_owned();
    assert!(said.contains("without its launch pin"), "{said}");
    // It is shown, though the client still runs.
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert_eq!(status["runtime"]["state"], "degraded", "{status}");
    let refusal = status["runtime"]["host_refusal"]["reason"].as_str();
    assert!(refusal.is_some_and(|reason| reason.contains("without its launch pin")));
    let doctor = orcel(&cli, &local, &["doctor", "--json"]);
    assert!(!doctor.status.success(), "{doctor:?}");
    let said = String::from_utf8_lossy(&doctor.stdout).into_owned();
    assert!(said.contains("refused to serve"), "{said}");
    // A new start forgets it.
    let restart = || {
        json_ok(&orcel(&cli, &local, &["stop", "--json"]));
        json_ok(&orcel(&cli, &local, &["start", "--wait", "120", "--json"]))
    };
    // An install from before setup ids: the start makes one.
    fs::remove_file(&setup_id).unwrap();
    let started = restart();
    assert_eq!(started["status"]["state"], "running", "{started}");
    assert_eq!(fs::read(&setup_id).unwrap().len(), 64);
    assert!(fs::read(&setup_id).unwrap() != before[2]);
    let tunnel_pid = started["status"]["tunnel_client_pid"].as_u64().unwrap() as u32;
    // Its host serves: the fixture's second call, and no refusal any more.
    let deadline = Instant::now() + Duration::from_secs(60);
    let calls = || {
        let log = fs::read_to_string(root.join("logs").join("tunnel.log"));
        log.unwrap_or_default().matches("mcp-call").count()
    };
    while calls() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(calls() >= 2, "the host did not serve after the restart");

    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert_eq!(status["runtime"]["state"], "running");
    let doctor = json_ok(&orcel(&cli, &local, &["doctor", "--json"]));
    assert_eq!(doctor["doctor"]["healthy"], true, "{doctor}");
    let ipc = doctor["doctor"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "ipc")
        .unwrap();
    assert_eq!(ipc["status"], "pass", "{ipc}");

    let stopped = json_ok(&orcel(&cli, &local, &["stop", "--json"]));
    assert_eq!(stopped["stop"]["outcome"], "stopped_verified", "{stopped}");
    assert!(orcel_lifecycle::runtime::identify(tunnel_pid)
        .map(|identity| !identity
            .image
            .to_ascii_lowercase()
            .ends_with("fake_tunnel_client.exe"))
        .unwrap_or(true));
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert_eq!(status["runtime"]["state"], "not_running");

    // SG-000135 OB-09: a setup that changes the profile revokes the old
    // route's leases through the installed orceld (none here), and a revoke
    // covers both profiles' connections.
    let setup = |profile: &str| {
        json_ok(&orcel(
            &cli,
            &local,
            &[
                "tunnel",
                "setup",
                "--client",
                fake_tunnel.to_str().unwrap(),
                "--tunnel-id",
                TUNNEL_ID,
                "--key-file",
                key_file.to_str().unwrap(),
                "--profile",
                profile,
                "--json",
            ],
        ))
    };
    for (profile, renews) in [("browser_full", true), ("core", true), ("core", false)] {
        let id = fs::read(&setup_id).unwrap();
        let changed = setup(profile);
        assert_eq!(changed["replaced_route_leases_revoked"], 0, "{changed}");
        assert_eq!(fs::read(&setup_id).unwrap() != id, renews, "{profile}");
    }
    let revoked = json_ok(&orcel(&cli, &local, &["tunnel", "revoke", "--json"]));
    assert_eq!(revoked["revoke"]["revoked"], 0, "{revoked}");
    assert_eq!(
        revoked["revoke"]["connections"].as_array().unwrap().len(),
        2,
        "{revoked}"
    );

    // An update from a build before setup ids: its `orcel start` runs in the
    // old version, knows no id and removes no refusal, and starts the new
    // version's supervisor. The tunnel comes up and is served.
    fs::remove_file(&setup_id).unwrap();
    let old_refusal = root.join("run").join("mcp-host-refusal.json");
    fs::write(&old_refusal, br#"{"reason":"old","at_ms":1}"#).unwrap();
    let calls_before = calls();
    let supervise = |expect_running: bool| {
        let mut supervisor = Command::new(
            root.join("versions")
                .join(env!("CARGO_PKG_VERSION"))
                .join("orcel.exe"),
        )
        .arg("supervise")
        .env("USERPROFILE", &local)
        .env("LOCALAPPDATA", local.join("AppData").join("Local"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
            if status["runtime"]["state"] == "running" {
                assert!(expect_running);
                return supervisor;
            }
            if let Some(exit) = supervisor.try_wait().unwrap() {
                let last = fs::read_to_string(root.join("run").join("last-exit.json"));
                assert!(!expect_running, "{exit:?}: {last:?}");
                return supervisor;
            }
            assert!(Instant::now() < deadline, "{status}");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let mut supervisor = supervise(true);
    assert_eq!(fs::read(&setup_id).unwrap().len(), 64);
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert!(status["runtime"]["host_refusal"].is_null(), "{status}");
    assert!(!old_refusal.exists(), "the supervisor removed it");
    let deadline = Instant::now() + Duration::from_secs(60);
    while calls() <= calls_before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(calls() > calls_before, "the host did not serve");
    // A host that someone starts by hand: shown while the tunnel runs, and
    // forgotten by the stop.
    let by_hand = || {
        let refused = Command::new(&host)
            .env("USERPROFILE", &local)
            .env("LOCALAPPDATA", local.join("AppData").join("Local"))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    };
    by_hand();
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    let detail = status["runtime"]["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("mcp-host-refusal.json"), "{status}");
    let stopped = json_ok(&orcel(&cli, &local, &["stop", "--json"]));
    assert_eq!(stopped["stop"]["outcome"], "stopped_verified", "{stopped}");
    assert!(supervisor.wait().unwrap().success());
    assert!(!old_refusal.exists(), "the stop removed it");
    // With no tunnel running it does not stick, and a changing setup or a
    // start removes it.
    by_hand();
    let status = json_ok(&orcel(&cli, &local, &["status", "--json"]));
    assert_eq!(status["runtime"]["state"], "not_running", "{status}");
    assert!(status["runtime"]["host_refusal"].is_null(), "{status}");
    let doctor = json_ok(&orcel(&cli, &local, &["doctor", "--json"]));
    assert_eq!(doctor["doctor"]["healthy"], true, "{doctor}");
    setup("core");
    assert!(old_refusal.exists(), "an unchanged setup is about nothing");
    setup("browser_full");
    assert!(!old_refusal.exists());
    setup("core");
    // A second supervisor beside a running one exits and changes no id.
    let mut supervisor = supervise(true);
    let id = fs::read(&setup_id).unwrap();
    assert!(!Command::new(
        root.join("versions")
            .join(env!("CARGO_PKG_VERSION"))
            .join("orcel.exe")
    )
    .arg("supervise")
    .env("USERPROFILE", &local)
    .env("LOCALAPPDATA", local.join("AppData").join("Local"))
    .output()
    .unwrap()
    .status
    .success());
    assert!(fs::read(&setup_id).unwrap() == id);
    json_ok(&orcel(&cli, &local, &["stop", "--json"]));
    assert!(supervisor.wait().unwrap().success());

    // Restart, then uninstall stops the running instance first.
    let restarted = json_ok(&orcel(&cli, &local, &["start", "--wait", "120", "--json"]));
    assert_eq!(restarted["status"]["state"], "running");
    let removed = json_ok(&orcel(&exe, &local, &["uninstall", "--json"]));
    assert!(removed["uninstall"]["retained"].as_array().unwrap().len() >= 2);
    assert!(!root.join("run").join("supervisor.json").exists());
    assert!(root
        .join("state")
        .join("secrets")
        .join("tunnel-runtime-key")
        .is_file());

    for path in [
        root.join("logs").join("tunnel.log"),
        root.join("logs").join("supervisor.log"),
        root.join("state").join("config.json"),
    ] {
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            !text.contains(SECRET),
            "{} contains the runtime key",
            path.display()
        );
    }
    json_ok(&orcel(
        &exe,
        &local,
        &["uninstall", "--purge-data", "--yes", "--json"],
    ));
    assert!(!root.exists());
}
