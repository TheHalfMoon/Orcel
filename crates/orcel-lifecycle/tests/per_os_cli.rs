//! The real `orcel` binary's per-OS help and refusals.
//!
//! On every OS, `orcel help` prints that OS's help. On macOS, the commands
//! Orcel doesn't support there yet (the ChatGPT tunnel, its supervisor and the
//! desktop app) refuse with a message that says so, before they read or
//! create anything: each run gets its own empty `HOME`, which stays empty.
//! Those commands are not run on Windows or Linux, where they would act.
//!
//! Since the macOS M1 activation (SG-000136) the per-user install is on in
//! macOS: the help carries no "not activated" note, and a command that needs
//! an install says there is none instead of refusing. Linux still refuses
//! the install.

use std::path::PathBuf;
use std::process::{Command, Output};

fn orcel(args: &[&str], home: Option<&PathBuf>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_orcel"));
    command.args(args);
    if let Some(home) = home {
        command.env("HOME", home);
    }
    command.output().expect("run orcel")
}

#[test]
fn help_is_this_oss_help() {
    let output = orcel(&["help"], None);
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    if cfg!(target_os = "macos") {
        assert!(
            help.contains("~/Library/Application Support/Orcel"),
            "{help}"
        );
        assert!(help.contains("Touch ID or your password"), "{help}");
        assert!(help.contains("Not supported on macOS yet"), "{help}");
        assert!(!help.contains("Windows Hello"), "{help}");
        assert!(!help.contains("orcel.exe"), "{help}");
        assert!(!help.contains("Start Menu"), "{help}");
        assert!(!help.contains("not activated"), "{help}");
    } else {
        assert!(help.contains("Windows Hello"), "{help}");
        assert!(help.contains("orcel.exe"), "{help}");
        assert!(!help.contains("Not supported on macOS yet"), "{help}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_the_tunnel_commands_and_the_app_before_touching_state() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let cases: [&[&str]; 7] = [
        &["start"],
        &["stop"],
        &["status"],
        &["supervise"],
        &[
            "tunnel",
            "setup",
            "--client",
            "/bin/false",
            "--tunnel-id",
            "tunnel_x",
        ],
        &["tunnel", "show"],
        &["app"],
    ];
    for args in cases {
        let home = std::env::temp_dir().join(format!(
            "orcel-per-os-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&home).unwrap();
        let command = args[0];
        let output = orcel(args, Some(&home));
        assert_eq!(output.status.code(), Some(8), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with(&format!(
                "orcel: macOS doesn't support `orcel {command}` yet"
            )),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        let mut with_json = args.to_vec();
        with_json.push("--json");
        let json = orcel(&with_json, Some(&home));
        assert_eq!(json.status.code(), Some(8), "{args:?}");
        let answer: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["error"]["kind"], "platform", "{answer}");
        assert!(
            answer["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("Windows only for now")),
            "{answer}"
        );
        // Refused before anything was read, locked or created.
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "{args:?} created something in HOME"
        );
        std::fs::remove_dir_all(&home).unwrap();
    }
    println!("MACOS-CLI-EVIDENCE refused=start,stop,status,supervise,tunnel,app exit=8 home_untouched=true");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_install_commands_run_since_the_activation() {
    let home =
        std::env::temp_dir().join(format!("orcel-per-os-cli-activated-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let output = orcel(&["self-check", "--json"], Some(&home));
    assert_eq!(output.status.code(), Some(5), "not installed");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(answer["error"]["kind"], "not_installed", "{answer}");
    let message = answer["error"]["message"].as_str().unwrap_or("");
    assert!(!message.contains("not activated"), "{answer}");
    std::fs::remove_dir_all(&home).unwrap();
    println!("MACOS-CLI-EVIDENCE activated self_check=not_installed not_activated=false");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_still_refuses_the_install() {
    let home = std::env::temp_dir().join(format!("orcel-per-os-cli-linux-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let missing = home.join("no-release");
    let output = orcel(
        &["install", "--source", missing.to_str().unwrap(), "--json"],
        Some(&home),
    );
    assert_eq!(output.status.code(), Some(3), "a prerequisite refusal");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(answer["error"]["kind"], "prerequisite", "{answer}");
    assert!(
        answer["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("supported on Windows and macOS only")),
        "{answer}"
    );
    assert!(!missing.exists());
    std::fs::remove_dir_all(&home).unwrap();
}

/// SG-000136 names only the lifecycle and MCP commands. On macOS every other
/// command, remote sessions, protected executables and web search keys
/// among them, refuses before it reads, locks or creates anything.
#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_the_commands_outside_the_activation_before_touching_state() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let cases: [&[&str]; 18] = [
        &["remote", "enable", "--relay", "https://relay.orcel.test"],
        &["remote", "pair"],
        &["remote", "connect"],
        &["remote", "allow", "--connection", "rc-x"],
        &["remote", "revoke"],
        &["remote", "status"],
        &["remote", "migrate-secrets"],
        &["exec", "add", "x", "/bin/echo"],
        &["exec", "remove", "x"],
        &["exec", "list"],
        &["search", "set-key", "brave"],
        &["search", "status"],
        &["full-control", "status"],
        &["authority", "status"],
        &["audit", "verify"],
        &["state"],
        &["browser", "status"],
        &["browser", "grant"],
    ];
    for args in cases {
        let home = std::env::temp_dir().join(format!(
            "orcel-per-os-cli-outside-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&home).unwrap();
        let command = args[0];
        let output = orcel(args, Some(&home));
        assert_eq!(output.status.code(), Some(8), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with(&format!(
                "orcel: macOS doesn't support `orcel {command}` yet"
            )),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        let mut with_json = args.to_vec();
        with_json.push("--json");
        let json = orcel(&with_json, Some(&home));
        assert_eq!(json.status.code(), Some(8), "{args:?}");
        let answer: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["error"]["kind"], "platform", "{answer}");
        // Refused before anything was read, locked or created.
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "{args:?} created something in HOME"
        );
        std::fs::remove_dir_all(&home).unwrap();
    }
    println!("MACOS-CLI-EVIDENCE refused=remote,exec,search,full-control,authority,audit,state,browser exit=8 home_untouched=true");
}

/// The tunnel host `orcel-mcp-host` is not part of the macOS install: run
/// as a tunnel client would start it, it refuses before it reads, records
/// or creates anything.
#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_the_tunnel_host_before_touching_state() {
    /// Removes the scratch `HOME` also when an assertion fails.
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    // Unique per run: the pid, the time and a counter, and made fresh
    // (`create_dir` fails on a folder that is already there).
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let home = std::env::temp_dir().join(format!(
        "orcel-per-os-cli-mcp-host-{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&home).unwrap();
    let scratch = Scratch(home.clone());
    for args in [&[][..], &["--launch-pin", "x"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_orcel-mcp-host"))
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run orcel-mcp-host");
        assert_eq!(output.status.code(), Some(8), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("orcel-mcp-host: macOS doesn't support `orcel tunnel` yet"),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("SG-"), "{stderr}");
        assert!(
            output.stdout.is_empty(),
            "stdout is the MCP channel: {args:?}"
        );
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "{args:?} created something in HOME"
        );
    }
    drop(scratch);
    assert!(!home.exists(), "the scratch HOME was removed");
    println!(
        "MACOS-CLI-EVIDENCE mcp_host refused=true exit=8 stdout_empty=true home_untouched=true"
    );
}
