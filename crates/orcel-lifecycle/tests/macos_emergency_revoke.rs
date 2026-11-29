//! MAC-M1-08 on the hosted macOS runner, before the macOS M1 activation.
//!
//! Emergency revoke on macOS takes its STRONG path from the verified
//! per-user install, with no authority service (there is none on macOS):
//! `Installer::verified_orceld` (the `orceld` of the active version, after
//! the payload is verified; never a binary found beside `orcel`), then
//! `ipc::emergency_revoke`, the request `orcel emergency-revoke` itself
//! sends. orceld asks for STRONG presence (Touch ID or the password through
//! LocalAuthentication) before it advances the approval epoch, revokes the
//! Full User store's lease where one exists and every remote-session lease.
//! `the_strong_path_runs_the_verified_install_s_orceld` drives exactly that
//! with `MacosPlatform`: with nobody at the runner, and the donor's two
//! bypass variables set, the STRONG check fails closed, typed; nothing is
//! revoked, and orceld audits the refusal. A tampered install runs no
//! `orceld` at all.
//!
//! What still waits for the activation switch: the `orcel` binary reaches
//! this path through `host_platform()`, which refuses on macOS until the
//! founder activates the macOS M1 grain, so
//! `emergency_revoke_never_runs_a_sibling_orceld_before_activation` still
//! shows the command refusing first (no prompt, no `orceld`, nothing
//! audited). The successful revoke needs a person to approve on a real Mac:
//! UNVERIFIED.
//!
//! `Config::save` (the first write of `orcel workspace add`) creates the
//! state folder 0700 on macOS, as orceld requires (activation checklist).
//!
//! Each test uses its own `HOME`. With `ORCEL_REQUIRE_MACOS_REVOKE=1` (CI), a
//! missing `orceld` beside `orcel`, or a missing Node.js, fails instead of
//! skipping.
#![cfg(target_os = "macos")]

use orcel_lifecycle::config::{Config, WorkspaceEntry};
use orcel_lifecycle::install::{InstallOptions, Installer};
use orcel_lifecycle::layout::Layout;
use orcel_lifecycle::manifest::{
    sha256_bytes, ConfigSchemaRange, Manifest, ManifestFile, MANIFEST_FILE, MANIFEST_SCHEMA,
    REQUIRED_FILES,
};
use orcel_lifecycle::platform::find_node_on_path;
use orcel_lifecycle::unix_install::MacosPlatform;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const VERSION: &str = "0.2.0";

fn required() -> bool {
    std::env::var_os("ORCEL_REQUIRE_MACOS_REVOKE").is_some()
}

fn unique(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("orcel-mac-m1-08-{label}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// The real `orceld` the CI step builds beside `orcel`, if it is there.
fn sibling_orceld() -> Option<PathBuf> {
    let sibling = Path::new(env!("CARGO_BIN_EXE_orcel")).with_file_name("orceld");
    if sibling.is_file() {
        return Some(sibling);
    }
    assert!(
        !required(),
        "build orceld beside orcel first ({})",
        sibling.display()
    );
    eprintln!("MAC-M1-08 skipped: no orceld beside orcel");
    None
}

/// A fresh `HOME`, the Orcel root in it, and a saved configuration with one
/// workspace, `ci`.
fn home_with_workspace(label: &str) -> (PathBuf, PathBuf, Config) {
    let home = unique(label);
    let root = home
        .join("Library")
        .join("Application Support")
        .join("Orcel");
    let workspace = home.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let config = Config {
        workspaces: vec![WorkspaceEntry {
            id: "ci".into(),
            root: workspace,
        }],
        ..Config::default()
    };
    config.save(&Layout::new(&root)).unwrap();
    (home, root, config)
}

/// A release folder with this OS's required files (the real `orcel`,
/// `orcel-mcp-host` and `orceld`) and a matching manifest.
fn release(label: &str, orceld: &Path) -> PathBuf {
    let dir = unique(label).join("release");
    fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for path in REQUIRED_FILES {
        let contents = match *path {
            "orcel" => fs::read(env!("CARGO_BIN_EXE_orcel")).unwrap(),
            "orcel-mcp-host" => fs::read(env!("CARGO_BIN_EXE_orcel-mcp-host")).unwrap(),
            "orceld" => fs::read(orceld).unwrap(),
            other => format!("{other} for {VERSION}").into_bytes(),
        };
        let target = dir.join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, &contents).unwrap();
        if matches!(*path, "orcel" | "orcel-mcp-host" | "orceld") {
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        }
        files.push(ManifestFile {
            path: path.to_string(),
            size: contents.len() as u64,
            sha256: sha256_bytes(&contents),
        });
    }
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        version: VERSION.into(),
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

/// orceld's audit lines for the emergency revoke.
fn revoke_audit_lines(root: &Path) -> Vec<String> {
    fs::read_to_string(root.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("trust.revoke_emergency"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_strong_path_runs_the_verified_install_s_orceld() {
    let Some(sibling) = sibling_orceld() else {
        return;
    };
    let Some(node) = find_node_on_path() else {
        assert!(!required(), "Node.js is required on this runner");
        eprintln!("MAC-M1-08 skipped: no Node.js on PATH");
        return;
    };
    let (home, root, config) = home_with_workspace("strong");
    let layout = Layout::new(&root);
    let platform = MacosPlatform::without_agent();
    let installer = Installer::new(layout.clone(), &platform);
    installer
        .install(
            &release("strong", &sibling),
            &InstallOptions {
                node: Some(node),
                add_to_path: false,
            },
        )
        .expect("install");

    // The orceld emergency revoke runs: the verified install's, never the
    // one beside orcel.
    let orceld = installer.verified_orceld().expect("the verified orceld");
    assert_eq!(
        orceld,
        root.join("versions").join(VERSION).join("orceld"),
        "the active version's orceld"
    );
    assert_ne!(orceld, sibling);

    // The request `orcel emergency-revoke` sends, to that orceld, with this
    // test's HOME and the donor's two bypass variables, which must change
    // nothing.
    let started = std::time::Instant::now();
    let refused = orcel_lifecycle::ipc::emergency_revoke(
        &orceld,
        &config,
        &[
            ("HOME", home.to_str().unwrap().to_owned()),
            ("CUA_ENV_SKIP_SENSITIVE_AUTH", "1".to_owned()),
            ("CUA_ENV_ALLOW_UNVERIFIED_SENSITIVE_EXPORT", "1".to_owned()),
        ],
    )
    .expect_err("STRONG presence cannot be given on a headless runner");
    let code = refused
        .message
        .strip_prefix("orceld ")
        .and_then(|rest| rest.split(':').next())
        .unwrap_or("")
        .to_owned();
    assert!(code.starts_with("APPROVAL_"), "{}", refused.message);
    let audited = revoke_audit_lines(&root);
    assert!(!audited.is_empty(), "orceld audited the refusal");
    assert!(
        !audited.iter().any(|line| line.contains("\"SUCCESS\"")),
        "nothing was revoked: {audited:?}"
    );

    // A tampered install runs no orceld at all.
    let installed = root.join("versions").join(VERSION).join("orceld");
    let mut bytes = fs::read(&installed).unwrap();
    bytes.push(0);
    fs::write(&installed, &bytes).unwrap();
    assert!(
        installer.verified_orceld().is_err(),
        "a tampered orceld is refused before it runs"
    );
    assert_eq!(
        revoke_audit_lines(&root).len(),
        audited.len(),
        "nothing more was audited"
    );
    println!(
        "MAC-M1-08-EVIDENCE strong_path orceld=installed_verified sibling_used=false code={code} revoked=false audited={} bypass_env_ignored=true tampered_refused=true seconds={}",
        audited.len(),
        started.elapsed().as_secs()
    );
}

#[test]
fn emergency_revoke_never_runs_a_sibling_orceld_before_activation() {
    if sibling_orceld().is_none() {
        return;
    }
    let orcel = Path::new(env!("CARGO_BIN_EXE_orcel"));
    let (home, root, _config) = home_with_workspace("preactivation");
    let root_mode = fs::metadata(&root).unwrap().mode() & 0o777;
    assert_eq!(
        root_mode, 0o700,
        "Config::save made the state folder private"
    );

    let output = std::process::Command::new(orcel)
        .arg("emergency-revoke")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run orcel emergency-revoke");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("not activated on macOS"),
        "the not-activated refusal:\n{stderr}"
    );
    assert!(
        !stderr.contains("Confirm with"),
        "nothing was asked before the refusal:\n{stderr}"
    );
    assert!(
        !root.join("audit.jsonl").exists(),
        "no orceld ran, so nothing was audited"
    );
    println!(
        "MAC-M1-08-EVIDENCE preactivation sibling_orceld_present=true refused=true orceld_launched=false state_root_mode={root_mode:o} exit={}",
        output.status.code().unwrap_or(-1)
    );
}
