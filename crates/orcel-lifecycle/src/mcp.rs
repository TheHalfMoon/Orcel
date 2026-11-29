//! Supported local stdio entrypoint (`orcel mcp stdio`).
//!
//! This command launches the authoritative Orcel MCP server for local AI
//! clients without requiring any tunnel. It resolves the active verified
//! install, enforces the same per-session checks as `orcel-mcp-host`
//! (payload verification, Node.js floor, workspace policy), and spawns the
//! identical verified launch (recorded Node.js runtime plus
//! `app/orcel-mcp/dist/index.js` with the sanitized environment and the
//! matching `orceld`). Standard input and output are inherited untouched
//! because stdout is the MCP channel. No tool, schema, capability,
//! approval, or network authority is added here.
//!
//! On Windows a session binds a full-control runtime session, which only
//! the active installed `versions/<version>/orcel.exe` may hold. Clients
//! launch `orcel` from `bin` (on PATH), so that copy hands the session to
//! the verified active version's executable, as `orcel start` hands the
//! supervisor to it, with standard I/O and the environment inherited
//! (SG-000127 slice 6: `orcel mcp stdio` from `bin` failed every session
//! since SG-000095).
//!
//! The runtime session comes from the platform
//! ([`crate::platform::Platform::begin_runtime_session`]). macOS has no Full
//! User session until its Full User lease exists (MAC-M2-01), so there the
//! MCP session starts without one and passes no session id on: the Full
//! User tools refuse with the error they give without a lease, and nothing
//! pretends a session exists.

use crate::config::Config;
use crate::full_control::RuntimeSessionRecord;
use crate::install::Installer;
use crate::layout::Layout;
use crate::mcp_host::HostLaunch;
use crate::platform::MIN_NODE_MAJOR;
use crate::LifecycleError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolves the stdio launch for the active verified install.
pub fn resolve_stdio_launch(
    layout: &Layout,
    platform: &dyn crate::platform::Platform,
) -> Result<(HostLaunch, Config), LifecycleError> {
    let state = Installer::new(layout.clone(), platform).verify()?;
    let version_dir = layout.version_dir(&state.active.version);
    let node = PathBuf::from(&state.record.node_path);
    let node_version = platform.node_version(&node)?;
    if node_version.major < MIN_NODE_MAJOR {
        return Err(LifecycleError::prerequisite(format!(
            "Node.js {node_version} is older than the required {MIN_NODE_MAJOR}"
        )));
    }
    let config = Config::load(layout)?;
    config.check_workspaces_with_policy()?;
    Ok((
        HostLaunch {
            node,
            script: version_dir
                .join("app")
                .join("orcel-mcp")
                .join("dist")
                .join("index.js"),
            orceld: version_dir.join(crate::per_os::orceld_file_name()),
        },
        config,
    ))
}

/// Opens the runtime session one MCP session binds, where `platform` has
/// one, and returns the environment of its Node.js child: the sanitized
/// environment, `ORCEL_DAEMON` naming `orceld`, and the runtime session id
/// only when a session was opened. A platform without a Full User session
/// (macOS) gets no session id, so nothing downstream can mistake the
/// session for a Full User one. The caller ends the session it gets back
/// with [`end_session`].
pub fn session_environment(
    layout: &Layout,
    platform: &dyn crate::platform::Platform,
    orceld: &Path,
    config: &Config,
) -> Result<(BTreeMap<String, String>, Option<RuntimeSessionRecord>), LifecycleError> {
    let session = platform.begin_runtime_session(layout)?;
    let mut env = crate::ipc::child_environment(config);
    env.insert("ORCEL_DAEMON".into(), orceld.to_string_lossy().into_owned());
    if let Some(session) = &session {
        env.insert(
            crate::full_control::RUNTIME_SESSION_ENV.into(),
            session.session_id.clone(),
        );
    }
    Ok((env, session))
}

/// Ends the runtime session [`session_environment`] opened, if any.
pub fn end_session(layout: &Layout, session: Option<&RuntimeSessionRecord>) {
    if let Some(session) = session {
        crate::full_control::end_runtime_session(layout, &session.session_id);
    }
}

/// Runs one stdio MCP session over inherited standard I/O and returns the
/// child exit code. This function does not return normally with output;
/// callers must exit the process with the returned code.
pub fn run_stdio_session(
    launch: &HostLaunch,
    config: &Config,
    platform: &dyn crate::platform::Platform,
) -> i32 {
    let layout = match Layout::for_current_user() {
        Ok(layout) => layout,
        Err(error) => {
            eprintln!("orcel mcp stdio: {}", error.message);
            return 2;
        }
    };
    let (env, session) = match session_environment(&layout, platform, &launch.orceld, config) {
        Ok(started) => started,
        Err(error) => {
            eprintln!("orcel mcp stdio: {}", error.message);
            return 2;
        }
    };
    let status = Command::new(&launch.node)
        .arg(&launch.script)
        .env_clear()
        .envs(env)
        .status();
    end_session(&layout, session.as_ref());
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            eprintln!("orcel mcp stdio: start Node.js: {error}");
            2
        }
    }
}

/// Handles the `stdio` and `serve` actions. `stdio` runs one MCP session
/// over inherited standard I/O; `serve` starts the loopback HTTP listener.
/// Returns the child exit code. Unknown actions fail closed as usage errors
/// without touching stdio or opening any socket.
pub fn run_action(action: &str, port: Option<u16>) -> Result<i32, LifecycleError> {
    match action {
        "stdio" => {
            if port.is_some() {
                return Err(LifecycleError::usage(
                    "orcel mcp stdio takes no --port; run `orcel help`",
                ));
            }
            let layout = Layout::for_current_user()?;
            let platform = crate::host_platform();
            // macOS: say the install is not activated, before its verification fails.
            #[cfg(target_os = "macos")]
            platform.check_lifecycle_supported()?;
            let (launch, config) =
                resolve_stdio_launch(&layout, platform.as_ref()).map_err(|error| {
                    LifecycleError::state(format!("orcel mcp stdio: {}", error.message))
                })?;
            if let Some(code) = delegate_to_active(&layout, &launch.orceld, &["mcp", "stdio"])? {
                return Ok(code);
            }
            Ok(run_stdio_session(&launch, &config, platform.as_ref()))
        }
        "serve" => {
            let layout = Layout::for_current_user()?;
            let platform = crate::host_platform();
            #[cfg(target_os = "macos")]
            platform.check_lifecycle_supported()?;
            let token = std::env::var("ORCEL_LOOPBACK_TOKEN").unwrap_or_default();
            let (launch, config) = resolve_serve_launch(&layout, platform.as_ref(), port, &token)
                .map_err(|error| {
                if error.kind == crate::ErrorKind::Usage {
                    error
                } else {
                    LifecycleError::state(format!("orcel mcp serve: {}", error.message))
                }
            })?;
            let port_text = port.map(|port| port.to_string());
            let mut forwarded = vec!["mcp", "serve"];
            if let Some(port) = port_text.as_deref() {
                forwarded.extend(["--port", port]);
            }
            if let Some(code) = delegate_to_active(&layout, &launch.orceld, &forwarded)? {
                return Ok(code);
            }
            Ok(run_serve_session(&launch, &config, platform.as_ref()))
        }
        _ => Err(LifecycleError::usage(
            "unknown mcp action; run `orcel help`",
        )),
    }
}

/// Set on the handed-off child so a second hand-off fails instead of looping.
#[cfg(windows)]
const DELEGATED_ENV: &str = "ORCEL_MCP_DELEGATED";

/// Elsewhere the session runs in this process (no runtime session exists).
#[cfg(not(windows))]
fn delegate_to_active(
    _layout: &Layout,
    _verified_orceld: &std::path::Path,
    _args: &[&str],
) -> Result<Option<i32>, LifecycleError> {
    Ok(None)
}

/// When this process is not the active installed `orcel.exe`, runs that
/// verified executable with `args`, inheriting standard I/O and the
/// environment, and returns its exit code. `verified_orceld` is the
/// verified launch's `orceld`, so its directory is the active version
/// directory that `Installer::verify` just checked. `None` means this
/// process is already that executable and runs the session itself. The
/// child starts suspended inside a kill-on-close job, so the session holder
/// and its Node.js and orceld children end when this process ends, even if
/// it is killed without its standard input closing.
#[cfg(windows)]
fn delegate_to_active(
    layout: &Layout,
    verified_orceld: &std::path::Path,
    args: &[&str],
) -> Result<Option<i32>, LifecycleError> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
    let current = std::env::current_exe()
        .map_err(|error| LifecycleError::io("resolve the running orcel executable", error))?;
    if crate::lifecycle::is_installed_cli(layout, &current) {
        return Ok(None);
    }
    if std::env::var_os(DELEGATED_ENV).is_some() {
        return Err(LifecycleError::state(
            "the handed-off MCP session is not the active installed orcel executable",
        ));
    }
    let target = verified_orceld.with_file_name("orcel.exe");
    if !crate::lifecycle::is_installed_cli(layout, &target) || !target.is_file() {
        return Err(LifecycleError::state(
            "the active installed orcel executable is missing",
        ));
    }
    let job = crate::runtime::Job::kill_on_close()?;
    let mut child = Command::new(&target)
        .args(args)
        .env(DELEGATED_ENV, "1")
        .creation_flags(CREATE_SUSPENDED)
        .spawn()
        .map_err(|error| {
            LifecycleError::io("start the active installed orcel executable", error)
        })?;
    if let Err(error) = job
        .assign(crate::runtime::child_handle(&child))
        .and_then(|()| crate::runtime::resume_process(child.id()))
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let status = child.wait().map_err(|error| {
        LifecycleError::io("wait for the active installed orcel executable", error)
    })?;
    drop(job);
    Ok(Some(status.code().unwrap_or(1)))
}

/// The resolved launch for one loopback HTTP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeLaunch {
    pub node: PathBuf,
    pub script: PathBuf,
    pub orceld: PathBuf,
    pub port: Option<u16>,
    pub token: String,
}

/// Minimum loopback credential length in characters. Mirrors the Node
/// transport floor so both layers fail closed on the same weak secrets.
pub const MIN_LOOPBACK_TOKEN_CHARS: usize = 32;

/// Resolves the loopback listener launch for the active verified install.
/// The credential comes only from the caller's environment and is never
/// generated, stored, or logged here. There is no bind-address option:
/// the Node transport always binds `127.0.0.1`.
pub fn resolve_serve_launch(
    layout: &Layout,
    platform: &dyn crate::platform::Platform,
    port: Option<u16>,
    token: &str,
) -> Result<(ServeLaunch, Config), LifecycleError> {
    if port.is_some_and(|port| port == 0) {
        return Err(LifecycleError::usage(
            "orcel mcp serve --port must be from 1 to 65535",
        ));
    }
    if token.chars().count() < MIN_LOOPBACK_TOKEN_CHARS {
        return Err(LifecycleError::usage(
            "ORCEL_LOOPBACK_TOKEN of at least 32 characters is required to serve loopback MCP",
        ));
    }
    let state = Installer::new(layout.clone(), platform).verify()?;
    let version_dir = layout.version_dir(&state.active.version);
    let node = PathBuf::from(&state.record.node_path);
    let node_version = platform.node_version(&node)?;
    if node_version.major < MIN_NODE_MAJOR {
        return Err(LifecycleError::prerequisite(format!(
            "Node.js {node_version} is older than the required {MIN_NODE_MAJOR}"
        )));
    }
    let config = Config::load(layout)?;
    config.check_workspaces_with_policy()?;
    Ok((
        ServeLaunch {
            node,
            script: version_dir
                .join("app")
                .join("orcel-mcp")
                .join("dist")
                .join("entrypoints")
                .join("loopback_http.js"),
            orceld: version_dir.join(crate::per_os::orceld_file_name()),
            port,
            token: token.to_string(),
        },
        config,
    ))
}

/// Runs the loopback listener with inherited standard I/O and returns the
/// child exit code. The bound URL is reported on standard error only.
pub fn run_serve_session(
    launch: &ServeLaunch,
    config: &Config,
    platform: &dyn crate::platform::Platform,
) -> i32 {
    let layout = match Layout::for_current_user() {
        Ok(layout) => layout,
        Err(error) => {
            eprintln!("orcel mcp serve: {}", error.message);
            return 2;
        }
    };
    let (mut env, session) = match session_environment(&layout, platform, &launch.orceld, config) {
        Ok(started) => started,
        Err(error) => {
            eprintln!("orcel mcp serve: {}", error.message);
            return 2;
        }
    };
    env.insert("ORCEL_LOOPBACK_TOKEN".into(), launch.token.clone());
    if let Some(port) = launch.port {
        env.insert("ORCEL_LOOPBACK_PORT".into(), port.to_string());
    }
    let status = Command::new(&launch.node)
        .arg(&launch.script)
        .env_clear()
        .envs(env)
        .status();
    end_session(&layout, session.as_ref());
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            eprintln!("orcel mcp serve: start Node.js: {error}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WorkspaceEntry;
    use crate::install::InstallOptions;
    use crate::test_support::{release_dir, temp_dir, FakePlatform};

    fn install(version: &str, platform: &FakePlatform) -> Layout {
        let base = temp_dir("mcp-stdio");
        let layout = Layout::new(base.join("Orcel"));
        Installer::new(layout.clone(), platform)
            .install(
                &release_dir(version),
                &InstallOptions {
                    node: Some(PathBuf::from("/fake/node")),
                    add_to_path: false,
                },
            )
            .unwrap();
        let project = base.join("project");
        std::fs::create_dir_all(&project).unwrap();
        Config {
            workspaces: vec![WorkspaceEntry {
                id: "default".into(),
                root: project,
            }],
            ..Config::default()
        }
        .save(&layout)
        .unwrap();
        layout
    }

    #[test]
    fn stdio_launch_matches_the_tunnel_host_launch() {
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        let (launch, config) = resolve_stdio_launch(&layout, &platform).unwrap();
        let version_dir = layout.version_dir("0.2.0");
        assert_eq!(
            launch.script,
            version_dir
                .join("app")
                .join("orcel-mcp")
                .join("dist")
                .join("index.js")
        );
        assert_eq!(
            launch.orceld,
            version_dir.join(if cfg!(windows) {
                "orceld.exe"
            } else {
                "orceld"
            })
        );
        assert_eq!(config.default_workspace(), Some("default"));
        let exe = version_dir.join(crate::per_os::mcp_host_file_name());
        let (host_launch, _) = crate::mcp_host::resolve(&exe, &platform).unwrap();
        assert_eq!(launch, host_launch);
    }

    #[test]
    fn tampered_payload_fails_closed() {
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        std::fs::write(
            layout
                .version_dir("0.2.0")
                .join("app/orcel-mcp/dist/index.js"),
            b"replaced",
        )
        .unwrap();
        assert!(resolve_stdio_launch(&layout, &platform).is_err());
    }

    #[test]
    fn missing_workspaces_and_old_node_fail_closed() {
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        Config::default().save(&layout).unwrap();
        assert!(resolve_stdio_launch(&layout, &platform).is_err());
        let layout = install("0.2.0", &platform);
        let old_node = FakePlatform {
            node_major: 18,
            ..FakePlatform::default()
        };
        assert!(resolve_stdio_launch(&layout, &old_node).is_err());
    }

    fn session_record(layout: &Layout) -> PathBuf {
        crate::full_control::session_record_path(layout)
    }

    #[test]
    fn the_default_runtime_session_is_the_windows_one_and_fails_closed_here() {
        // The trait's default (Windows and every platform without an
        // override) is the real SG-000095 session, which only the active
        // installed orcel executable may hold; this test binary is not it.
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        let (launch, config) = resolve_stdio_launch(&layout, &platform).unwrap();
        let error = session_environment(&layout, &platform, &launch.orceld, &config).unwrap_err();
        let expected = if cfg!(windows) {
            "full-control runtime sessions require the active installed orcel executable"
        } else {
            "Full User runtime sessions are available only on Windows"
        };
        assert_eq!(error.message, expected);
        assert!(!session_record(&layout).exists());
    }

    #[test]
    fn a_full_user_session_id_is_passed_on_where_one_is_opened() {
        let record = crate::full_control::RuntimeSessionRecord {
            schema: crate::full_control::RUNTIME_SESSION_SCHEMA.into(),
            session_id: "orcel-session-test".into(),
            owner_pid: 1,
            owner_creation_time: 1,
            owner_image: "orcel".into(),
            started_at_ms: 1,
        };
        let platform = FakePlatform {
            runtime_session: Some(Some(record.clone())),
            ..FakePlatform::default()
        };
        let layout = install("0.2.0", &platform);
        let (launch, config) = resolve_stdio_launch(&layout, &platform).unwrap();
        let (env, session) =
            session_environment(&layout, &platform, &launch.orceld, &config).unwrap();
        assert_eq!(session, Some(record));
        assert_eq!(
            env.get(crate::full_control::RUNTIME_SESSION_ENV)
                .map(String::as_str),
            Some("orcel-session-test")
        );
        assert_eq!(
            env.get("ORCEL_DAEMON").map(String::as_str),
            Some(launch.orceld.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn a_platform_without_a_full_user_session_starts_without_one() {
        // macOS until MAC-M2-01: no session is opened, recorded or named.
        let platform = FakePlatform {
            runtime_session: Some(None),
            ..FakePlatform::default()
        };
        let layout = install("0.2.0", &platform);
        let (launch, config) = resolve_stdio_launch(&layout, &platform).unwrap();
        let (env, session) =
            session_environment(&layout, &platform, &launch.orceld, &config).unwrap();
        assert_eq!(session, None);
        assert!(!env.contains_key(crate::full_control::RUNTIME_SESSION_ENV));
        assert_eq!(
            env.get("ORCEL_DAEMON").map(String::as_str),
            Some(launch.orceld.to_string_lossy().as_ref())
        );
        assert!(!session_record(&layout).exists());
        end_session(&layout, session.as_ref());
    }

    #[test]
    fn unknown_action_fails_closed_as_usage() {
        let error = run_action("http", None).unwrap_err();
        assert_eq!(error.kind, crate::ErrorKind::Usage);
    }

    #[test]
    fn serve_launch_points_at_the_loopback_entrypoint() {
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        let token = "0123456789abcdef0123456789abcdef";
        let (launch, _) = resolve_serve_launch(&layout, &platform, Some(8080), token).unwrap();
        assert_eq!(
            launch.script,
            layout
                .version_dir("0.2.0")
                .join("app/orcel-mcp/dist/entrypoints/loopback_http.js")
        );
        assert_eq!(
            launch.orceld,
            layout.version_dir("0.2.0").join(if cfg!(windows) {
                "orceld.exe"
            } else {
                "orceld"
            })
        );
        assert_eq!(launch.port, Some(8080));
        assert_eq!(launch.token, token);
    }

    #[test]
    fn serve_without_credential_zero_port_or_tampering_fails_closed() {
        let platform = FakePlatform::default();
        let layout = install("0.2.0", &platform);
        let token = "0123456789abcdef0123456789abcdef";
        assert!(resolve_serve_launch(&layout, &platform, None, "").is_err());
        assert!(resolve_serve_launch(&layout, &platform, None, "short").is_err());
        assert!(resolve_serve_launch(&layout, &platform, Some(0), token).is_err());
        std::fs::write(
            layout
                .version_dir("0.2.0")
                .join("app/orcel-mcp/dist/index.js"),
            b"replaced",
        )
        .unwrap();
        assert!(resolve_serve_launch(&layout, &platform, None, token).is_err());
    }
}
