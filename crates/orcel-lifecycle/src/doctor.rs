//! `orcel doctor`: inspects real installation, configuration, runtime, and
//! state. Every check reports what was actually observed; a check that could
//! not run is `unknown`, never `pass`. Doctor does not change configuration,
//! approvals, or trust. Its IPC probe is an ordinary read-only
//! `system.status/get` request and is recorded in the audit log like any
//! other request.

use crate::config::{self, Config};
use crate::install::Installer;
use crate::layout::{InstallRecord, Layout};
use crate::per_os::Os;
use crate::platform::{OsVersion, Platform, MIN_MACOS_MAJOR, MIN_NODE_MAJOR, MIN_WINDOWS_BUILD};
use crate::LifecycleError;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

/// Repairing the install records a Node.js runtime again: `<node.exe>` on
/// Windows (the exact earlier text), `<node>` on macOS.
fn node_fix(os: Os) -> String {
    format!(
        "point Orcel at a current one with `orcel install --source <release-dir> --node <{}>`, \
         using the extracted release of the installed version",
        os.executable_name("node")
    )
}

/// The OS version check: the Windows build on Windows, the macOS product
/// version (`sw_vers`) against the documented floor on macOS. A version that
/// could not be read fails; nothing passes unread.
fn platform_check(version: Result<OsVersion, LifecycleError>) -> Check {
    match version {
        Ok(OsVersion::Windows { build }) if build >= MIN_WINDOWS_BUILD => check(
            "platform",
            CheckStatus::Pass,
            format!("Windows build {build}"),
        ),
        Ok(OsVersion::Windows { build }) => check(
            "platform",
            CheckStatus::Fail,
            format!("Windows build {build} is older than {MIN_WINDOWS_BUILD}"),
        ),
        Ok(OsVersion::MacOs { version, major }) if major >= MIN_MACOS_MAJOR => {
            check("platform", CheckStatus::Pass, format!("macOS {version}"))
        }
        Ok(OsVersion::MacOs { version, .. }) => check(
            "platform",
            CheckStatus::Fail,
            format!("macOS {version} is older than the supported minimum macOS {MIN_MACOS_MAJOR}"),
        ),
        Err(error) => check("platform", CheckStatus::Fail, error.message),
    }
}

/// What an avoidable elevation is called on each OS.
fn elevated_detail(os: Os) -> &'static str {
    match os {
        Os::MacOs => "running as root; run Orcel as your own user, since the install is per user",
        Os::Windows | Os::Linux | Os::Other => {
            "running elevated from a split-token administrator; use a normal prompt"
        }
    }
}

/// How the install tree is kept private: the owner-only DACL on Windows,
/// owner-only mode bits on macOS.
fn tree_protection(os: Os) -> &'static str {
    match os {
        Os::MacOs => "owner-only permissions",
        Os::Windows | Os::Linux | Os::Other => "owner-only ACL",
    }
}

/// What doctor says of the ChatGPT tunnel and its supervised client on macOS,
/// where neither runs yet. Neither is checked there, so both are `unknown`.
const MACOS_NO_TUNNEL: &str =
    "macOS doesn't support the ChatGPT tunnel yet; local MCP clients don't need it";
const MACOS_NO_SUPERVISOR: &str = "macOS doesn't run the supervised tunnel client yet, so there \
                                   is no process to check; local MCP clients start orceld \
                                   themselves";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<Check>,
}

fn check(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// Checks that every line of a JSONL state file parses. This is a parse
/// check only; checksum chains are verified by `orceld` when it loads them.
fn jsonl_parses(path: &Path) -> Result<usize, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut count = 0;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        serde_json::from_str::<serde_json::Value>(line)
            .map_err(|error| format!("line {}: {error}", index + 1))?;
        count += 1;
    }
    Ok(count)
}

/// Whether earlier state is waiting on a person's decision, which stops `orceld` from starting.
fn legacy_state(layout: &Layout) -> Check {
    use orcel_platform::legacy::{examine, legacy_root_from, LegacyState};
    let Some(legacy) = legacy_root_from(&|name| std::env::var_os(name)) else {
        return check(
            "legacy_state",
            CheckStatus::Pass,
            "no earlier state location",
        );
    };
    match examine(&legacy, &layout.root) {
        LegacyState::None => check("legacy_state", CheckStatus::Pass, "no earlier state to decide on"),
        LegacyState::Decided(decision) => {
            check("legacy_state", CheckStatus::Pass, format!("decided: {decision}"))
        }
        LegacyState::Undecided(_) => check(
            "legacy_state",
            CheckStatus::Fail,
            format!(
                "earlier state is at {}, undecided, so orceld won't start; run `orcel state status`",
                legacy.display()
            ),
        ),
        LegacyState::Unreadable(path, error) => check(
            "legacy_state",
            CheckStatus::Fail,
            format!("{} can't be read: {error}; run `orcel state status`", path.display()),
        ),
    }
}

/// Verifies the approval ledger's whole hash chain, not just its JSON syntax.
fn approval_history(path: &Path) -> Check {
    use orcel_approval::ApprovalLedgerStatus;
    let inspection = orcel_approval::inspect_approval_ledger(path);
    match inspection.status {
        ApprovalLedgerStatus::Missing => {
            check("approval_history", CheckStatus::Pass, "no records yet")
        }
        ApprovalLedgerStatus::Verified => check(
            "approval_history",
            CheckStatus::Pass,
            format!("{} record(s) verify", inspection.verified_records),
        ),
        ApprovalLedgerStatus::Corrupt => check(
            "approval_history",
            CheckStatus::Fail,
            format!("approvals are blocked: {}", inspection.detail),
        ),
        ApprovalLedgerStatus::Busy => check(
            "approval_history",
            CheckStatus::Warn,
            "another Orcel process held the approval ledger; rerun doctor",
        ),
        ApprovalLedgerStatus::Unreadable => check(
            "approval_history",
            CheckStatus::Fail,
            format!("the approval ledger cannot be read: {}", inspection.detail),
        ),
    }
}

/// Runs every check with the approval ledger at its layout-relative path
/// (tests only; the CLI passes the brokers' ledger path).
#[cfg(test)]
pub fn run(layout: &Layout, platform: &dyn Platform) -> DoctorReport {
    run_with_approval_history(
        layout,
        platform,
        &layout.root.join("approval-history.jsonl"),
    )
}

/// Runs every check, verifying the approval ledger at `approval_path` (the
/// CLI passes the brokers' `default_approval_history_path`).
pub fn run_with_approval_history(
    layout: &Layout,
    platform: &dyn Platform,
    approval_path: &Path,
) -> DoctorReport {
    let mut checks = Vec::new();
    let os = platform.os();

    checks.push(platform_check(platform.os_version()));
    checks.push(match platform.is_avoidably_elevated() {
        Ok(false) => check("elevation", CheckStatus::Pass, "no avoidable elevation"),
        Ok(true) => check("elevation", CheckStatus::Fail, elevated_detail(os)),
        Err(error) => check("elevation", CheckStatus::Unknown, error.message),
    });

    let installed = Installer::new(layout.clone(), platform).verify();
    let active_version = match &installed {
        Ok(state) => {
            checks.push(check(
                "install_integrity",
                CheckStatus::Pass,
                format!(
                    "Orcel {} verified: pointer, {} payload files, CLI copy, {}",
                    state.active.version,
                    state.manifest.files.len(),
                    tree_protection(os)
                ),
            ));
            Some(state.active.version.clone())
        }
        Err(error) => {
            // A same-version install repairs the payload, but it reads both records first, so
            // it can't repair one it can't read.
            let records = (
                crate::layout::read_current(layout),
                crate::layout::read_install(layout),
            );
            let next = match records {
                _ if error.kind == crate::ErrorKind::NotInstalled => {
                    "; install it with `orcel install` from the extracted release".to_owned()
                }
                (Ok(Some(current)), Ok(_)) => format!(
                    "; repair it with `orcel install --source <release-dir>` using the extracted \
                     release of Orcel {}",
                    current.version
                ),
                _ => String::new(),
            };
            checks.push(check(
                "install_integrity",
                CheckStatus::Fail,
                format!("{}{next}", error.message),
            ));
            None
        }
    };
    let cli = env!("CARGO_PKG_VERSION");
    checks.push(match &active_version {
        Some(active) if active == cli => check(
            "version_consistency",
            CheckStatus::Pass,
            format!("CLI {cli}"),
        ),
        Some(active) => check(
            "version_consistency",
            CheckStatus::Warn,
            format!("this orcel CLI is {cli} but the installed version is {active}"),
        ),
        None => check("version_consistency", CheckStatus::Unknown, "not installed"),
    });

    let record: Option<InstallRecord> = crate::layout::read_install(layout).ok().flatten();
    checks.push(match &record {
        Some(record) => match platform.node_version(Path::new(&record.node_path)) {
            Ok(version) if version.major >= MIN_NODE_MAJOR => check(
                "node_runtime",
                CheckStatus::Pass,
                format!("Node.js {version} at {}", record.node_path),
            ),
            Ok(version) => check(
                "node_runtime",
                CheckStatus::Fail,
                format!(
                    "Node.js {version} at {} is older than {MIN_NODE_MAJOR}; {}",
                    record.node_path,
                    node_fix(os)
                ),
            ),
            Err(error) => check(
                "node_runtime",
                CheckStatus::Fail,
                format!("{} ({}); {}", error.message, record.node_path, node_fix(os)),
            ),
        },
        None => check("node_runtime", CheckStatus::Unknown, "no install record"),
    });

    let config = Config::load(layout);
    let workspaces_ok = match &config {
        Ok(config) => match config.check_workspaces_with_policy() {
            Ok(()) => {
                checks.push(check(
                    "workspaces",
                    CheckStatus::Pass,
                    format!(
                        "{} workspace(s) admitted by the policy kernel",
                        config.workspaces.len()
                    ),
                ));
                true
            }
            Err(error) => {
                checks.push(check("workspaces", CheckStatus::Fail, error.message));
                false
            }
        },
        Err(error) => {
            checks.push(check(
                "configuration",
                CheckStatus::Fail,
                error.message.clone(),
            ));
            false
        }
    };

    // The tunnel only carries ChatGPT; local MCP clients start Orcel themselves, so an
    // unconfigured tunnel is a choice, not a fault.
    let tunnel_unset = matches!(&config, Ok(config) if config.tunnel.is_none());
    if os == Os::MacOs {
        checks.push(check(
            "tunnel_configuration",
            CheckStatus::Unknown,
            MACOS_NO_TUNNEL,
        ));
        checks.push(check(
            "process_health",
            CheckStatus::Unknown,
            MACOS_NO_SUPERVISOR,
        ));
    } else {
        checks.push(match (&config, &active_version) {
            (Ok(_), _) if tunnel_unset => check(
                "tunnel_configuration",
                CheckStatus::Warn,
                "not configured. It's optional: only ChatGPT over the tunnel needs it \
             (`orcel tunnel setup`); local MCP clients don't",
            ),
            (Ok(config), Some(version)) => match config::tunnel_config(layout, config, version) {
                Ok(tunnel) => check(
                    "tunnel_configuration",
                    CheckStatus::Pass,
                    format!(
                        "tunnel {} with client {}; runtime key supplied by file reference",
                        tunnel.tunnel_id,
                        tunnel.tunnel_client.display()
                    ),
                ),
                Err(error) => check("tunnel_configuration", CheckStatus::Fail, error.message),
            },
            _ => check(
                "tunnel_configuration",
                CheckStatus::Unknown,
                "requires a verified install and a readable configuration",
            ),
        });

        match crate::lifecycle::status(layout) {
            Ok(status) => {
                // Only with no record at all: a stale one still deserves its WARN.
                let idle = tunnel_unset
                    && status.state == crate::lifecycle::RunState::NotRunning
                    && !layout.supervisor_record().exists();
                let (process, health) = match status.state {
                    crate::lifecycle::RunState::Running => (CheckStatus::Pass, CheckStatus::Pass),
                    crate::lifecycle::RunState::Degraded => (CheckStatus::Warn, CheckStatus::Warn),
                    _ if idle => (CheckStatus::Pass, CheckStatus::Unknown),
                    crate::lifecycle::RunState::NotRunning => {
                        (CheckStatus::Warn, CheckStatus::Unknown)
                    }
                };
                checks.push(check(
                    "process_health",
                    process,
                    if idle {
                        format!(
                            "the ChatGPT tunnel isn't running and isn't configured, so nothing \
                         should be ({})",
                            status.detail
                        )
                    } else {
                        status.detail.clone()
                    },
                ));
                checks.push(check(
                    "tunnel_health",
                    health,
                    match (&status.health_url, status.health_status) {
                        (Some(url), Some(code)) => format!("{url} answered {code}"),
                        (Some(url), None) => format!("{url} did not answer"),
                        _ if idle => "no tunnel to check".into(),
                        _ => "no health URL published".into(),
                    },
                ));
                // The process checks see the client only, which runs on while its
                // host refuses everything.
                if let Some(refusal) = status.host_refusal {
                    checks.push(check(
                        "mcp_host",
                        CheckStatus::Fail,
                        crate::lifecycle::describe_host_refusal(layout, &refusal),
                    ));
                }
                if let Some(last) = status.last_exit {
                    checks.push(check(
                        "last_exit",
                        CheckStatus::Warn,
                        format!("{} (exit code {:?})", last.reason, last.exit_code),
                    ));
                }
            }
            Err(error) => checks.push(check("process_health", CheckStatus::Unknown, error.message)),
        }
    }

    checks.push(match (&config, &active_version, workspaces_ok) {
        (Ok(config), Some(version), true) => {
            let orceld = layout
                .version_dir(version)
                .join(crate::per_os::orceld_file_name());
            let workspace = config.default_workspace().unwrap_or("default").to_string();
            let request =
                crate::ipc::request(&workspace, "system.status", "get", serde_json::json!({}));
            match crate::ipc::call(&orceld, config, &request, Duration::from_secs(20)) {
                Ok(response) => match crate::ipc::expect_ok(&response) {
                    Ok(result) if result.get("name").and_then(|v| v.as_str()) == Some("orceld") => {
                        check(
                            "ipc",
                            CheckStatus::Pass,
                            format!(
                                "orceld {} answered system.status",
                                result
                                    .get("version")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("?")
                            ),
                        )
                    }
                    Ok(_) => check("ipc", CheckStatus::Fail, "unexpected system.status result"),
                    Err(error) => check("ipc", CheckStatus::Fail, error.message),
                },
                Err(error) => check("ipc", CheckStatus::Fail, error.message),
            }
        }
        _ => check(
            "ipc",
            CheckStatus::Unknown,
            "requires a verified install and admitted workspaces",
        ),
    });

    checks.push(approval_surface());

    // The supervised runtime and every orceld probe receive the sanitized
    // environment, which drops state-path overrides, so the runtime always
    // uses the default files inspected below.
    let overrides = orcel_policy::protected_state::PROTECTED_STATE_OVERRIDES
        .iter()
        .filter(|name| std::env::var_os(name).is_some())
        .copied()
        .collect::<Vec<_>>();
    checks.push(if overrides.is_empty() {
        check("state_locations", CheckStatus::Pass, "default Orcel state files")
    } else {
        check(
            "state_locations",
            CheckStatus::Warn,
            format!(
                "{} set in this shell; the supervised runtime does not receive these overrides and uses the default files checked below",
                overrides.join(", ")
            ),
        )
    });

    checks.push(legacy_state(layout));
    checks.push(approval_history(approval_path));
    for (name, store) in [
        ("trust_state", orcel_platform::stores::TRUST),
        ("audit_log", orcel_platform::stores::AUDIT),
    ] {
        let path = store.path(&layout.root);
        checks.push(if !path.exists() {
            check(name, CheckStatus::Pass, "no records yet")
        } else {
            match jsonl_parses(&path) {
                Ok(count) => check(name, CheckStatus::Pass, format!("{count} record(s) parse")),
                Err(error) => check(name, CheckStatus::Fail, error),
            }
        });
    }

    checks.push(match crate::update::read_marker(layout) {
        Ok(None) => check("update_state", CheckStatus::Pass, "no pending or failed update"),
        Ok(Some(marker)) => match marker.state {
            crate::update::UpdateState::Pending => check(
                "update_state",
                CheckStatus::Fail,
                format!(
                    "an update from {} to {} was interrupted; the active version is verified above; run `orcel rollback` or repeat `orcel update`",
                    marker.from, marker.to
                ),
            ),
            crate::update::UpdateState::Failed => check(
                "update_state",
                CheckStatus::Warn,
                // Not "restored": when restoring failed too, the marker says the same. The
                // integrity check above says what is active.
                format!(
                    "the update from {} to {} failed: {}",
                    marker.from,
                    marker.to,
                    marker.reason.unwrap_or_default()
                ),
            ),
        },
        Err(error) => check("update_state", CheckStatus::Fail, error.message),
    });

    checks.push(match &record {
        Some(record) => match &record.previous {
            Some(previous) if layout.version_dir(previous).is_dir() => check(
                "recovery",
                CheckStatus::Pass,
                format!("previous version {previous} retained for rollback"),
            ),
            Some(previous) => check(
                "recovery",
                CheckStatus::Warn,
                format!("previous version {previous} is recorded but missing"),
            ),
            None => check(
                "recovery",
                CheckStatus::Pass,
                "no previous version recorded",
            ),
        },
        None => check("recovery", CheckStatus::Unknown, "no install record"),
    });

    // SG-000070 client integration readiness. These checks only read state:
    // they never print credentials, tokens, or keys, and never change
    // configuration, trust, or remote authority.
    checks.push(match crate::mcp::resolve_stdio_launch(layout, platform) {
        Ok((launch, _)) if launch.script.is_file() && launch.orceld.is_file() => check(
            "mcp_stdio_entrypoint",
            CheckStatus::Pass,
            "`orcel mcp stdio` resolves to the verified MCP server and orceld for local clients (Claude, Codex, Vibe Code, generic MCP)",
        ),
        Ok(_) => check(
            "mcp_stdio_entrypoint",
            CheckStatus::Fail,
            "the verified install is missing the MCP server or orceld",
        ),
        Err(error) => check("mcp_stdio_entrypoint", CheckStatus::Fail, error.message),
    });
    checks.push(remote_integration_check(layout));

    let retained = layout
        .retained_data()
        .into_iter()
        .filter(|path| path.exists())
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>();
    checks.push(check(
        "retained_data",
        CheckStatus::Pass,
        if retained.is_empty() {
            "none".to_string()
        } else {
            retained.join("; ")
        },
    ));

    DoctorReport {
        healthy: !checks.iter().any(|check| check.status == CheckStatus::Fail),
        checks,
    }
}

/// Reports whether remote access is enabled and paired, naming only the
/// relay origin. It never reads or prints the device key or any token.
fn remote_integration_check(layout: &Layout) -> Check {
    let uplink = crate::remote::uplink_config_path(layout);
    if !uplink.exists() {
        return check(
            "remote_integration",
            CheckStatus::Pass,
            "remote access is not enabled; only local clients can connect",
        );
    }
    let parsed = std::fs::read(&uplink)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    match parsed {
        Some(record) => {
            let origin = record
                .get("relayOrigin")
                .and_then(serde_json::Value::as_str)
                .filter(|origin| {
                    origin.starts_with("https://") || origin.starts_with("http://127.0.0.1:")
                })
                .unwrap_or("an unrecognized relay");
            let paired = record
                .get("connections")
                .and_then(serde_json::Value::as_array)
                .map(|connections| !connections.is_empty())
                .unwrap_or(false);
            check(
                "remote_integration",
                if paired {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                },
                if paired {
                    format!("remote access is paired with {origin}; every remote call still needs a local remote-session lease")
                } else {
                    format!("remote access is enabled for {origin} but no connection is paired yet")
                },
            )
        }
        None => check(
            "remote_integration",
            CheckStatus::Fail,
            "the remote uplink record is unreadable; re-enable remote access",
        ),
    }
}

/// The approval surface of this build's OS. On Windows and macOS the
/// broker's presence availability is queried (on macOS: a graphical login
/// session, and LocalAuthentication able to evaluate, which never prompts);
/// the real approval ledger is not loaded.
#[cfg(any(windows, target_os = "macos"))]
fn approval_surface() -> Check {
    let broker = orcel_approval::LocalApprovalBroker::with_path(
        std::env::temp_dir().join(format!("orcel-doctor-{}.jsonl", crate::nonce())),
    );
    approval_surface_check(
        Os::CURRENT,
        broker.presence_available(),
        broker.presence_method(),
    )
}

#[cfg(not(any(windows, target_os = "macos")))]
fn approval_surface() -> Check {
    check(
        "approval_surface",
        CheckStatus::Unknown,
        "the approval surface is available on Windows only",
    )
}

/// What doctor reports of the approval surface, from the broker's answer.
/// The Windows text is the exact earlier one. On macOS the SOFT alert and the
/// LocalAuthentication STRONG check exist (MACOS_M0_READINESS.md matrix row
/// 6), but the macOS Full User lease (MAC-M2-01) does not, so doctor says
/// that desktop control is refused there.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
fn approval_surface_check(os: Os, available: bool, method: &str) -> Check {
    let local = os.presence_method();
    match (os, available) {
        (Os::MacOs, true) => check(
            "approval_surface",
            CheckStatus::Pass,
            format!(
                "SOFT prompts are macOS system alerts; STRONG presence with {local} is available \
                 in this login session. The Full User lease isn't available on macOS yet (M2), \
                 so Full User desktop control is refused"
            ),
        ),
        (Os::MacOs, false) => check(
            "approval_surface",
            CheckStatus::Warn,
            format!(
                "STRONG presence with {local} is unavailable (no graphical login session, or \
                 neither Touch ID nor a login password can be used); STRONG-class operations \
                 will fail closed. The Full User lease isn't available on macOS yet (M2)"
            ),
        ),
        (_, true) => check(
            "approval_surface",
            CheckStatus::Pass,
            format!(
                "SOFT prompts use the interactive desktop; STRONG presence via {method} is available"
            ),
        ),
        (_, false) => check(
            "approval_surface",
            CheckStatus::Warn,
            format!(
                "STRONG presence via {method} is unavailable; STRONG-class operations will fail closed"
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{temp_dir, FakePlatform};

    #[test]
    fn remote_integration_reports_state_without_secrets() {
        let layout = Layout::new(temp_dir("doctor-remote"));
        let absent = remote_integration_check(&layout);
        assert_eq!(absent.status, CheckStatus::Pass);
        assert!(absent.detail.contains("not enabled"));

        let path = crate::remote::uplink_config_path(&layout);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let secret = "PRIVATE-KEY-MATERIAL-MUST-NOT-PRINT";
        std::fs::write(
            &path,
            format!(
                r#"{{"relayOrigin":"https://relay.example.com","identity":{{}},"privateKeyJwkBase64":"{secret}","connections":[]}}"#
            ),
        )
        .unwrap();
        let unpaired = remote_integration_check(&layout);
        assert_eq!(unpaired.status, CheckStatus::Warn);
        assert!(unpaired.detail.contains("https://relay.example.com"));
        assert!(!unpaired.detail.contains(secret));

        std::fs::write(
            &path,
            format!(
                r#"{{"relayOrigin":"https://relay.example.com","identity":{{}},"privateKeyJwkBase64":"{secret}","connections":[{{"remoteConnectionId":"rc"}}]}}"#
            ),
        )
        .unwrap();
        let paired = remote_integration_check(&layout);
        assert_eq!(paired.status, CheckStatus::Pass);
        assert!(paired.detail.contains("remote-session lease"));
        assert!(!paired.detail.contains(secret));

        std::fs::write(
            &path,
            format!(r#"{{"relayOrigin":"javascript:{secret}","connections":[1]}}"#),
        )
        .unwrap();
        let odd = remote_integration_check(&layout);
        assert!(odd.detail.contains("an unrecognized relay"));
        assert!(!odd.detail.contains(secret));

        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(remote_integration_check(&layout).status, CheckStatus::Fail);
    }

    #[test]
    fn uninstalled_root_fails_integrity_without_claiming_health() {
        let layout = Layout::new(temp_dir("doctor").join("Orcel"));
        let report = run(&layout, &FakePlatform::default());
        assert!(!report.healthy);
        let integrity = report
            .checks
            .iter()
            .find(|check| check.name == "install_integrity")
            .unwrap();
        assert_eq!(integrity.status, CheckStatus::Fail);
        let ipc = report
            .checks
            .iter()
            .find(|check| check.name == "ipc")
            .unwrap();
        assert_eq!(ipc.status, CheckStatus::Unknown);
        assert!(!report
            .checks
            .iter()
            .any(|check| check.name == "ipc" && check.status == CheckStatus::Pass));
    }

    #[test]
    fn an_unconfigured_tunnel_is_optional_and_failures_name_a_fix() {
        let layout = Layout::new(temp_dir("doctor-local-only").join("Orcel"));
        let report = run(&layout, &FakePlatform::default());
        let named = |name: &str| {
            report
                .checks
                .iter()
                .find(|check| check.name == name)
                .unwrap()
                .clone()
        };
        // Local MCP needs no tunnel, so its absence alone never fails doctor.
        let tunnel = named("tunnel_configuration");
        assert_eq!(tunnel.status, CheckStatus::Warn);
        assert!(tunnel.detail.contains("optional"), "{}", tunnel.detail);
        let integrity = named("install_integrity");
        assert_eq!(integrity.status, CheckStatus::Fail);
        assert!(
            integrity.detail.contains("`orcel install`"),
            "{}",
            integrity.detail
        );
    }

    #[test]
    fn approval_history_check_verifies_the_chain_not_just_json() {
        let layout = Layout::new(temp_dir("doctor-approvals").join("Orcel"));
        let path = layout.root.join("approval-history.jsonl");
        assert_eq!(approval_history(&path).status, CheckStatus::Pass);
        std::fs::create_dir_all(&layout.root).unwrap();
        // Well-formed JSON that is not a verifiable approval chain.
        std::fs::write(&path, b"{\"schema\":\"orcel-approval-ledger-v3\"}\n").unwrap();
        let corrupt = approval_history(&path);
        assert_eq!(corrupt.status, CheckStatus::Fail);
        assert!(corrupt.detail.contains("orcel approvals recover"));
    }

    /// SG-000135 OB-09: a supervisor without a record is not "not running", and
    /// a refusal of the MCP host is no check while no client runs (the Windows
    /// runtime test has the one that fails the doctor).
    #[cfg(windows)]
    #[test]
    fn ob09_an_unrecorded_supervisor_is_shown_and_a_lone_refusal_is_not() {
        use crate::runtime::{stop_event_name, StopEvent};
        let layout = Layout::new(temp_dir("doctor-host").join("Orcel"));
        let named = |name: &str| {
            let report = run(&layout, &FakePlatform::default());
            report.checks.into_iter().find(|check| check.name == name)
        };
        assert_eq!(named("process_health").unwrap().status, CheckStatus::Pass);
        crate::lifecycle::record_host_refusal(&layout, "because");
        assert!(named("mcp_host").is_none());
        let event = StopEvent::create(&stop_event_name(&layout.root)).unwrap();
        let process = named("process_health").unwrap();
        assert_eq!(process.status, CheckStatus::Warn);
        assert!(process.detail.contains("without a record"));
        drop(event);
    }

    fn named(report: &DoctorReport, name: &str) -> Check {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .cloned()
            .unwrap_or_else(|| check("missing", CheckStatus::Fail, name.to_owned()))
    }

    /// Windows keeps its exact earlier words: the build check, the elevation
    /// refusal, the Node.js repair hint and the approval surface.
    #[test]
    fn windows_doctor_wording_is_unchanged() {
        assert_eq!(
            node_fix(Os::Windows),
            "point Orcel at a current one with `orcel install --source <release-dir> --node \
             <node.exe>`, using the extracted release of the installed version"
        );
        assert_eq!(tree_protection(Os::Windows), "owner-only ACL");
        let layout = Layout::new(temp_dir("doctor-windows").join("Orcel"));
        let report = run(&layout, &FakePlatform::default());
        let platform = named(&report, "platform");
        assert_eq!(platform.status, CheckStatus::Pass);
        assert_eq!(platform.detail, "Windows build 22631");
        let old = run(
            &layout,
            &FakePlatform {
                build: 17_134,
                elevated: true,
                ..FakePlatform::default()
            },
        );
        let platform = named(&old, "platform");
        assert_eq!(platform.status, CheckStatus::Fail);
        assert_eq!(platform.detail, "Windows build 17134 is older than 17763");
        let elevation = named(&old, "elevation");
        assert_eq!(elevation.status, CheckStatus::Fail);
        assert_eq!(
            elevation.detail,
            "running elevated from a split-token administrator; use a normal prompt"
        );
        // The tunnel checks are Windows's own: an unconfigured tunnel warns.
        assert_eq!(
            named(&report, "tunnel_configuration").status,
            CheckStatus::Warn
        );
        let pass = approval_surface_check(Os::Windows, true, "windows-hello");
        assert_eq!(pass.status, CheckStatus::Pass);
        assert_eq!(
            pass.detail,
            "SOFT prompts use the interactive desktop; STRONG presence via windows-hello is available"
        );
        let warn = approval_surface_check(Os::Windows, false, "windows-hello");
        assert_eq!(warn.status, CheckStatus::Warn);
        assert_eq!(
            warn.detail,
            "STRONG presence via windows-hello is unavailable; STRONG-class operations will fail closed"
        );
    }

    /// macOS: the version from `sw_vers` against the macOS 15 floor, its own
    /// words for root, the tree and Node.js, the tunnel reported as not
    /// supported (never passing), and approvals that say the Full User lease
    /// isn't there yet.
    #[test]
    fn macos_doctor_checks_its_own_version_and_says_what_it_lacks() {
        let mac = |version: &str, elevated: bool| FakePlatform {
            os: Os::MacOs,
            macos_version: version.into(),
            elevated,
            ..FakePlatform::default()
        };
        let layout = Layout::new(temp_dir("doctor-macos").join("Orcel"));
        let report = run(&layout, &mac("15.8.2", false));
        let platform = named(&report, "platform");
        assert_eq!(platform.status, CheckStatus::Pass);
        assert_eq!(platform.detail, "macOS 15.8.2");
        assert_eq!(named(&report, "elevation").status, CheckStatus::Pass);
        for name in ["tunnel_configuration", "process_health"] {
            let tunnel = named(&report, name);
            assert_eq!(tunnel.status, CheckStatus::Unknown, "{name}");
            assert!(
                tunnel.detail.starts_with("macOS doesn't"),
                "{}",
                tunnel.detail
            );
        }
        assert!(report
            .checks
            .iter()
            .all(|check| !matches!(check.name, "tunnel_health" | "mcp_host" | "last_exit")));

        let old = run(&layout, &mac("14.6", true));
        let platform = named(&old, "platform");
        assert_eq!(platform.status, CheckStatus::Fail);
        assert_eq!(
            platform.detail,
            "macOS 14.6 is older than the supported minimum macOS 15"
        );
        let elevation = named(&old, "elevation");
        assert_eq!(elevation.status, CheckStatus::Fail);
        assert!(elevation.detail.contains("root"), "{}", elevation.detail);
        assert!(!old.healthy);

        // A version that cannot be read fails; it never passes.
        let unreadable = run(&layout, &mac("fifteen", false));
        assert_eq!(named(&unreadable, "platform").status, CheckStatus::Fail);

        assert_eq!(tree_protection(Os::MacOs), "owner-only permissions");
        assert!(node_fix(Os::MacOs).contains("--node <node>`"));
        for available in [true, false] {
            let surface =
                approval_surface_check(Os::MacOs, available, "macos-local-authentication");
            assert!(
                surface.detail.contains("Full User lease"),
                "{}",
                surface.detail
            );
            assert!(
                surface.detail.contains("LocalAuthentication"),
                "{}",
                surface.detail
            );
            assert!(!surface.detail.contains("Windows"), "{}", surface.detail);
            assert_eq!(
                surface.status,
                if available {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                }
            );
        }
        for text in [
            elevated_detail(Os::MacOs),
            MACOS_NO_TUNNEL,
            MACOS_NO_SUPERVISOR,
        ] {
            assert!(
                !text.contains("Windows") && !text.contains(".exe"),
                "{text}"
            );
        }
    }

    /// On the macOS runner: doctor with the real macOS host operations reads
    /// the real version and reports it, and its approval line is macOS's.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_doctor_reads_this_macs_version() {
        let layout = Layout::new(temp_dir("doctor-real-macos").join("Orcel"));
        let platform = crate::unix_install::MacosPlatform::without_agent();
        let report = run(&layout, &platform);
        let version = named(&report, "platform");
        assert_eq!(version.status, CheckStatus::Pass, "{}", version.detail);
        assert!(version.detail.starts_with("macOS "), "{}", version.detail);
        assert_eq!(named(&report, "elevation").status, CheckStatus::Pass);
        let surface = named(&report, "approval_surface");
        assert!(!surface.detail.contains("Windows"), "{}", surface.detail);
        assert!(
            surface.detail.contains("Full User lease"),
            "{}",
            surface.detail
        );
    }

    #[test]
    fn corrupt_state_files_fail() {
        let layout = Layout::new(temp_dir("doctor-state").join("Orcel"));
        std::fs::create_dir_all(&layout.root).unwrap();
        std::fs::write(layout.root.join("trust.jsonl"), b"{\"a\":1}\nnot-json\n").unwrap();
        let report = run(&layout, &FakePlatform::default());
        let trust = report
            .checks
            .iter()
            .find(|check| check.name == "trust_state")
            .unwrap();
        assert_eq!(trust.status, CheckStatus::Fail);
        assert!(trust.detail.contains("line 2"));
    }
}
