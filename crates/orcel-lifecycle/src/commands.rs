//! Runtime, configuration, and trust commands of the `orcel` CLI.

use crate::{Args, Output};
use orcel_lifecycle::config::{self, Config};
use orcel_lifecycle::doctor::{self, CheckStatus};
use orcel_lifecycle::install::{Installer, ServiceRefresh};
use orcel_lifecycle::layout::Layout;
use orcel_lifecycle::lifecycle::{self, RunState, StopOutcome};
use orcel_lifecycle::{host_platform, ipc, per_os, LifecycleError};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

/// What follows "Confirm with <presence method> when prompted." before each
/// STRONG request ([`per_os::confirm_when_prompted`]); the Windows lines are
/// pinned byte for byte by the tests below (MAC-M1-02).
const CONFIRM_WORKSPACE_TRUST: &str =
    "This is a STRONG approval and cannot be granted by an agent.";
const CONFIRM_EMERGENCY_REVOKE: &str = "Every pending approval will be invalidated.";
const CONFIRM_FULL_CONTROL: &str =
    "Full User desktop control is bound to this exact live Orcel runtime session and expires automatically.";
const CONFIRM_REMOTE_LEASE: &str =
    "A remote session lease is a STRONG approval and cannot be granted remotely or by an agent.";
const CONFIRM_EXECUTABLE_REGISTER: &str =
    "Registering an executable is a STRONG approval and cannot be granted by an agent.";

/// After a saved configuration change, rewrites and reloads the on-demand
/// `orceld` service where it carries the configuration: the launchd agent on
/// macOS, whose plist keeps the old workspaces otherwise (MAC-M1-07). Windows
/// has no such service. The caller holds the lifecycle lock; `saved` says
/// what was already saved, for a failure.
fn refresh_service_after(layout: &Layout, saved: &str) -> Result<ServiceRefresh, LifecycleError> {
    let platform = host_platform();
    Installer::new(layout.clone(), platform.as_ref())
        .refresh_service_for_config()
        .map_err(|error| {
            LifecycleError::new(
                error.kind,
                format!(
                    "{saved}, but rewriting the launchd agent failed: {}. The agent may now be \
                     unloaded, or still have the earlier configuration; run `orcel install \
                     --source <release-dir>` using the extracted release of the installed version \
                     to write and load it again",
                    error.message
                ),
            )
        })
}

/// What a configuration change says of the service: nothing where there is
/// none (Windows) or nothing is installed yet; a restart only where an agent
/// was loaded and so restarted.
fn service_line(refresh: ServiceRefresh) -> &'static str {
    match refresh {
        ServiceRefresh::Loaded => {
            "The launchd agent was rewritten and loaded: an orceld it starts from now on has \
             this configuration. It was not loaded before, so nothing was restarted.\n"
        }
        ServiceRefresh::Restarted => {
            "The launchd agent was rewritten and restarted: an orceld it starts from now on has \
             this configuration. Restarting it ended any connection it was serving; a client \
             connected through it must connect again.\n"
        }
        ServiceRefresh::NoService | ServiceRefresh::NotInstalled => "",
    }
}

/// `json` with the service's refresh, where there is a service, so the
/// Windows output stays as it was.
fn with_service(mut json: Value, refresh: ServiceRefresh) -> Value {
    if refresh != ServiceRefresh::NoService {
        json["service"] = json!(refresh);
    }
    json
}

fn active_version(layout: &Layout) -> Result<String, LifecycleError> {
    let platform = host_platform();
    Ok(Installer::new(layout.clone(), platform.as_ref())
        .verify()?
        .active
        .version)
}

/// The `orceld` a one-shot local request runs in: the active version of the
/// verified per-user install on Windows and macOS (macOS M1 activation
/// checklist: never a binary found beside `orcel`, so nothing runs without
/// a verified install); on Linux, which has no such payload, the pinned
/// binary next to `orcel` or from the package (#382 item 6,
/// [`orcel_lifecycle::orceld_path`]).
fn local_orceld(layout: &Layout) -> Result<PathBuf, LifecycleError> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let platform = host_platform();
        Installer::new(layout.clone(), platform.as_ref()).verified_orceld()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = layout;
        orcel_lifecycle::orceld_path::resolve()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = layout;
        Err(LifecycleError::prerequisite(
            "orceld is not supported on this OS",
        ))
    }
}

pub fn workspace(args: &mut Args) -> Result<Output, LifecycleError> {
    let layout = Layout::for_current_user()?;
    let action = args.positional("workspace action (add, remove, list, trust, untrust)")?;
    match action.as_str() {
        "add" => {
            let id = args.positional("workspace id")?;
            let dir = PathBuf::from(args.positional("workspace directory")?);
            args.finish()?;
            let mut config = Config::load(&layout)?;
            let entry = config.add_workspace(&id, &dir)?;
            config.save(&layout)?;
            let service =
                refresh_service_after(&layout, &format!("Workspace {} was added", entry.id))?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Workspace {} added: {}\nIt is not trusted for STRONG-gated operations until `orcel workspace trust {}`.\n{}{}",
                    entry.id,
                    entry.root.display(),
                    entry.id,
                    per_os::Os::CURRENT.restart_hint(),
                    service_line(service)
                ),
                json: with_service(json!({"ok": true, "workspace": entry}), service),
            })
        }
        "remove" => {
            let id = args.positional("workspace id")?;
            args.finish()?;
            let mut config = Config::load(&layout)?;
            let entry = config.remove_workspace(&id)?;
            config.save(&layout)?;
            let service = refresh_service_after(
                &layout,
                &format!("Workspace {} was removed from configuration", entry.id),
            )?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Workspace {} removed from configuration. Files in {} were not touched.\n{}{}",
                    entry.id,
                    entry.root.display(),
                    per_os::Os::CURRENT.restart_hint(),
                    service_line(service)
                ),
                json: with_service(json!({"ok": true, "removed": entry}), service),
            })
        }
        "list" => {
            args.finish()?;
            let config = Config::load(&layout)?;
            let version = active_version(&layout).ok();
            let mut rows = Vec::new();
            let mut human = String::new();
            for entry in &config.workspaces {
                let trust = version.as_ref().and_then(|version| {
                    let orceld = layout.version_dir(version).join(per_os::orceld_file_name());
                    let request = ipc::request(&entry.id, "workspace.trust.get", "get", json!({}));
                    ipc::call(&orceld, &config, &request, Duration::from_secs(20))
                        .ok()
                        .and_then(|response| ipc::expect_ok(&response).ok().cloned())
                });
                let trusted = trust
                    .as_ref()
                    .and_then(|trust| trust.get("trusted"))
                    .and_then(Value::as_bool);
                human.push_str(&format!(
                    "{:<20} {:<9} {}\n",
                    entry.id,
                    match trusted {
                        Some(true) => "trusted",
                        Some(false) => "untrusted",
                        None => "unknown",
                    },
                    entry.root.display()
                ));
                rows.push(json!({"id": entry.id, "root": entry.root, "trust": trust}));
            }
            if rows.is_empty() {
                human.push_str("No workspaces configured. Add one with `orcel workspace add <id> <directory>`.\n");
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "workspaces": rows}),
            })
        }
        "trust" | "untrust" => {
            let id = args.positional("workspace id")?;
            args.finish()?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            if !config
                .workspaces
                .iter()
                .any(|entry| entry.id.eq_ignore_ascii_case(&id))
            {
                return Err(LifecycleError::usage(format!(
                    "workspace {id} is not configured"
                )));
            }
            let version = active_version(&layout)?;
            let orceld = layout
                .version_dir(&version)
                .join(per_os::orceld_file_name());
            let (capability, operation) = if action == "trust" {
                ("workspace.trust.grant", "grant")
            } else {
                ("workspace.trust.revoke", "revoke")
            };
            eprintln!("{}", per_os::confirm_when_prompted(CONFIRM_WORKSPACE_TRUST));
            let configured = config
                .workspaces
                .iter()
                .find(|entry| entry.id.eq_ignore_ascii_case(&id))
                .map(|entry| entry.id.clone())
                .unwrap_or(id);
            let request = ipc::request(&configured, capability, operation, json!({}));
            let response = ipc::call(&orceld, &config, &request, Duration::from_secs(180))?;
            let result = ipc::expect_ok(&response)?.clone();
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Workspace {configured} is now {} (trust revision {}).\n",
                    if result.get("trusted").and_then(Value::as_bool) == Some(true) {
                        "trusted"
                    } else {
                        "untrusted"
                    },
                    result
                        .get("revision")
                        .and_then(Value::as_u64)
                        .unwrap_or_default()
                ),
                json: json!({"ok": true, "trust": result}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown workspace action {other:?}; run `orcel help`"
        ))),
    }
}

pub fn tunnel(args: &mut Args) -> Result<Output, LifecycleError> {
    let layout = Layout::for_current_user()?;
    let action = args.positional("tunnel action (setup, show, allow, revoke)")?;
    match action.as_str() {
        "setup" => {
            let client = PathBuf::from(args.value("--client")?.ok_or_else(|| {
                LifecycleError::usage("--client <tunnel-client.exe> is required")
            })?);
            let tunnel_id = args
                .value("--tunnel-id")?
                .ok_or_else(|| LifecycleError::usage("--tunnel-id <tunnel_...> is required"))?;
            let key_file = args.value("--key-file")?.map(PathBuf::from);
            // SG-000135 OB-09: the one profile this tunnel serves, chosen
            // here by the owner on the PC (never by anything remote).
            let profile = args
                .value("--profile")?
                .unwrap_or_else(|| orcel_policy::remote_session::REMOTE_PROFILE_CORE.to_owned());
            args.finish()?;
            config::validate_tunnel_id(&tunnel_id)?;
            if !orcel_lifecycle::tunnel_route::is_tunnel_profile(&profile) {
                return Err(LifecycleError::usage(
                    "--profile must be core (the default) or browser_full",
                ));
            }
            if !client.is_absolute() || !client.is_file() {
                return Err(LifecycleError::usage(
                    "--client must be the absolute path of the official tunnel-client executable",
                ));
            }
            let version = active_version(&layout)?;
            let mut config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let previous = config.clone();
            let previous_route = previous
                .tunnel
                .as_ref()
                .map(|tunnel| (tunnel.tunnel_id.as_str(), tunnel.profile.as_str()));
            // Before the key is asked for, when the route alone is a change.
            let observe = || lifecycle::observe(&layout);
            orcel_lifecycle::tunnel_route::setup_allowed(
                previous_route != Some((&tunnel_id, &profile)),
                observe,
            )?;
            let key = match &key_file {
                Some(path) => std::fs::read_to_string(path)
                    .map_err(|error| LifecycleError::io("read --key-file", error))?
                    .trim()
                    .to_string(),
                None => orcel_lifecycle::console::read_secret_line(
                    "Tunnel runtime key (input hidden): ",
                )?,
            };
            config::validate_runtime_key(&key)?;
            // SG-000135 OB-09: nothing a running client was launched with is
            // changed under it. `orcel start` cannot run between this check
            // and the save: both commands hold the lifecycle lock.
            let current_key = config::key_to_replace(&layout);
            // A key that cannot be read cannot be told to be the same one.
            let changes = current_key.as_ref().map_or(true, |current| {
                orcel_lifecycle::tunnel_route::setup_changes(
                    previous_route,
                    &tunnel_id,
                    &profile,
                    current.as_deref(),
                    &key,
                )
            });
            orcel_lifecycle::tunnel_route::setup_allowed(changes, observe)?;
            current_key?;
            // SG-000135 OB-09: a new tunnel id or profile is a new route; the
            // old route's remote-session leases end with the change.
            let replaced = orcel_lifecycle::tunnel_route::connections_revoked_by_setup(
                previous_route,
                &tunnel_id,
                &profile,
            );
            config.tunnel = Some(config::TunnelSettings {
                client: client.clone(),
                tunnel_id: tunnel_id.clone(),
                profile: profile.clone(),
            });
            // Key and configuration change together: any failure after the key
            // is written restores both the previous key and configuration.
            // A current key that cannot be read (and so could not be put
            // back) refuses here, before anything changes.
            let platform = host_platform();
            let renew = || {
                config::renew_setup_id(&layout)?;
                // It was about the setup that is being replaced.
                lifecycle::clear_host_refusal(&layout);
                Ok(())
            };
            let apply = || {
                let previous_key = config::replace_runtime_key(&layout, &key)?;
                // The old route is revoked before the new one is saved: a crash
                // in between leaves the saved setup naming the old id. The runtime
                // key above is already the new one then; a rerun fixes that.
                let mut report = orcel_lifecycle::tunnel_route::RevokeReport::default();
                let committed = config::tunnel_config(&layout, &config, &version).and_then(|_| {
                    let (ended, result) = orcel_lifecycle::tunnel_route::change_route(
                        &replaced,
                        |connection| revoke_connection(&layout, &previous, &version, connection),
                        || {
                            config.save(&layout)?;
                            platform.verify_tree_acl(&layout.root)
                        },
                    );
                    report = ended;
                    result
                });
                match committed {
                    Ok(()) => Ok(report),
                    Err(error) => {
                        let restored_key =
                            config::restore_runtime_key(&layout, previous_key.as_deref());
                        let restored_config = previous.save(&layout);
                        Err(orcel_lifecycle::tunnel_route::with_audit_remedy(
                            orcel_lifecycle::tunnel_route::setup_failure(
                                error,
                                &report,
                                restored_key.is_ok() && restored_config.is_ok(),
                            ),
                            &layout
                                .version_dir(&version)
                                .join(per_os::orceld_file_name()),
                        ))
                    }
                }
            };
            let report = orcel_lifecycle::tunnel_route::under_new_setup_id(changes, renew, apply)?;
            drop(key);
            let revoked = report.revoked();
            let mut human = format!(
                "Tunnel {tunnel_id} configured with client {}.\nThe runtime key is stored in {} (owner-only) and is passed to the tunnel client by file reference only.\n",
                client.display(),
                layout.runtime_key_file().display()
            );
            if let Some(path) = &key_file {
                human.push_str(&format!(
                    "You may now delete the key file you supplied: {}\n",
                    path.display()
                ));
            }
            if !replaced.is_empty() {
                human.push_str(&format!(
                    "The previous tunnel route was replaced: {revoked} remote-session lease(s) ended. {} `orcel tunnel allow` leases the new route.\n",
                    report.describe()
                ));
            }
            human.push_str(orcel_lifecycle::tunnel_route::setup_closing(changes));
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "tunnel_id": tunnel_id, "client": client, "key_file": layout.runtime_key_file(), "replaced_route_leases_revoked": revoked}),
            })
        }
        "show" => {
            args.finish()?;
            let config = Config::load(&layout)?;
            let key_present = std::fs::metadata(layout.runtime_key_file())
                .map(|metadata| metadata.len() > 0)
                .unwrap_or(false);
            let human = match &config.tunnel {
                Some(tunnel) => format!(
                    "tunnel id: {}\nclient: {}\nruntime key: {} (value never displayed)\nremote connection: {} (profile {}; `orcel tunnel allow` leases it)\n",
                    tunnel.tunnel_id,
                    tunnel.client.display(),
                    if key_present { "present" } else { "missing" },
                    orcel_lifecycle::tunnel_route::remote_connection_id_for(
                        &tunnel.tunnel_id,
                        &tunnel.profile
                    )
                    .unwrap_or_default(),
                    tunnel.profile
                ),
                None => "The tunnel is not configured. Run `orcel tunnel setup`.\n".into(),
            };
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "tunnel": config.tunnel, "runtime_key_present": key_present}),
            })
        }
        // #395: tunnel requests carry a remote context, so a ChatGPT session
        // through the tunnel needs a finite, STRONG-approved lease, exactly
        // like a relay connection.
        "allow" => {
            let (tunnel_id, profile) = configured_tunnel(&layout)?;
            let (connection, route) = tunnel_route_of(&tunnel_id, &profile)?;
            let (device_id, device_epoch) =
                orcel_lifecycle::tunnel_route::device_identity(&tunnel_id);
            // SG-000135 OB-09: a browser_full tunnel's lease names the tunnel
            // id, so orceld can check the route is the tunnel's own.
            let proof = (profile == orcel_policy::remote_session::REMOTE_PROFILE_BROWSER_FULL)
                .then_some(tunnel_id.as_str());
            allow_remote_session(
                args,
                &layout,
                &connection,
                &route,
                proof,
                &device_id,
                device_epoch,
                "orcel tunnel revoke",
            )
        }
        "revoke" => {
            args.finish()?;
            // SG-000135 OB-09: both profiles' connections, so a lease left
            // from the profile the tunnel served before goes too.
            let (tunnel_id, _) = configured_tunnel(&layout)?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let version = active_version(&layout)?;
            let report = orcel_lifecycle::tunnel_route::revoke_each(
                &orcel_lifecycle::tunnel_route::all_connections(&tunnel_id),
                |connection| revoke_connection(&layout, &config, &version, connection),
            );
            report.check().map_err(|error| {
                orcel_lifecycle::tunnel_route::with_audit_remedy(
                    error,
                    &layout
                        .version_dir(&version)
                        .join(per_os::orceld_file_name()),
                )
            })?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Revoked {} tunnel session lease(s). {}\n",
                    report.revoked(),
                    report.describe()
                ),
                json: json!({"ok": true, "revoke": {
                    "revoked": report.revoked(),
                    "connections": report
                        .ended
                        .iter()
                        .map(|(connection, count)| json!({
                            "remote_connection_id": connection.connection_id,
                            "profile": connection.profile,
                            "revoked": count,
                        }))
                        .collect::<Vec<_>>(),
                }}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown tunnel action {other:?}; run `orcel help`"
        ))),
    }
}

/// SG-000135 OB-09: revoke the remote-session leases of one connection
/// through orceld. Returns how many were revoked.
fn revoke_connection(
    layout: &Layout,
    config: &Config,
    version: &str,
    connection: &str,
) -> Result<u64, orcel_lifecycle::tunnel_route::RevokeFailure> {
    let workspace = config.default_workspace().unwrap_or("default").to_string();
    let orceld = layout.version_dir(version).join(per_os::orceld_file_name());
    let request = ipc::request(
        &workspace,
        "remote.lease.revoke",
        "revoke",
        json!({ "remote_connection_id": connection }),
    );
    orcel_lifecycle::tunnel_route::revoke_reply(ipc::call(
        &orceld,
        config,
        &request,
        Duration::from_secs(30),
    ))
}

/// The configured tunnel's id and the one profile it serves.
fn configured_tunnel(layout: &Layout) -> Result<(String, String), LifecycleError> {
    Config::load(layout)?
        .tunnel
        .map(|tunnel| (tunnel.tunnel_id, tunnel.profile))
        .ok_or_else(|| {
            LifecycleError::state("the tunnel is not configured; run `orcel tunnel setup`")
        })
}

/// SG-000135 OB-09: the remote connection id and route of the tunnel
/// serving `profile`.
fn tunnel_route_of(tunnel_id: &str, profile: &str) -> Result<(String, Value), LifecycleError> {
    let connection = orcel_lifecycle::tunnel_route::remote_connection_id_for(tunnel_id, profile);
    let route = orcel_lifecycle::tunnel_route::route_for(tunnel_id, profile);
    match (connection, route) {
        (Some(connection), Some(route)) => Ok((connection, route)),
        _ => Err(LifecycleError::state(
            "tunnel profile must be core or browser_full",
        )),
    }
}

fn wait_seconds(args: &mut Args, default: u64) -> Result<Duration, LifecycleError> {
    match args.value("--wait")? {
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|seconds| (1..=600).contains(seconds))
            .map(Duration::from_secs)
            .ok_or_else(|| LifecycleError::usage("--wait takes 1-600 seconds")),
        None => Ok(Duration::from_secs(default)),
    }
}

/// The background runtime `orcel start` supervises carries only the ChatGPT tunnel. Local MCP
/// clients start Orcel themselves, so this never says Orcel as a whole is down.
fn describe(status: &lifecycle::RuntimeStatus) -> String {
    let state = match status.state {
        RunState::Running => "running",
        RunState::Degraded => "degraded",
        RunState::NotRunning => "not running",
    };
    let mut text = format!("ChatGPT tunnel: {state} ({})\n", status.detail);
    if let Some(pid) = status.supervisor_pid {
        text.push_str(&format!("  supervisor pid: {pid}\n"));
    }
    if let Some(pid) = status.tunnel_client_pid {
        text.push_str(&format!("  tunnel client pid: {pid}\n"));
    }
    if let Some(url) = &status.health_url {
        text.push_str(&format!("  health URL: {url}\n"));
    }
    if let Some(last) = &status.last_exit {
        text.push_str(&format!(
            "  last exit: {} (exit code {:?})\n",
            last.reason, last.exit_code
        ));
    }
    text
}

pub fn start(args: &mut Args) -> Result<Output, LifecycleError> {
    let wait = wait_seconds(args, 20)?;
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    let status = lifecycle::start(&layout, platform.as_ref(), wait)?;
    Ok(Output {
        exit_code: 0,
        human: describe(&status),
        json: json!({"ok": status.state != RunState::NotRunning, "status": status}),
    })
}

pub fn stop(args: &mut Args) -> Result<Output, LifecycleError> {
    let wait = wait_seconds(args, 20)?;
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let report = lifecycle::stop(&layout, wait)?;
    let human = match report.outcome {
        StopOutcome::NotRunning => "The ChatGPT tunnel is not running.\n".to_string(),
        StopOutcome::StaleRecordRemoved => {
            format!("The ChatGPT tunnel was not running; {}.\n", report.detail)
        }
        StopOutcome::StoppedVerified => {
            format!(
                "The ChatGPT tunnel stopped (verified): {}.\n",
                report.detail
            )
        }
        StopOutcome::SupervisorTerminated => {
            format!("The ChatGPT tunnel stopped: {}.\n", report.detail)
        }
    };
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({"ok": true, "stop": report}),
    })
}

/// Opens the Windows app from the active, verified install, and doesn't wait for it.
/// The path comes only from the install, never from an argument or PATH.
pub fn app(args: &mut Args, json: bool) -> Result<Output, LifecycleError> {
    let result = open_app(args);
    // Started from the Start Menu, its minimized console closes with the message in it.
    #[cfg(windows)]
    if let Err(error) = &result {
        orcel_lifecycle::start_menu::show_if_no_terminal(
            &format!("Orcel couldn't open the app: {}", error.message),
            json,
        );
    }
    #[cfg(not(windows))]
    let _ = json;
    result
}

fn open_app(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    if !cfg!(windows) {
        return Err(LifecycleError::usage(
            "the Orcel app is only on Windows for now",
        ));
    }
    let layout = Layout::for_current_user()?;
    let version = active_version(&layout)?;
    let path = layout
        .version_dir(&version)
        .join(orcel_lifecycle::install::APP_FILE);
    // A release can come without it, since it isn't a required file.
    if !path.is_file() {
        return Err(LifecycleError::usage(format!(
            "Orcel {version} was released without the app; update to open it"
        )));
    }
    // Or the app would keep a caller's pipe to this process open until it closes.
    #[cfg(windows)]
    orcel_lifecycle::runtime::disinherit_standard_handles();
    let child = std::process::Command::new(&path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| {
            LifecycleError::usage(format!("could not open {}: {error}", path.display()))
        })?;
    Ok(Output {
        exit_code: 0,
        human: "Opened the Orcel app.\n".into(),
        json: json!({"ok": true, "pid": child.id(), "version": version}),
    })
}

pub fn status(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let installed: Option<orcel_lifecycle::layout::CurrentRecord> =
        orcel_lifecycle::layout::read_current(&layout)?;
    let config = Config::load(&layout);
    let runtime = lifecycle::status(&layout)?;
    let mut human = match &installed {
        Some(current) => format!("installed: Orcel {}\n", current.version),
        None => "installed: no\n".to_string(),
    };
    match &config {
        Ok(config) => human.push_str(&format!(
            "configured: {} workspace(s); tunnel {}\n",
            config.workspaces.len(),
            if config.tunnel.is_some() {
                "configured"
            } else {
                "not configured"
            }
        )),
        Err(error) => human.push_str(&format!("configured: error: {}\n", error.message)),
    }
    let tunnel_unset = matches!(&config, Ok(config) if config.tunnel.is_none());
    if tunnel_unset && runtime.state == RunState::NotRunning && !layout.supervisor_record().exists()
    {
        human.push_str("ChatGPT tunnel: not configured (optional)\n");
    } else {
        human.push_str(&describe(&runtime));
    }
    if installed.is_some() {
        human.push_str(
            "Local MCP clients start Orcel with `orcel mcp stdio` when they need it. \
             `orcel doctor` checks that orceld answers.\n",
        );
    }
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({
            "ok": true,
            "installed": installed.map(|current| current.version),
            "workspaces": config.as_ref().map(|config| config.workspaces.len()).ok(),
            "tunnel_configured": config.as_ref().map(|config| config.tunnel.is_some()).ok(),
            "runtime": runtime,
        }),
    })
}

pub fn state(args: &mut Args) -> Result<Output, LifecycleError> {
    use orcel_lifecycle::legacy_state;
    use orcel_platform::legacy::{examine, legacy_root_from, LegacyState};
    let action = args.positional("state action (status, migrate, keep-separate)")?;
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let lookup = |name: &str| std::env::var_os(name);
    let Some(legacy) = legacy_root_from(&lookup) else {
        if cfg!(windows) {
            return Err(LifecycleError::state(
                "the earlier state location can't be found: LOCALAPPDATA is unusable and Windows \
                 didn't name the folder",
            ));
        }
        let human = "This platform has no earlier state location.\n".to_owned();
        return Ok(Output {
            exit_code: 0,
            human,
            json: json!({"ok": true, "state": "none"}),
        });
    };
    match action.as_str() {
        "status" => {
            let state = examine(&legacy, &layout.root);
            let (label, gate) = match &state {
                LegacyState::None => ("none".to_owned(), "orceld can start"),
                LegacyState::Decided(decision) => (decision.clone(), "orceld can start"),
                LegacyState::Undecided(_) => ("undecided".to_owned(), "orceld refuses to start"),
                LegacyState::Unreadable(..) => ("unreadable".to_owned(), "orceld refuses to start"),
            };
            let found = if legacy.is_dir() {
                legacy_state::inventory(&legacy).ok()
            } else {
                None
            };
            let source = orcel_platform::paths::check_existing_private_dir(&legacy).err();
            let mut human = format!(
                "Earlier state location: {}\nCurrent location: {}\nState: {label} ({gate})\n",
                legacy.display(),
                layout.root.display()
            );
            let interrupted = matches!(&state, LegacyState::Undecided(file)
                if file.ends_with(orcel_platform::legacy::MIGRATION_IN_PROGRESS));
            if interrupted {
                human.push_str(
                    "A migration was interrupted. Run `orcel state migrate` to finish it; \
                     keep-separate is refused while it's unfinished.\n",
                );
            } else if matches!(state, LegacyState::Undecided(_)) {
                human.push_str(
                    "Decide once, then orceld starts:\n  \
                     `orcel state migrate` copies your history, trust and settings here. \
                     Full-control grants, remote leases and this device's pairing are granted \
                     again instead.\n  \
                     `orcel state keep-separate` uses only what's here, and Orcel won't use \
                     the earlier folder.\n  Neither changes or deletes the earlier folder.\n",
                );
            }
            if let Some(found) = &found {
                human.push_str(&format!(
                    "User data files migration would copy: {}\nLeft where they are: {}\n",
                    found.data.len(),
                    found.left.join(", ")
                ));
                for reason in &found.unclean {
                    human.push_str(&format!("Not at rest: {reason}\n"));
                }
                if found.payload {
                    human.push_str(
                        "An earlier install is there. Migration doesn't move it: reinstall, and \
                         remove the earlier one with its own `orcel uninstall`.\n",
                    );
                }
            }
            if let Some(reason) = &source {
                human.push_str(&format!(
                    "Migration is refused: {reason}. Another account could have changed these \
                     files. Use `orcel state keep-separate`, or leave it if there's nothing to \
                     decide.\n"
                ));
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({
                    "ok": true,
                    "legacy": legacy,
                    "root": layout.root,
                    "state": label,
                    "orceld_starts": matches!(state, LegacyState::None | LegacyState::Decided(_)),
                    "data_files": found.as_ref().map(|found| found.data.len()),
                    "left": found.as_ref().map(|found| found.left.clone()),
                    "payload": found.as_ref().map(|found| found.payload),
                    "unclean": found.as_ref().map(|found| found.unclean.clone()),
                    "source_refused": source,
                }),
            })
        }
        "migrate" => {
            if !legacy.is_dir() {
                return Err(LifecycleError::state(format!(
                    "there is nothing at {}",
                    legacy.display()
                )));
            }
            let _lock = lifecycle::lock(&layout)?;
            let report = legacy_state::migrate(
                &legacy,
                &layout.root,
                &orcel_platform::paths::check_existing_private_dir,
                &orcel_platform::paths::check_migration_entry,
            )?;
            let mut human = format!(
                "Copied {} file(s), {} already there, to {}. {} is unchanged.\n",
                report.copied,
                report.already_there,
                layout.root.display(),
                legacy.display()
            );
            human.push_str(
                "Full-control authority, remote leases and this device's key and pairing aren't copied: grant them again.\n",
            );
            if report.payload {
                human.push_str("Reinstall Orcel, and remove the earlier install with its own `orcel uninstall`.\n");
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({
                    "ok": true,
                    "copied": report.copied,
                    "already_there": report.already_there,
                    "left": report.left,
                    "payload": report.payload,
                }),
            })
        }
        "keep-separate" => {
            let _lock = lifecycle::lock(&layout)?;
            legacy_state::keep_separate(&legacy, &layout.root)?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Recorded. {} stays as it is and Orcel won't use it. Nothing was deleted.\n",
                    legacy.display()
                ),
                json: json!({"ok": true, "decision": "kept-separate"}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown state action {other}; use status, migrate or keep-separate"
        ))),
    }
}

pub fn doctor(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    // The exact ledger the brokers and `orcel approvals recover` use.
    let report =
        doctor::run_with_approval_history(&layout, platform.as_ref(), &approval_history_path()?);
    let mut human = String::new();
    for check in &report.checks {
        let mark = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Unknown => "????",
        };
        human.push_str(&format!("[{mark}] {:<22} {}\n", check.name, check.detail));
    }
    human.push_str(if report.healthy {
        "No failing checks.\n"
    } else {
        "One or more checks failed.\n"
    });
    Ok(Output {
        exit_code: if report.healthy {
            0
        } else {
            orcel_lifecycle::ErrorKind::State.exit_code()
        },
        human,
        json: json!({"ok": report.healthy, "doctor": report}),
    })
}

/// `orcel approvals previews [content|sizes]`: shows or saves what approval prompts show of
/// the content they approve. Saved in the protected `config.json`; orceld reads it at launch.
fn approval_previews(layout: &Layout, choice: Option<&str>) -> Result<Output, LifecycleError> {
    let mut config = Config::load(layout)?;
    let mut changed = false;
    let mut service = ServiceRefresh::NoService;
    if let Some(choice) = choice {
        let parsed = config::ApprovalPreviews::parse(choice)
            .ok_or_else(|| LifecycleError::usage("approval previews are `content` or `sizes`"))?;
        // Content is the default, so choosing it removes the field: a configuration without
        // it is one every Orcel version reads (see `orcel rollback`).
        let saved = (parsed == config::ApprovalPreviews::Sizes).then_some(parsed);
        if config.approval_previews != saved {
            config.approval_previews = saved;
            config.save(layout)?;
            changed = true;
            // The launchd agent's plist carries ORCEL_APPROVAL_PREVIEWS (macOS).
            service = refresh_service_after(layout, "The approval previews were saved")?;
        }
    }
    let current = config
        .approval_previews
        .unwrap_or(config::ApprovalPreviews::Content);
    let meaning = match current {
        config::ApprovalPreviews::Content => {
            "prompts show a short preview, hidden when it looks like a credential"
        }
        config::ApprovalPreviews::Sizes => "prompts show sizes only, never any content",
    };
    let mut human = format!("Approval previews: {} ({meaning}).\n", current.as_str());
    if changed {
        human.push_str(per_os::Os::CURRENT.previews_changed());
    }
    human.push_str(service_line(service));
    if let Some(note) = per_os::Os::CURRENT.previews_environment_note() {
        human.push_str(note);
    }
    Ok(Output {
        exit_code: 0,
        human,
        json: with_service(
            json!({"ok": true, "approval_previews": current.as_str(), "changed": changed}),
            service,
        ),
    })
}

pub fn approvals(args: &mut Args) -> Result<Output, LifecycleError> {
    if args.flag("recover") {
        args.finish()?;
        return approvals_recover(&approval_history_path()?);
    }
    if args.flag("previews") {
        let choice = args.positional("preview choice").ok();
        args.finish()?;
        return approval_previews(&Layout::for_current_user()?, choice.as_deref());
    }
    let limit = match args.value("--limit")? {
        Some(value) => value
            .parse::<u64>()
            .ok()
            .filter(|limit| (1..=100).contains(limit))
            .ok_or_else(|| LifecycleError::usage("--limit takes 1-100"))?,
        None => 20,
    };
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let config = Config::load(&layout)?;
    config.check_workspaces_with_policy()?;
    let version = active_version(&layout)?;
    let workspace = config.default_workspace().unwrap_or("default").to_string();
    let request = ipc::request(
        &workspace,
        "approval.history.query",
        "query",
        json!({"limit": limit}),
    );
    let response = ipc::call(
        &layout
            .version_dir(&version)
            .join(per_os::orceld_file_name()),
        &config,
        &request,
        Duration::from_secs(20),
    )?;
    let result = ipc::expect_ok(&response)?.clone();
    let mut human = String::new();
    for entry in result
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        human.push_str(&format!(
            "{} {:<8} {:<7} workspace={} consumed={} origin={}\n",
            entry
                .get("decided_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            entry.get("decision").and_then(Value::as_str).unwrap_or("?"),
            entry
                .get("approval_class")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            entry
                .get("workspace_id")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            entry
                .get("consumed")
                .map(Value::to_string)
                .unwrap_or_default(),
            history_origin(entry.get("origin")),
        ));
    }
    if human.is_empty() {
        human.push_str("No approval history.\n");
    }
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({"ok": true, "approvals": result}),
    })
}

/// An approval history entry's origin in one word or a short phrase: `local`, `remote(...)`,
/// or `unrecorded` for entries written before origins were recorded. The parts are orceld's
/// own identifiers, shown escaped so none can break the line.
fn history_origin(origin: Option<&Value>) -> String {
    let part = |value: &Value, name: &str| {
        value
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("?")
            .escape_default()
            .to_string()
    };
    match origin {
        Some(value) if value.get("kind").and_then(Value::as_str) == Some("local") => {
            "local".to_owned()
        }
        Some(value) if value.get("kind").and_then(Value::as_str) == Some("remote") => format!(
            "remote({} device={} connection={})",
            part(value, "provider"),
            part(value, "device"),
            part(value, "connection")
        ),
        _ => "unrecorded".to_owned(),
    }
}

fn approval_history_path() -> Result<std::path::PathBuf, LifecycleError> {
    orcel_approval::default_approval_history_path()
        .map_err(|error| LifecycleError::state(format!("approval history: {error}")))
}

/// Quarantines an approval ledger that fails verification and starts a new
/// one. Runs locally, without the daemon, under the ledger's writer lock.
fn approvals_recover(path: &std::path::Path) -> Result<Output, LifecycleError> {
    let recovery = orcel_approval::recover_approval_ledger(path).map_err(|error| {
        let message = format!("approval ledger recovery: {}", error.message);
        // "Nothing to recover" is a state; busy and I/O failures are retryable.
        match error.code {
            orcel_approval::FailureCode::InvalidRequest => LifecycleError::state(message),
            _ => LifecycleError::new(orcel_lifecycle::ErrorKind::Io, message),
        }
    })?;
    // Quarantine already happened: never fail (or panic) while reporting it.
    let quarantined_to = recovery.quarantined_to.to_string_lossy().into_owned();
    Ok(Output {
        exit_code: 0,
        human: format!(
            "Approval ledger quarantined to {} ({} bytes, sha256 {}).\nA new ledger was started; earlier approvals no longer authorize anything, so request fresh approvals. Running Orcel processes switch to the new ledger on their next approval.\n",
            quarantined_to,
            recovery.quarantined_bytes,
            recovery.quarantined_sha256
        ),
        json: json!({
            "ok": true,
            "quarantined_to": quarantined_to,
            "quarantined_bytes": recovery.quarantined_bytes,
            "quarantined_sha256": recovery.quarantined_sha256,
        }),
    })
}

pub fn emergency_revoke(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let config = Config::load(&layout)?;
    config.check_workspaces_with_policy()?;
    // MAC-M1-08: the active version of the verified install on Windows and
    // macOS; on Linux the pinned binary next to `orcel` or from the package.
    // orceld asks for STRONG presence either way.
    let orceld = local_orceld(&layout)?;
    eprintln!(
        "{}",
        per_os::confirm_when_prompted(CONFIRM_EMERGENCY_REVOKE)
    );
    let result = ipc::emergency_revoke(&orceld, &config, &[])?;
    Ok(Output {
        exit_code: 0,
        human: format!(
            "Emergency revoke recorded (revoke epoch {}). Pending approvals are invalid.\n",
            result
                .get("revoke_epoch")
                .map(Value::to_string)
                .unwrap_or_default()
        ),
        json: json!({"ok": true, "revoke": result}),
    })
}

pub fn full_control(args: &mut Args) -> Result<Output, LifecycleError> {
    let action = args.positional("full-control action (grant, revoke, status, standing)")?;
    let layout = Layout::for_current_user()?;
    // SG-000132 slice 2, desktop lease migration step: once the authority
    // service is installed, grants come from it only. The user-readable
    // store below is DEPRECATED: it keeps its existing behaviour where the
    // service is not installed and never issues once it is.
    let service = crate::authority_commands::use_service();
    match action.as_str() {
        // WP1-14: standing approvals exist only in the authority service.
        "standing" if service => crate::authority_commands::full_control_standing(args),
        "standing" => Err(LifecycleError::prerequisite(
            "standing approvals are issued only by the Orcel authority service, which is not installed (SG132_INSTALL_RUNBOOK.md)",
        )),
        "grant" if service => crate::authority_commands::full_control_grant(args),
        "revoke" if service => {
            args.finish()?;
            let revoked = crate::authority_commands::full_control_revoke()?;
            // Authority reducing: a lease left in the deprecated store goes too.
            let legacy = orcel_lifecycle::full_control::revoke_full_user(&layout)
                .ok()
                .flatten();
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Full User desktop leases revoked by the Orcel authority service: {}.\n",
                    revoked["revoked"]
                ),
                json: json!({"ok": true, "service": revoked, "deprecated_store_epoch": legacy}),
            })
        }
        "status" if service => {
            args.finish()?;
            let status = crate::authority_commands::full_control_status()?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Orcel authority service: epoch {}, enrolled {}, active leases {}.\n",
                    status["epoch"], status["enrolled"], status["active_leases"]
                ),
                json: json!({"ok": true, "full_control": status}),
            })
        }
        "grant" => {
            let minutes = match args.value("--minutes")? {
                Some(value) => value
                    .parse::<u64>()
                    .map_err(|_| LifecycleError::usage("--minutes must be from 1 to 720"))?,
                None => 30,
            };
            args.finish()?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let workspace = config.default_workspace().unwrap_or("default").to_string();
            eprintln!("{}", per_os::confirm_when_prompted(CONFIRM_FULL_CONTROL));
            eprintln!(
                "Note: this grant uses the DEPRECATED per-user authority store; install the Orcel authority service (SG132_INSTALL_RUNBOOK.md) so grants come from it."
            );
            let lease =
                orcel_lifecycle::full_control::grant_full_user(&layout, &workspace, minutes)?;
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Full User desktop control granted for {minutes} minute(s); lease {} expires at {}. Full Admin, remote full control, elevation, recording, shell, filesystem, browser, and network authority were not enabled.\n",
                    lease.lease_id, lease.expires_at_ms
                ),
                json: json!({"ok": true, "lease": lease}),
            })
        }
        "revoke" => {
            args.finish()?;
            let epoch = orcel_lifecycle::full_control::revoke_full_user(&layout)?;
            Ok(Output {
                exit_code: 0,
                human: match epoch {
                    Some(epoch) => format!(
                        "Full User desktop control revoked. Authority epoch is now {epoch}.\n"
                    ),
                    None => "Full User desktop control is already Safe; no authority key exists.\n"
                        .into(),
                },
                json: json!({"ok": true, "revoked": epoch.is_some(), "authority_epoch": epoch}),
            })
        }
        "status" => {
            args.finish()?;
            let status = orcel_lifecycle::full_control::status(&layout)?;
            let human = if status["active"].as_bool() == Some(true) {
                format!(
                    "Full User desktop control is active for session {} until {} (authority epoch {}).\n",
                    status["session_id"].as_str().unwrap_or("?"),
                    status["expires_at_ms"],
                    status["authority_epoch"]
                )
            } else {
                format!(
                    "Desktop control is Safe/inactive (authority epoch {}): {}.\n",
                    status["authority_epoch"],
                    status["reason"]
                        .as_str()
                        .unwrap_or("no valid Full User lease")
                )
            };
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "full_control": status}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown full-control action {other:?}; run orcel help"
        ))),
    }
}

pub fn update(args: &mut Args) -> Result<Output, LifecycleError> {
    let source = PathBuf::from(
        args.value("--source")?
            .ok_or_else(|| LifecycleError::usage("--source <release-dir> is required"))?,
    );
    let options = orcel_lifecycle::update::UpdateOptions {
        check_only: args.flag("--check"),
        allow_downgrade: args.flag("--allow-downgrade"),
        reinstall: args.flag("--reinstall"),
    };
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    let report = orcel_lifecycle::update::Updater::new(layout, platform.as_ref())
        .update(&source, &options)?;
    let mut human = match report.outcome {
        orcel_lifecycle::update::UpdateOutcome::Checked => format!(
            "Installed {}; candidate {} ({}). Compatible with the current configuration. Nothing was changed.\n",
            report.from, report.to, report.direction
        ),
        orcel_lifecycle::update::UpdateOutcome::AlreadyCurrent => format!(
            "Orcel {} is already installed; pass --reinstall to repair it from this release.\n",
            report.to
        ),
        orcel_lifecycle::update::UpdateOutcome::Updated => format!(
            "Orcel updated from {} to {} ({}){}. The previous version is kept for `orcel rollback`.\n",
            report.from,
            report.to,
            report.direction,
            if report.restarted { " and restarted" } else { "" }
        ),
    };
    if let Some(change) = &report.start_menu {
        human.push_str(&start_menu_line(change));
    }
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({"ok": true, "update": report}),
    })
}

pub fn rollback(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    let report = orcel_lifecycle::update::Updater::new(layout, platform.as_ref()).rollback()?;
    let mut human = format!(
        "Rolled back from {} to {}{}.\n",
        report.from,
        report.to,
        match (report.restarted, report.stopped) {
            (true, _) => " and restarted".to_owned(),
            (false, true) => format!(
                "; the ChatGPT tunnel was running and has been stopped. {}",
                per_os::Os::CURRENT.start_tunnel()
            ),
            (false, false) => format!(
                "; the ChatGPT tunnel is not running. {}",
                per_os::Os::CURRENT.start_tunnel()
            ),
        }
    );
    human.push_str(&start_menu_line(&report.start_menu));
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({"ok": true, "rollback": report}),
    })
}

/// What an update or rollback did to the Start Menu entry, when it did anything worth saying.
fn start_menu_line(change: &orcel_lifecycle::install::StartMenuChange) -> String {
    use orcel_lifecycle::install::StartMenuChange;
    match change {
        StartMenuChange::Present | StartMenuChange::Unchanged => String::new(),
        // A version without the app may predate this, so its own `orcel update` won't put the
        // entry back; a repair from the newer version does.
        StartMenuChange::Removed => "  Start Menu: entry removed, since this version has no Orcel \
             app. After moving to a version with it, run that release's `orcel install` to add \
             it again\n"
            .into(),
        StartMenuChange::Problem(problem) => {
            format!("  Start Menu: not updated ({problem})\n")
        }
    }
}

/// Local MCP entrypoint (`orcel mcp stdio`, `orcel mcp serve`). This takes
/// over standard I/O for the session, so it returns the child exit code
/// instead of `Output`. Anything else fails closed as usage.
pub fn mcp(args: &mut Args) -> Result<i32, LifecycleError> {
    let action = args.positional("mcp action (stdio, serve)")?;
    let port = match args.value("--port")? {
        Some(value) => Some(value.parse::<u16>().map_err(|_| {
            LifecycleError::usage("orcel mcp serve --port must be from 1 to 65535")
        })?),
        None => None,
    };
    args.finish()?;
    orcel_lifecycle::mcp::run_action(&action, port)
}

/// The WI-06 search providers that take an API key.
const SEARCH_KEY_PROVIDERS: [&str; 4] = ["brave", "tavily", "exa", "serper"];

/// `orcel search status|set-key|delete-key`: the user's own search provider
/// keys go straight from a hidden prompt or a key file into the OS secret
/// store through orceld; they are never printed, logged or returned.
/// Providers are enabled in `ORCEL_SEARCH_PROVIDERS_JSON` (WI-06).
pub fn search(args: &mut Args) -> Result<Output, LifecycleError> {
    let action = args.positional("search action (status, set-key, delete-key)")?;
    let layout = Layout::for_current_user()?;
    let config = Config::load(&layout)?;
    config.check_workspaces_with_policy()?;
    let workspace = config.default_workspace().unwrap_or("default").to_string();
    let version = active_version(&layout)?;
    let orceld = layout
        .version_dir(&version)
        .join(per_os::orceld_file_name());
    let provider_key = |args: &mut Args| -> Result<String, LifecycleError> {
        let provider = args.positional("search provider (brave, tavily, exa, serper)")?;
        if !SEARCH_KEY_PROVIDERS.contains(&provider.as_str()) {
            return Err(LifecycleError::usage(format!(
                "{provider:?} takes no key; key providers are brave, tavily, exa and serper"
            )));
        }
        Ok(provider)
    };
    match action.as_str() {
        "status" => {
            args.finish()?;
            let request = ipc::request(&workspace, "search", "doctor", json!({}));
            let providers: Vec<(&str, String)> = std::env::var("ORCEL_SEARCH_PROVIDERS_JSON")
                .ok()
                .map(|value| vec![("ORCEL_SEARCH_PROVIDERS_JSON", value)])
                .unwrap_or_default();
            let response = ipc::call_with_env(
                &orceld,
                &config,
                &providers,
                &request,
                Duration::from_secs(60),
            )?;
            let result = ipc::expect_ok(&response)?.clone();
            let mut human = String::new();
            for row in result["providers"].as_array().into_iter().flatten() {
                human.push_str(&format!(
                    "{:<8} {:<11} {}\n",
                    row["provider"].as_str().unwrap_or("?"),
                    row["status"].as_str().unwrap_or("?"),
                    row["message"].as_str().unwrap_or("")
                ));
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "search": result}),
            })
        }
        "set-key" => {
            let provider = provider_key(args)?;
            let key_file = args.value("--key-file")?.map(PathBuf::from);
            let delete_key_file = args.flag("--delete-key-file");
            args.finish()?;
            if delete_key_file && key_file.is_none() {
                return Err(LifecycleError::usage(
                    "--delete-key-file needs --key-file <path>",
                ));
            }
            let key = match &key_file {
                Some(path) => std::fs::read_to_string(path)
                    .map_err(|error| LifecycleError::io("read --key-file", error))?
                    .trim()
                    .to_string(),
                None => orcel_lifecycle::console::read_secret_line(&format!(
                    "{provider} API key (input hidden): "
                ))?,
            };
            if key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control) {
                return Err(LifecycleError::usage(
                    "the API key must be one line of at most 4096 characters",
                ));
            }
            let mut request = ipc::request(&workspace, "secret", "put", json!({ "value": key }));
            request["target"] = json!(format!("search.{provider}.key"));
            let response = ipc::call(&orceld, &config, &request, Duration::from_secs(60))?;
            let backend = ipc::expect_ok(&response)?
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let mut human =
                format!("Stored the {provider} API key in the {backend} secret store.\n");
            let mut key_file_deleted = None;
            if let Some(path) = &key_file {
                if delete_key_file {
                    let removed = std::fs::remove_file(path).is_ok();
                    key_file_deleted = Some(removed);
                    human.push_str(&if removed {
                        format!("Deleted the key file {}.\n", path.display())
                    } else {
                        format!(
                            "Could not delete the key file {}; delete it yourself.\n",
                            path.display()
                        )
                    });
                } else {
                    human.push_str(&format!(
                        "The key is still in plaintext at {}. Delete that file now (or pass --delete-key-file next time).\n",
                        path.display()
                    ));
                }
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({
                    "ok": true,
                    "provider": provider,
                    "stored": true,
                    "backend": backend,
                    "key_file_deleted": key_file_deleted,
                }),
            })
        }
        "delete-key" => {
            let provider = provider_key(args)?;
            args.finish()?;
            let mut request = ipc::request(&workspace, "secret", "delete", json!({}));
            request["target"] = json!(format!("search.{provider}.key"));
            let response = ipc::call(&orceld, &config, &request, Duration::from_secs(60))?;
            let deleted = ipc::expect_ok(&response)?
                .get("deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(Output {
                exit_code: 0,
                human: if deleted {
                    format!("Deleted the {provider} API key.\n")
                } else {
                    format!("No {provider} API key was stored.\n")
                },
                json: json!({"ok": true, "provider": provider, "deleted": deleted}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown search action {other:?}; run `orcel help`"
        ))),
    }
}

/// Creates a finite remote-session lease for one remote route after STRONG
/// local presence (`orcel remote allow`, `orcel tunnel allow`).
/// `revoke_command` is the command that ends this kind of lease early.
#[allow(clippy::too_many_arguments)]
fn allow_remote_session(
    args: &mut Args,
    layout: &Layout,
    connection: &str,
    paired: &Value,
    tunnel_id: Option<&str>,
    device_id: &str,
    device_epoch: u64,
    revoke_command: &str,
) -> Result<Output, LifecycleError> {
    use orcel_lifecycle::remote;
    let workspaces = args.value("--workspaces")?;
    let scopes = args.value("--scopes")?;
    let minutes = match args.value("--minutes")? {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| LifecycleError::usage("--minutes must be from 1 to 15"))?,
        None => remote::MAX_LEASE_MINUTES,
    };
    let read_mode = args
        .value("--read-mode")?
        .unwrap_or_else(|| "session".into());
    args.finish()?;
    let config = Config::load(layout)?;
    config.check_workspaces_with_policy()?;
    let workspaces: Vec<String> = match workspaces {
        Some(list) => list.split(',').map(|s| s.trim().to_owned()).collect(),
        None => vec![config.default_workspace().unwrap_or("default").to_owned()],
    };
    let options = remote::AllowOptions {
        remote_connection_id: connection.to_owned(),
        workspaces: workspaces.clone(),
        scopes: scopes.map(|list| list.split(',').map(|s| s.trim().to_owned()).collect()),
        minutes,
        read_mode,
        tunnel_id: tunnel_id.map(str::to_owned),
    };
    let arguments = remote::lease_arguments(&options, paired, device_id, device_epoch)?;
    let version = active_version(layout)?;
    eprintln!("{}", per_os::confirm_when_prompted(CONFIRM_REMOTE_LEASE));
    let request = ipc::request(&workspaces[0], "remote.lease.create", "create", arguments);
    let response = ipc::call(
        &layout
            .version_dir(&version)
            .join(per_os::orceld_file_name()),
        &config,
        &request,
        Duration::from_secs(180),
    )?;
    let lease = ipc::expect_ok(&response)?.clone();
    Ok(Output {
        exit_code: 0,
        human: format!(
            "Remote session allowed for {connection} on {} for {minutes} minute(s). It never extends itself; run `{revoke_command}` to end it early.\n",
            workspaces.join(", ")
        ),
        json: json!({"ok": true, "lease": lease}),
    })
}

/// `orcel remote allow|revoke|status`: local remote-session leases.
pub fn remote(args: &mut Args) -> Result<Output, LifecycleError> {
    use orcel_lifecycle::remote;
    let action =
        args.positional("remote action (allow, revoke, status, connect, migrate-secrets)")?;
    let layout = Layout::for_current_user()?;
    match action.as_str() {
        "allow" => {
            let connection = args.value("--connection")?.ok_or_else(|| {
                LifecycleError::usage("--connection <remote connection id> is required")
            })?;
            let (device_id, device_epoch) =
                remote::device_identity(&remote::device_key_path(&layout))?;
            let paired =
                remote::paired_connection(&remote::uplink_config_path(&layout), &connection)?;
            allow_remote_session(
                args,
                &layout,
                &connection,
                &paired,
                None,
                &device_id,
                device_epoch,
                "orcel remote revoke",
            )
        }
        "revoke" => {
            let connection = args.value("--connection")?;
            args.finish()?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let workspace = config.default_workspace().unwrap_or("default").to_string();
            let version = active_version(&layout)?;
            let request = ipc::request(
                &workspace,
                "remote.lease.revoke",
                "revoke",
                json!({ "remote_connection_id": connection }),
            );
            let response = ipc::call(
                &layout
                    .version_dir(&version)
                    .join(per_os::orceld_file_name()),
                &config,
                &request,
                Duration::from_secs(30),
            )?;
            let result = ipc::expect_ok(&response)?.clone();
            Ok(Output {
                exit_code: 0,
                human: format!(
                    "Revoked {} remote session lease(s).\n",
                    result
                        .get("revoked")
                        .map(Value::to_string)
                        .unwrap_or_default()
                ),
                json: json!({"ok": true, "revoke": result}),
            })
        }
        "status" => {
            args.finish()?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let workspace = config.default_workspace().unwrap_or("default").to_string();
            let version = active_version(&layout)?;
            let request = ipc::request(&workspace, "remote.lease.status", "get", json!({}));
            let response = ipc::call(
                &layout
                    .version_dir(&version)
                    .join(per_os::orceld_file_name()),
                &config,
                &request,
                Duration::from_secs(30),
            )?;
            let result = ipc::expect_ok(&response)?.clone();
            let leases = result
                .get("leases")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut human = String::new();
            for lease in &leases {
                human.push_str(&format!(
                    "{} active={} workspaces={} scopes={} expires_at_ms={}\n",
                    lease["remote_connection_id"].as_str().unwrap_or("?"),
                    lease["active"],
                    lease["workspaces"],
                    lease["scope_ceiling"],
                    lease["expires_at_ms"]
                ));
            }
            if leases.is_empty() {
                human.push_str(
                    "No remote session leases. Remote requests fail with REMOTE_SESSION_INACTIVE.\n",
                );
            }
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "leases": leases}),
            })
        }
        "migrate-secrets" => {
            args.finish()?;
            let config = Config::load(&layout)?;
            config.check_workspaces_with_policy()?;
            let workspace = config.default_workspace().unwrap_or("default").to_string();
            let orceld = local_orceld(&layout)?;
            let mut request = ipc::request(&workspace, "secret", "migrate", json!({}));
            request["target"] = json!(remote::DEVICE_KEY_SECRET);
            let response = ipc::call_with_env(
                &orceld,
                &config,
                &orcel_lifecycle::orceld_path::session_env(&|name| std::env::var(name).ok()),
                &request,
                Duration::from_secs(60),
            )?;
            let result = ipc::expect_ok(&response)?.clone();
            let migration = result
                .get("migration")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let backend = result
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let human = match migration.as_str() {
                "migrated" => format!("Moved the device key into the {backend} secret store and removed the plaintext copy.
"),
                "already_stored" => format!("The device key was already in the {backend} secret store; removed the plaintext copy.
"),
                _ => "No plaintext device key to migrate.
".to_string(),
            };
            Ok(Output {
                exit_code: 0,
                human,
                json: json!({"ok": true, "migration": migration, "backend": backend}),
            })
        }
        other => Err(LifecycleError::usage(format!(
            "unknown remote action {other:?}; run `orcel help`"
        ))),
    }
}

/// `orcel exec add|remove|list`: the SG-000060 protected executable registry.
pub fn exec(args: &mut Args) -> Result<Output, LifecycleError> {
    let action = args.positional("exec action (add, remove, list)")?;
    let layout = Layout::for_current_user()?;
    let split = |value: Option<String>| -> Vec<String> {
        value
            .map(|list| {
                list.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let (capability, operation, arguments, timeout) = match action.as_str() {
        "add" => {
            let id = args.positional("executable id")?;
            let path = args.positional("executable path")?;
            let subcommands = split(args.value("--subcommands")?);
            let denied_args = split(args.value("--deny-args")?);
            let max_args = match args.value("--max-args")? {
                Some(value) => value
                    .parse::<u64>()
                    .map_err(|_| LifecycleError::usage("--max-args must be from 0 to 64"))?,
                None => 16,
            };
            eprintln!(
                "{}",
                per_os::confirm_when_prompted(CONFIRM_EXECUTABLE_REGISTER)
            );
            (
                "executable.registry.add",
                "add",
                json!({ "id": id, "path": path, "subcommands": subcommands, "denied_args": denied_args, "max_args": max_args }),
                Duration::from_secs(180),
            )
        }
        "remove" => {
            let id = args.positional("executable id")?;
            (
                "executable.registry.remove",
                "remove",
                json!({ "id": id }),
                Duration::from_secs(30),
            )
        }
        "list" => (
            "executable.registry.list",
            "get",
            json!({}),
            Duration::from_secs(30),
        ),
        other => {
            return Err(LifecycleError::usage(format!(
                "unknown exec action {other:?}; run `orcel help`"
            )))
        }
    };
    args.finish()?;
    let config = Config::load(&layout)?;
    config.check_workspaces_with_policy()?;
    let workspace = config.default_workspace().unwrap_or("default").to_string();
    let version = active_version(&layout)?;
    let request = ipc::request(&workspace, capability, operation, arguments);
    let response = ipc::call(
        &layout
            .version_dir(&version)
            .join(per_os::orceld_file_name()),
        &config,
        &request,
        timeout,
    )?;
    let result = ipc::expect_ok(&response)?.clone();
    let human = match action.as_str() {
        "add" => format!(
            "Registered {} ({}) sha256 {}.\n",
            result["id"].as_str().unwrap_or("?"),
            result["path"].as_str().unwrap_or("?"),
            result["sha256"].as_str().unwrap_or("?")
        ),
        "remove" => format!("Removed {} executable(s).\n", result["removed"]),
        _ => {
            let mut text = String::new();
            for entry in result["executables"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                text.push_str(&format!(
                    "{} {} subcommands={} max_args={}\n",
                    entry["id"].as_str().unwrap_or("?"),
                    entry["path"].as_str().unwrap_or("?"),
                    entry["subcommands"],
                    entry["max_args"]
                ));
            }
            if text.is_empty() {
                text.push_str(
                    "No registered executables. process_spawn admits only the built-in baseline.\n",
                );
            }
            text
        }
    };
    Ok(Output {
        exit_code: 0,
        human,
        json: json!({"ok": true, "result": result}),
    })
}

/// `orcel remote enable|pair`: STRONG-gated device enrollment.
pub fn remote_enroll(args: &mut Args, action: &str) -> Result<i32, LifecycleError> {
    let relay = args.value("--relay")?;
    let workspace = args.value("--workspace")?;
    let profile = args.value("--profile")?;
    args.finish()?;
    orcel_lifecycle::remote::check_relay_profile(profile.as_deref())?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    orcel_lifecycle::remote::run_enrollment(&layout, platform.as_ref(), action, relay, workspace)
}

/// `orcel remote connect`: run the outbound-only device uplink.
pub fn remote_connect(args: &mut Args) -> Result<i32, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    let (launch, config) =
        orcel_lifecycle::remote::resolve_uplink_launch(&layout, platform.as_ref())?;
    Ok(orcel_lifecycle::remote::run_uplink(&launch, &config))
}

/// Internal: verifies the installation with this binary's own code. Used by
/// `update` to confirm a newly activated version can verify itself.
pub fn self_check(args: &mut Args) -> Result<Output, LifecycleError> {
    args.finish()?;
    let layout = Layout::for_current_user()?;
    let platform = host_platform();
    let state = Installer::new(layout, platform.as_ref()).verify()?;
    let cli = env!("CARGO_PKG_VERSION");
    Ok(Output {
        exit_code: 0,
        human: format!("Orcel {} verified by CLI {cli}.\n", state.active.version),
        json: json!({"ok": true, "active": state.active.version, "cli": cli}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reload of a loaded launchd agent says it restarted the agent and ended its connections;
    /// one that was not loaded says it was loaded, and claims no restart. Where there is no
    /// service (Windows) or nothing installed, nothing is added, and the JSON gains no field
    /// without a service.
    #[test]
    fn a_service_reload_says_whether_it_restarted_the_agent() {
        let restarted = service_line(ServiceRefresh::Restarted);
        assert!(restarted.contains("rewritten and restarted"), "{restarted}");
        assert!(restarted.contains("ended any connection"), "{restarted}");
        let loaded = service_line(ServiceRefresh::Loaded);
        assert!(loaded.contains("rewritten and loaded"), "{loaded}");
        assert!(loaded.contains("nothing was restarted"), "{loaded}");
        assert!(!loaded.contains("ended any connection"), "{loaded}");
        assert_eq!(service_line(ServiceRefresh::NoService), "");
        assert_eq!(service_line(ServiceRefresh::NotInstalled), "");
        assert_eq!(
            with_service(json!({"ok": true}), ServiceRefresh::NoService),
            json!({"ok": true})
        );
        assert_eq!(
            with_service(json!({"ok": true}), ServiceRefresh::Restarted),
            json!({"ok": true, "service": "restarted"})
        );
        assert_eq!(
            with_service(json!({"ok": true}), ServiceRefresh::Loaded),
            json!({"ok": true, "service": "loaded"})
        );
    }

    /// MAC-M1-02: on Windows every STRONG prompt is the exact line the CLI
    /// printed before the per-OS wording existed.
    #[test]
    fn windows_strong_prompts_are_unchanged() {
        use orcel_lifecycle::per_os::Os;
        let expected = [
            (CONFIRM_WORKSPACE_TRUST, "Confirm with Windows Hello when prompted. This is a STRONG approval and cannot be granted by an agent."),
            (CONFIRM_EMERGENCY_REVOKE, "Confirm with Windows Hello when prompted. Every pending approval will be invalidated."),
            (CONFIRM_FULL_CONTROL, "Confirm with Windows Hello when prompted. Full User desktop control is bound to this exact live Orcel runtime session and expires automatically."),
            (CONFIRM_REMOTE_LEASE, "Confirm with Windows Hello when prompted. A remote session lease is a STRONG approval and cannot be granted remotely or by an agent."),
            (CONFIRM_EXECUTABLE_REGISTER, "Confirm with Windows Hello when prompted. Registering an executable is a STRONG approval and cannot be granted by an agent."),
        ];
        for (then, line) in expected {
            assert_eq!(Os::Windows.confirm_when_prompted(then), line);
            if cfg!(windows) {
                assert_eq!(per_os::confirm_when_prompted(then), line);
            }
        }
    }

    /// MAC-M1-02: macOS and Linux prompts name their own presence check and
    /// never Windows Hello.
    #[test]
    fn macos_and_linux_strong_prompts_name_their_own_presence() {
        use orcel_lifecycle::per_os::Os;
        assert_eq!(
            Os::MacOs.confirm_when_prompted(CONFIRM_EMERGENCY_REVOKE),
            "Confirm with Touch ID or your password (LocalAuthentication) when prompted. Every pending approval will be invalidated."
        );
        assert_eq!(
            Os::Linux.confirm_when_prompted(CONFIRM_EMERGENCY_REVOKE),
            "Confirm with your password (polkit) when prompted. Every pending approval will be invalidated."
        );
        for then in [
            CONFIRM_WORKSPACE_TRUST,
            CONFIRM_EMERGENCY_REVOKE,
            CONFIRM_FULL_CONTROL,
            CONFIRM_REMOTE_LEASE,
            CONFIRM_EXECUTABLE_REGISTER,
        ] {
            for os in [Os::MacOs, Os::Linux] {
                assert!(!os.confirm_when_prompted(then).contains("Windows"));
            }
        }
    }

    #[test]
    fn the_history_names_each_origin_on_one_line() {
        assert_eq!(history_origin(Some(&json!({"kind": "local"}))), "local");
        assert_eq!(
            history_origin(Some(&json!({
                "kind": "remote",
                "provider": "tunnel",
                "device": "dev\n1",
                "connection": "c-1"
            }))),
            "remote(tunnel device=dev\\n1 connection=c-1)"
        );
        assert_eq!(history_origin(Some(&Value::Null)), "unrecorded");
        assert_eq!(history_origin(None), "unrecorded");
    }

    #[test]
    fn approvals_recover_quarantines_only_an_unverifiable_ledger() {
        let path = std::env::temp_dir()
            .join(format!(
                "orcel-approvals-recover-{}",
                orcel_lifecycle::nonce()
            ))
            .join("approval-history.jsonl");
        assert!(approvals_recover(&path).is_err(), "nothing to recover");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{\"torn\":").unwrap();
        let output = approvals_recover(&path).expect("recover");
        assert_eq!(output.exit_code, 0);
        let quarantined = output.json["quarantined_to"].as_str().unwrap();
        assert_eq!(std::fs::read(quarantined).unwrap(), b"{\"torn\":");
        assert!(output.human.contains("request fresh approvals"));
        assert!(approvals_recover(&path).is_err(), "the new ledger verifies");
    }
}
