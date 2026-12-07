use orcel_approval::{ApprovalBroker, ApprovalClass};
// The OB-01 harness build constructs its broker in its own module.
#[cfg_attr(feature = "browser-full-scripted-consent", allow(unused_imports))]
use orcel_approval::LocalApprovalBroker;
use orcel_audit::{default_audit_path, AuditLogger};
use orcel_contracts::{
    FailureCode, RemoteRequestEnvelope, RequestEnvelope, ResponseEnvelope,
    INTERNAL_PROTOCOL_VERSION,
};
use orcel_policy::{PolicyEngine, Workspace, POLICY_REVISION};
use orcel_provider_fs::ProviderError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

/// As std's `eprintln!`, except that a failed write is ignored: std's panics,
/// so a standard error that cannot be written (a full disk, a closed pipe)
/// would end orceld at its readiness line, before it serves anything. Defined
/// before the modules, so it applies to every line this binary logs. Unit
/// tests keep std's, which the test harness captures.
#[cfg(not(test))]
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod app_api;
// WP1-03: the audit chain's anchor holder, its sharing with the browser
// broker's receipts, and `orceld audit-verify`.
mod audit_chain;
// `orceld audit-verify`'s report of the plain log's DISPATCHED_UNRECORDED
// lines.
mod audit_unrecorded;
mod authority_link;
#[cfg(test)]
mod bm02_tier_b_tests;
#[cfg(all(test, windows))]
mod bm02_tier_c_act_tests;
// SG-000135 OB-07b: the one sanitizer for page URLs in agent-facing replies.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod agent_url;
mod browser;
// SG-000135 OB-01: the Orcel Browser Session Broker (generic over its
// worker) and the browser_full request forms. Only the Windows
// live-browser-dev build drives a real worker through them; other builds
// validate browser_full requests and answer typed unavailable.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_broker;
mod browser_full;
// SG-000135 OB-08: Full Access browser leases, issued by the SG-000132
// authority service only (the owner's local list and revoke, and the
// per-session lease cache the live browser consults). Only the Windows
// live-browser-dev build drives a session that uses the cache.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_lease;
// SG-000135 SH-2: moving a browser_full task between Shadow and Visible
// (the checks, what is carried and the plan digest). Only the Windows
// live-browser-dev build drives a switch.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_mode_switch;
// SG-000135 OB-04: persistent Orcel-managed browser profiles under orceld's
// protected browser state (named, one live session each, owner-approved
// create and delete).
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_profiles;
// SG-000135 OB-05: evidence receipts on the audit chain (intent before
// dispatch, receipt after, content-addressed evidence files) and their
// verifier, which `orceld audit-verify --receipts` runs in every build.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_receipts;
// SG-000135 OB-09: who a browser_full request comes from (local, or a
// remote caller admitted by the SG-000055 remote-session lease) and what
// that changes. Only the Windows live-browser-dev build drives a session
// with it; every build routes and gates remote requests through it.
#[cfg_attr(not(all(windows, feature = "live-browser-dev")), allow(dead_code))]
mod browser_remote;
// SG-000135 OB-01 end-to-end harness, test builds only: the scripted SOFT
// consent. Compiled only with both live browser features and the harness
// feature, never in a development or release build.
#[cfg(all(
    windows,
    feature = "browser-full-scripted-consent",
    feature = "live-browser-test",
    feature = "live-browser-dev"
))]
mod browser_full_e2e_consent;
#[cfg(all(
    feature = "browser-full-scripted-consent",
    not(all(windows, feature = "live-browser-test", feature = "live-browser-dev"))
))]
compile_error!(
    "browser-full-scripted-consent is the OB-01 harness's test-only consent: build it only on Windows with live-browser-test and live-browser-dev"
);
mod clipboard;
mod contained_tier;
#[cfg(test)]
mod desktop_prompt_tests;
#[cfg(test)]
mod ob08_lease_tests;
#[cfg(test)]
mod sg000128_dispatch_tests;
// SG-000132 WP1-10 (SG132_SLICE5.md): the desktop input host in a
// lease-lifetime, service-made Job Object.
mod desktop_host_job;
// WI-05: reached through the live browser's committed downloads
// (`LiveBrowser::parse_download`), which only the Windows `live-browser-test`
// and `live-browser-dev` builds compile; the module's unit and end-to-end
// tests run on every OS. F5 slice 1 (founder decision 7 of 2026-11-14): the
// Windows release ships the parser and its pin beside orceld. SG-000130 W2:
// its release callers are the report task's workbook sources only
// (release_blocker_sweep.rs,
// `the_shipped_document_parser_has_only_the_listed_release_callers`).
#[cfg_attr(
    not(all(
        windows,
        any(feature = "live-browser-test", feature = "live-browser-dev")
    )),
    allow(dead_code)
)]
mod document_parse;
mod executable_admin;
// SG132_SLICE8.md: the local-only Full Control request capabilities
// (`fc.fs`, `fc.process`, `fc.git`, `fc.status`) over the WP1-10 dispatcher.
mod fc_requests;
#[cfg(test)]
mod fc_requests_tests;
// SG-000132 WP1-10: `orceld fc-worker`, the child that performs Full Control
// filesystem, process and git operations (WP1-15) inside the dispatch's
// service-made Job Object.
mod fc_worker;
#[cfg(test)]
mod fc_worker_tests;
mod fs_mutation;
// SG-000132 WP1-10: the only path for lease-gated Full Control executors.
mod full_control_dispatch;
#[cfg(test)]
mod full_control_dispatch_tests;
// Founder decision of 2026-12-02: Git in separately authorized operation
// classes; the class gate and the execution evidence in the audit chain.
mod git_classes;
mod git_fetch;
mod git_mutation;
mod git_push;
// SG-000135 OB-06: the person's input source for a Visible browser session
// (the OS last-input instant while the session's own window is in front).
// Its one caller is the takeover gate's Visible-session path, which only the
// Windows live builds reach.
#[cfg_attr(
    not(all(
        windows,
        any(feature = "live-browser-test", feature = "live-browser-dev")
    )),
    allow(dead_code)
)]
mod human_input;
mod journal_owner;
#[cfg(all(
    windows,
    any(feature = "live-browser-test", feature = "live-browser-dev")
))]
mod live_browser;
mod live_dispatch;
mod live_sessions;
mod mutation_journal;
mod profile_gate;
mod remote_lease;
mod report_check;
mod report_task;
// F5 Journey 2 (prep/F5_SPREADSHEET_JOURNEY.md): founder decision 7 of
// 2026-11-14 chose the confined parser, slice by slice. SG-000130 W2: the
// local-only report task reads an `.xlsx` source through it
// (release_blocker_sweep.rs pins which files may name it).
mod report_workbook;
mod resume_key;
mod search;
mod secret_store;
// Orcel Browser B1: the human-intervention gate the live browser asks
// before each agent action (off until SG-000135). Its one caller is
// live_browser.rs, so other builds leave it unused.
#[cfg_attr(
    not(all(
        windows,
        any(feature = "live-browser-test", feature = "live-browser-dev")
    )),
    allow(dead_code)
)]
mod takeover_gate;
mod trust;
mod uia;
mod workstation;

#[allow(dead_code)]
mod legacy {
    pub(super) fn load_policy_bridge() -> Result<orcel_policy::PolicyEngine, String> {
        load_policy()
    }

    pub(super) fn dispatch_bridge(
        policy: &orcel_policy::PolicyEngine,
        workspace: &orcel_policy::Workspace,
        approval: &impl orcel_approval::ApprovalBroker,
        request: &orcel_contracts::RequestEnvelope,
    ) -> Result<serde_json::Value, orcel_provider_fs::ProviderError> {
        dispatch(policy, workspace, approval, request)
    }

    include!("main.rs");
}

fn main() {
    // SG-000132 slice 1: `orceld authority-status` / `authority-verify`.
    let args: Vec<String> = std::env::args().skip(1).collect();
    // SG-000132 WP1-10: `orceld fc-worker` (started by orceld inside a
    // service-made Job Object; it touches no orceld state).
    if let Some(code) = fc_worker::run_cli(&args) {
        std::process::exit(code);
    }
    if let Some(code) = authority_link::run_cli(&args) {
        std::process::exit(code);
    }
    // WP1-03: `orceld audit-verify [--chain <path>]`.
    if let Some(code) = audit_chain::run_cli(&args) {
        std::process::exit(code);
    }
    if let Err(error) = run() {
        eprintln!("orceld fatal: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    // Before anything creates state: starting fresh would abandon what's at the earlier root.
    let lookup = |name: &str| std::env::var_os(name);
    let state_root = orcel_platform::paths::state_root_from(&lookup)
        .map_err(|error| format!("resolve state root: {error}"))?;
    orcel_platform::legacy::gate(&lookup, &state_root)?;
    let policy = legacy::load_policy_bridge()?;
    let audit_path = default_audit_path().map_err(|error| format!("resolve audit log: {error}"))?;
    let audit =
        AuditLogger::new(audit_path).map_err(|error| format!("initialize audit log: {error}"))?;
    // WP1-03: anchors go to the authority service when it is installed.
    audit_chain::install(audit.chain());
    #[cfg(not(feature = "browser-full-scripted-consent"))]
    let approval = LocalApprovalBroker::new()
        .map_err(|error| format!("initialize approval broker: {}", error.message))?;
    // OB-01 harness builds only (see the module): the real broker and
    // ledger, with the SOFT consent scripted and recorded.
    #[cfg(all(
        windows,
        feature = "browser-full-scripted-consent",
        feature = "live-browser-test",
        feature = "live-browser-dev"
    ))]
    let approval = browser_full_e2e_consent::broker()?;
    let workspace_set = remote_lease::WorkspaceSet::from_environment();
    // SG-000120 RJ-02: approved file mutations are journaled; what an
    // exited orceld left open is reconciled now.
    mutation_journal::start(
        mutation_journal::default_path(),
        &format!(
            "{}|{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ),
    );
    // SG-000126: report tasks, served read-only by the app API; SG-000120
    // RJ-02: durable across runs through the report task journal.
    let tasks = std::sync::Arc::new(match report_task::default_journal_path() {
        Ok(path) => report_task::TaskRegistry::with_journal(path),
        Err(failure) => {
            eprintln!(
                "orceld report journal: no private location ({failure}); report commits are refused"
            );
            report_task::TaskRegistry::faulted()
        }
    });

    // Live client sessions, for display only: this session's record is written on its hello
    // and deleted when orceld exits; records of sessions that are gone are cleared now.
    // Created like the contained-runs folder: on Windows it inherits the state root's protected
    // DACL (user and SYSTEM only, which install verification requires); ensure_private_dir then
    // checks it rather than creating it with its own DACL.
    let sessions_dir = orcel_platform::stores::SESSIONS.path(&state_root);
    let _ = contained_tier::private_dir_builder(false).create(&sessions_dir);
    let sessions = match orcel_platform::paths::ensure_private_dir(&sessions_dir) {
        Ok(()) => {
            let registry = live_sessions::Registry::at(sessions_dir);
            registry.sweep();
            Some(registry)
        }
        Err(error) => {
            eprintln!("orceld live sessions: no private folder ({error}); not recorded");
            None
        }
    };

    eprintln!(
        "orceld ready: protocol={} audit={} mode=SG-000039_CLIPBOARD_WRITE",
        INTERNAL_PROTOCOL_VERSION,
        audit.path().display()
    );
    // CR-01: the read-only app API. It reads daemon facts, the events
    // published below and the approval history through its own read-only
    // reader; it never reaches dispatch or the approval broker.
    let app_api = app_api::start(
        app_api::DaemonFacts {
            mode: "SG-000039_CLIPBOARD_WRITE",
            policy_revision: POLICY_REVISION.to_owned(),
            internal_protocol_version: INTERNAL_PROTOCOL_VERSION.to_string(),
            capabilities: app_api_capabilities(approval.presence_available()),
        },
        std::sync::Arc::clone(&tasks),
        match orcel_approval::ApprovalHistoryReader::open() {
            Ok(reader) => Some(std::sync::Arc::new(reader)),
            Err(error) => {
                eprintln!(
                    "orceld app api: approval history unavailable: {}",
                    error.message
                );
                None
            }
        },
        sessions.clone(),
        // F4 slice 5: every task.stop attempt is audited with its caller.
        audit.clone(),
    );

    let mut hello = live_sessions::Hello::new(sessions.clone());

    // SG-000135 OB-01: however run() ends from here (input closed, a read
    // error, a failed response write), the MCP session is over: every
    // browser_full session ends with it and its profile is removed.
    let _end_browser_sessions = OnExit::new(|| {
        live_dispatch::end_browser_sessions(browser_broker::EndReason::McpSessionEnded);
    });

    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                eprintln!("orceld stdin error: {error}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let (response, shape) = match serde_json::from_str::<RemoteRequestEnvelope>(&line) {
            Ok(envelope) => {
                let shape = (
                    envelope.request.capability.clone(),
                    envelope.request.operation.clone(),
                );
                // SG-000126: report tasks have their own local-only entry.
                let response = if report_task::is_report_request(&envelope.request) {
                    report_task::handle_envelope(&policy, &audit, &approval, &tasks, envelope)
                } else if live_sessions::is_hello(&envelope.request) {
                    // Grants and does nothing, so it never reaches policy or dispatch.
                    hello.handle(envelope, POLICY_REVISION)
                } else {
                    handle_envelope(&policy, &audit, &approval, &workspace_set, envelope)
                };
                (response, Some(shape))
            }
            Err(error) => (
                ResponseEnvelope::failure(
                    "unknown",
                    FailureCode::InvalidRequest,
                    // Line and column only: serde's message can quote
                    // fragments of the request, which may carry a secret.
                    format!(
                        "invalid request JSON at line {} column {}",
                        error.line(),
                        error.column()
                    ),
                ),
                None,
            ),
        };
        app_api.publish("request.completed", request_event(&response, shape));

        serde_json::to_writer(&mut stdout, &response)
            .map_err(|error| format!("serialize response: {error}"))?;
        stdout
            .write_all(b"\n")
            .map_err(|error| format!("write response: {error}"))?;
        stdout
            .flush()
            .map_err(|error| format!("flush response: {error}"))?;
    }

    Ok(())
}

/// Runs its closure once when dropped: on every exit path of the scope that
/// holds it, an early return or `?` included.
struct OnExit<F: FnMut()> {
    action: F,
}

impl<F: FnMut()> OnExit<F> {
    fn new(action: F) -> Self {
        Self { action }
    }
}

impl<F: FnMut()> Drop for OnExit<F> {
    fn drop(&mut self) {
        (self.action)();
    }
}

/// The emergency revoke's first step: advance the approval epoch, and the
/// moment it advanced, end every browser_full session, before any later
/// step that can fail. Other orceld processes see the new epoch before
/// their next broker action and end theirs.
fn advance_epoch_and_stop_browsers(
    approval: &impl ApprovalBroker,
    prompt: &orcel_approval::ApprovalPrompt,
) -> Result<u64, ProviderError> {
    let epoch = approval
        .emergency_revoke(prompt)
        .map_err(|error| ProviderError::new(error.code, error.message))?;
    live_dispatch::end_browser_sessions(browser_broker::EndReason::EmergencyStop);
    Ok(epoch)
}

/// The emergency revoke's steps after the approval epoch moved: Full User
/// desktop authority, then the remote-session leases. An emergency stop
/// never skips a revoke: every step runs even when an earlier one failed
/// (for example a Full User key that is refused as not private), and all
/// the failures are reported together.
fn revoke_every_authority<L>(
    full_user: impl FnOnce() -> Result<Option<u64>, String>,
    remote_leases: impl FnOnce() -> Result<L, String>,
) -> Result<(Option<u64>, L), ProviderError> {
    let full_user = full_user();
    let remote_leases = remote_leases();
    match (full_user, remote_leases) {
        (Ok(full_user), Ok(remote_leases)) => Ok((full_user, remote_leases)),
        (full_user, remote_leases) => {
            let mut failures = Vec::new();
            if let Err(message) = &full_user {
                failures.push(format!(
                    "Full User desktop authority could not be revoked: {message}"
                ));
            }
            if let Err(message) = &remote_leases {
                failures.push(format!(
                    "remote-session leases could not be revoked: {message}"
                ));
            }
            Err(ProviderError::new(
                FailureCode::InternalError,
                format!(
                    "emergency revoke advanced the approval epoch and attempted every revoke, but {}",
                    failures.join("; ")
                ),
            ))
        }
    }
}

/// CR-01 `request.completed` event data: the request's shape and outcome,
/// never its arguments or result.
fn request_event(response: &ResponseEnvelope, shape: Option<(String, String)>) -> Value {
    let (capability, operation) = shape.unzip();
    let failure_code = response
        .error
        .as_ref()
        .and_then(|error| serde_json::to_value(error).ok())
        .and_then(|error| error.get("code").cloned());
    json!({
        "request_id": response.request_id,
        "capability": capability,
        "operation": operation,
        "ok": response.ok,
        "failure_code": failure_code,
    })
}

/// CR-01 `capabilities.get` rows for this build and OS. `state` is what this
/// orceld can serve; readiness beyond that is checked per request.
fn app_api_capabilities(approval_available: bool) -> Vec<Value> {
    let windows_only = |id: &str, what: &str| {
        if cfg!(windows) {
            json!({ "id": id, "state": "available", "reason": null })
        } else {
            json!({ "id": id, "state": "unavailable", "reason": format!("{what} is Windows only in this build") })
        }
    };
    vec![
        json!({ "id": "fs", "state": "available", "reason": null }),
        // Review of #885: Git is available only when the pinned Git program
        // is found.
        match orcel_provider_git::git_program() {
            Ok(_) => json!({ "id": "git", "state": "available", "reason": null }),
            Err(error) => json!({ "id": "git", "state": "unavailable", "reason": error.message }),
        },
        json!({ "id": "clipboard", "state": "available", "reason": null }),
        json!({ "id": "report.task", "state": "available", "reason": null }),
        windows_only("process.contained", "contained process execution"),
        windows_only("desktop.uia", "the UI Automation desktop provider"),
        if approval_available {
            json!({ "id": "approval.presence", "state": "available", "reason": null })
        } else {
            json!({ "id": "approval.presence", "state": "unavailable", "reason": "no platform presence surface is available to orceld" })
        },
    ]
}

/// The broker a remote request's approvals go through: it marks each prompt as remote, with the
/// provider, device and connection from the authenticated remote context, so the prompt's Origin
/// line comes from orceld, checked against a locally approved lease, and never from the request's
/// own text.
struct OriginStamp<'a, B: ApprovalBroker> {
    inner: &'a B,
    origin: orcel_approval::RequestOrigin,
}

impl<'a, B: ApprovalBroker> OriginStamp<'a, B> {
    fn new(inner: &'a B, remote: &orcel_contracts::RemoteContext) -> Self {
        Self {
            inner,
            origin: orcel_approval::RequestOrigin::Remote {
                provider: remote.provider_kind.clone(),
                device: remote.device_id.clone(),
                connection: remote.remote_connection_id.clone(),
            },
        }
    }

    fn stamped(&self, prompt: &orcel_approval::ApprovalPrompt) -> orcel_approval::ApprovalPrompt {
        prompt.clone().with_origin(self.origin.clone())
    }
}

impl<B: ApprovalBroker> ApprovalBroker for OriginStamp<'_, B> {
    fn request_token(
        &self,
        prompt: &orcel_approval::ApprovalPrompt,
    ) -> Result<orcel_approval::ApprovedToken, orcel_approval::ApprovalError> {
        self.inner.request_token(&self.stamped(prompt))
    }

    fn consume(
        &self,
        token: &orcel_approval::ApprovedToken,
        expected: &orcel_approval::ConsumeExpectation,
        now_ms: u64,
    ) -> Result<(), orcel_approval::ApprovalError> {
        self.inner.consume(token, expected, now_ms)
    }

    fn emergency_revoke(
        &self,
        prompt: &orcel_approval::ApprovalPrompt,
    ) -> Result<u64, orcel_approval::ApprovalError> {
        self.inner.emergency_revoke(&self.stamped(prompt))
    }

    fn request(
        &self,
        prompt: &orcel_approval::ApprovalPrompt,
    ) -> Result<orcel_approval::ApprovalDecision, orcel_approval::ApprovalError> {
        self.inner.request(&self.stamped(prompt))
    }

    fn history(&self, limit: usize) -> Vec<orcel_approval::ApprovalRecordSummary> {
        self.inner.history(limit)
    }

    fn verified_revoke_epoch(&self) -> Option<u64> {
        self.inner.verified_revoke_epoch()
    }
}

/// SG-000055: check one remote-context request against the local
/// remote-session lease store, immediately before dispatch. An unavailable
/// store or trust store fails closed.
fn remote_session_gate(
    workspace_set: &remote_lease::WorkspaceSet,
    approval: &impl ApprovalBroker,
    request: &RequestEnvelope,
    remote: &orcel_contracts::RemoteContext,
) -> Result<(), ProviderError> {
    let lease_path = orcel_policy::remote_session::default_lease_store_path()
        .map_err(|error| state_unavailable("remote-session lease store", &error))?;
    let probe = workstation::current;
    let clock = orcel_approval::now_ms;
    let ctx = remote_lease::LeaseContext {
        lease_path: &lease_path,
        workspaces: workspace_set,
        workstation: &probe,
        now_ms: &clock,
    };
    let trust_store = load_trust_store()?;
    remote_lease::gate_remote(&ctx, approval, &trust_store, request, remote)
}

/// SG-000055 entry: remote-context requests must pass the local
/// remote-session lease gate before any policy or dispatch step, and local
/// remote-lease management never reaches workspace dispatch.
fn handle_envelope(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    workspace_set: &remote_lease::WorkspaceSet,
    envelope: RemoteRequestEnvelope,
) -> ResponseEnvelope {
    let RemoteRequestEnvelope {
        request,
        remote,
        profile,
    } = envelope;
    // SG-000108 decision 6: before any lease, policy or dispatch step.
    if let Err((code, message)) = profile_gate::gate(&request, profile.as_deref(), remote.as_ref())
    {
        let _ = audit.record(&request, POLICY_REVISION, "PROFILE_DENIED");
        return ResponseEnvelope::failure(request.request_id, code, message);
    }
    // SG132_SLICE8.md: Full Control requests (`fc.*`) are local only. A
    // remote one is refused here, before any remote-session lease, policy
    // or dispatch step, and no `fc.*` request reaches the Safe dispatcher.
    // Founder decision of 2026-12-02: a Git request (`git.*`, `fc.git`)
    // whose class is not offered, or that names no Git operation Orcel
    // offers, is refused here, before any remote-session lease, policy,
    // approval or journal step.
    if let Some(Err(error)) = git_classes::gate(&request) {
        let _ = audit.record(&request, POLICY_REVISION, "DENIED");
        return ResponseEnvelope::failure(request.request_id, error.code, error.message);
    }
    if fc_requests::is_request(&request.capability) {
        return handle_full_control(
            policy,
            audit,
            approval,
            request,
            remote.is_some(),
            profile.as_deref(),
        );
    }
    // SG-000108 slice 3c: a live shape the gate admitted (local,
    // `browser_structured`) is authorized in its live form and dispatched to
    // the live browser, never to the model-only browser shapes.
    if profile_gate::is_live_shape(&request) {
        return handle_live(policy, audit, approval, request);
    }
    // SG-000135 OB-02: a broker shape the gate admitted (local,
    // `browser_full`) runs through the Orcel Browser Session Broker.
    // SG-000135 OB-09: so does a remote-safe broker shape the gate admitted
    // for a remote caller under the remote `browser_full` profile, after the
    // SG-000055 STRONG remote-session lease for that profile and with every
    // approval it raises marked remote (the owner's Windows dialog).
    if profile_gate::is_browser_full_shape(&request) {
        let caller = browser_remote::Caller::of(remote.as_ref());
        if let Some(remote) = &remote {
            let approval = &OriginStamp::new(approval, remote);
            if let Err(error) = remote_session_gate(workspace_set, approval, &request, remote) {
                let _ = audit.record(&request, POLICY_REVISION, "REMOTE_DENIED");
                return ResponseEnvelope::failure(request.request_id, error.code, error.message);
            }
            return handle_browser_full(policy, audit, approval, request, &caller);
        }
        return handle_browser_full(policy, audit, approval, request, &caller);
    }
    // SG-000135 OB-08: Full Access browser lease management is the owner's
    // local path only: never remote, never under a tool surface profile,
    // and issuance needs STRONG presence.
    if browser_lease::is_management(&request.capability) {
        return handle_browser_lease(
            policy,
            audit,
            approval,
            request,
            remote.is_some(),
            profile.as_deref(),
        );
    }
    // XP-19: secrets are local-only and never reach workspace dispatch.
    if secret_store::is_secret_request(&request.capability) {
        return handle_secret(policy, audit, &request, remote.is_some());
    }
    // XP-01B: an unavailable lease store fails only the requests that need
    // it, below.
    let lease_path = orcel_policy::remote_session::default_lease_store_path()
        .map_err(|error| state_unavailable("remote-session lease store", &error));
    let probe = workstation::current;
    let clock = orcel_approval::now_ms;
    let ctx = lease_path
        .as_deref()
        .map(|lease_path| remote_lease::LeaseContext {
            lease_path,
            workspaces: workspace_set,
            workstation: &probe,
            now_ms: &clock,
        });
    if let Some(remote) = &remote {
        // Every approval this remote request raises, the lease's included, says it is remote.
        let approval = &OriginStamp::new(approval, remote);
        if uia::is_full_user_desktop_shape(&request.capability, &request.operation) {
            let _ = audit.record(&request, POLICY_REVISION, "REMOTE_DENIED");
            return ResponseEnvelope::failure(
                request.request_id,
                FailureCode::CapabilityDenied,
                "SG-000095 Full User desktop authority is local-only; Remote Full Control remains unavailable",
            );
        }
        if let Err(error) = remote_session_gate(workspace_set, approval, &request, remote) {
            let _ = audit.record(&request, POLICY_REVISION, "REMOTE_DENIED");
            return ResponseEnvelope::failure(request.request_id, error.code, error.message);
        }
        return handle_request(policy, audit, approval, request);
    }
    if request.capability == "remote.enrollment.authorize" && request.operation == "authorize" {
        if policy.workspace(&request.workspace_id).is_none() {
            let _ = audit.record(&request, POLICY_REVISION, "DENIED");
            return ResponseEnvelope::failure(
                request.request_id,
                FailureCode::WorkspaceDenied,
                "requested workspace is not configured",
            );
        }
        if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
            return *refused;
        }
        return match remote_lease::authorize_enrollment(approval, &request) {
            Ok(value) => {
                let _ = audit.record(&request, POLICY_REVISION, "SUCCESS");
                ResponseEnvelope::success(&request, value, POLICY_REVISION)
            }
            Err(error) => {
                let _ = audit.record(&request, POLICY_REVISION, "FAILED");
                ResponseEnvelope::failure(request.request_id, error.code, error.message)
            }
        };
    }
    if executable_admin::is_registry_management(&request.capability) {
        if policy.workspace(&request.workspace_id).is_none() {
            let _ = audit.record(&request, POLICY_REVISION, "DENIED");
            return ResponseEnvelope::failure(
                request.request_id,
                FailureCode::WorkspaceDenied,
                "requested workspace is not configured",
            );
        }
        if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
            return *refused;
        }
        return match executable_admin::dispatch_registry(
            &match orcel_policy::executable_registry::default_registry_path() {
                Ok(path) => path,
                Err(error) => {
                    let error = state_unavailable("executable registry", &error);
                    let _ = audit.record(&request, POLICY_REVISION, "FAILED");
                    return ResponseEnvelope::failure(
                        request.request_id,
                        error.code,
                        error.message,
                    );
                }
            },
            &workspace_set.roots,
            approval,
            &request,
            orcel_approval::now_ms(),
        ) {
            Ok(value) => {
                let _ = audit.record(&request, POLICY_REVISION, "SUCCESS");
                ResponseEnvelope::success(&request, value, POLICY_REVISION)
            }
            Err(error) => {
                let _ = audit.record(&request, POLICY_REVISION, "FAILED");
                ResponseEnvelope::failure(request.request_id, error.code, error.message)
            }
        };
    }
    if remote_lease::is_lease_management(&request.capability) {
        if policy.workspace(&request.workspace_id).is_none() {
            let _ = audit.record(&request, POLICY_REVISION, "DENIED");
            return ResponseEnvelope::failure(
                request.request_id,
                FailureCode::WorkspaceDenied,
                "requested workspace is not configured",
            );
        }
        if takes_authority_away(&request) {
            // A revoke runs whether or not it is recorded (see
            // `run_taking_away`).
            return run_taking_away(audit, request, POLICY_REVISION, |request| {
                ctx.as_ref()
                    .map_err(|error| ProviderError::new(error.code.clone(), error.message.clone()))
                    .and_then(|ctx| {
                        let trust_store = load_trust_store()?;
                        remote_lease::dispatch_lease_management(
                            ctx,
                            approval,
                            &trust_store,
                            request,
                        )
                    })
            });
        }
        if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
            return *refused;
        }
        let managed = ctx
            .as_ref()
            .map_err(|error| ProviderError::new(error.code.clone(), error.message.clone()))
            .and_then(|ctx| {
                let trust_store = load_trust_store()?;
                remote_lease::dispatch_lease_management(ctx, approval, &trust_store, &request)
            });
        return match managed {
            Ok(value) => {
                if let Err(error) = audit.record(&request, POLICY_REVISION, "SUCCESS") {
                    return ResponseEnvelope::failure(
                        request.request_id,
                        FailureCode::InternalError,
                        format!("audit write failed: {error}"),
                    );
                }
                ResponseEnvelope::success(&request, value, POLICY_REVISION)
            }
            Err(error) => {
                let _ = audit.record(&request, POLICY_REVISION, "FAILED");
                ResponseEnvelope::failure(request.request_id, error.code, error.message)
            }
        };
    }
    handle_request(policy, audit, approval, request)
}

/// XP-19 `secret.*`: refused for remote-context requests, then served by
/// the platform secret store of this account. The audit record carries the
/// fixed secret name only.
fn handle_secret(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    request: &RequestEnvelope,
    remote: bool,
) -> ResponseEnvelope {
    // The target is recorded only when it is one of the fixed names, so a
    // misused target can never carry a value into the audit log.
    let audited = RequestEnvelope {
        target: Some(
            request
                .target
                .as_deref()
                .and_then(secret_store::SecretName::parse)
                .map_or("invalid", secret_store::SecretName::as_str)
                .to_owned(),
        ),
        arguments: Value::Null,
        ..request.clone()
    };
    let fail = |outcome: &str, code: FailureCode, message: String| {
        let _ = audit.record(&audited, POLICY_REVISION, outcome);
        ResponseEnvelope::failure(request.request_id.clone(), code, message)
    };
    if remote {
        return fail(
            "REMOTE_DENIED",
            FailureCode::CapabilityDenied,
            "XP-19 secret storage is local-only".into(),
        );
    }
    if policy.workspace(&request.workspace_id).is_none() {
        return fail(
            "DENIED",
            FailureCode::WorkspaceDenied,
            "requested workspace is not configured".into(),
        );
    }
    if let Err(refused) = audit_before_dispatch(audit, &audited, POLICY_REVISION) {
        return *refused;
    }
    let lookup = |name: &str| std::env::var_os(name);
    match secret_store::dispatch(
        secret_store::SecretStore::open_default(),
        secret_store::legacy_device_key_path(&lookup),
        request,
    ) {
        Ok(value) => {
            let _ = audit.record(&audited, POLICY_REVISION, "SUCCESS");
            ResponseEnvelope::success(request, value, POLICY_REVISION)
        }
        Err(error) => fail("FAILED", error.code, error.message),
    }
}

/// XP-01B: a default state store whose private root cannot be established
/// fails the request closed instead of moving the store anywhere else.
fn state_unavailable(store: &str, error: &orcel_platform::PlatformError) -> ProviderError {
    ProviderError::new(
        FailureCode::ProviderUnavailable,
        format!("{store} is unavailable: {error}"),
    )
}

fn load_trust_store() -> Result<trust::TrustStore, ProviderError> {
    trust::default_trust_path()
        .map(trust::TrustStore::load_or_create)
        .map_err(|error| state_unavailable("trust store", &error))
}

/// SG-000135 OB-08: the owner's browser lease management (list and revoke
/// through the authority service; issue is refused: leases come from the
/// service's grant flow only). A remote caller or a request naming a tool
/// surface profile (an MCP edge) is refused before anything is read or asked.
fn handle_browser_lease(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    request: RequestEnvelope,
    remote: bool,
    profile: Option<&str>,
) -> ResponseEnvelope {
    if let Err(error) = browser_lease::refuse_untrusted(remote, profile) {
        let state = if remote { "REMOTE_DENIED" } else { "DENIED" };
        let _ = audit.record(&request, POLICY_REVISION, state);
        return ResponseEnvelope::failure(request.request_id, error.code, error.message);
    }
    if policy.workspace(&request.workspace_id).is_none() {
        let _ = audit.record(&request, POLICY_REVISION, "DENIED");
        return ResponseEnvelope::failure(
            request.request_id,
            FailureCode::WorkspaceDenied,
            "requested workspace is not configured",
        );
    }
    // SG-000132 slice 2: orceld issues no lease; list and revoke go to the
    // authority service.
    let _ = approval;
    // WP1-03: the dispatch record first. A revoke only takes authority away,
    // so, like `task.stop`, it is never withheld for want of a record (see
    // `run_taking_away`).
    if takes_authority_away(&request) {
        return run_taking_away(audit, request, POLICY_REVISION, |request| {
            let manager = authority_link::ServiceLeaseManager::for_this_build();
            browser_lease::dispatch_management(&manager, request, orcel_approval::now_ms())
        });
    }
    if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
        return *refused;
    }
    let manager = authority_link::ServiceLeaseManager::for_this_build();
    let result = browser_lease::dispatch_management(&manager, &request, orcel_approval::now_ms());
    finish(audit, request, POLICY_REVISION, result)
}

/// SG132_SLICE8.md: a Full Control request (`fc.*`). A remote caller, or a
/// request naming a tool surface other than `desktop_structured`, is
/// refused before anything is read or asked; then the request's own form,
/// a configured workspace (which only fills the envelope, as for the
/// desktop tools) and orceld's dispatch record; then the dispatcher, whose
/// lease check, approval where one is needed, and the service's audit-first
/// `Authorize` come before anything runs.
fn handle_full_control(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    request: RequestEnvelope,
    remote: bool,
    profile: Option<&str>,
) -> ResponseEnvelope {
    if let Err(error) = fc_requests::refuse_untrusted(remote, profile) {
        let state = if remote {
            "REMOTE_DENIED"
        } else {
            "PROFILE_DENIED"
        };
        let _ = audit.record(&request, POLICY_REVISION, state);
        return ResponseEnvelope::failure(request.request_id, error.code, error.message);
    }
    if let Err(error) = fc_requests::validate(&request) {
        let _ = audit.record(&request, POLICY_REVISION, "DENIED");
        return ResponseEnvelope::failure(request.request_id, error.code, error.message);
    }
    if policy.workspace(&request.workspace_id).is_none() {
        let _ = audit.record(&request, POLICY_REVISION, "DENIED");
        return ResponseEnvelope::failure(
            request.request_id,
            FailureCode::WorkspaceDenied,
            "requested workspace is not configured",
        );
    }
    if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
        return *refused;
    }
    let result = fc_requests::dispatch_installed(approval, &request, remote);
    finish(audit, request, POLICY_REVISION, result)
}

/// SG-000108 slice 3c: a live browser shape, after the profile gate.
fn handle_live(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    request: RequestEnvelope,
) -> ResponseEnvelope {
    let decision = match policy.authorize_live_browser(&request) {
        Ok(decision) => decision,
        Err(error) => {
            let _ = audit.record(&request, POLICY_REVISION, "DENIED");
            return ResponseEnvelope::failure(request.request_id, error.code, error.message);
        }
    };
    if let Err(refused) = audit_before_dispatch(audit, &request, decision.policy_revision) {
        return *refused;
    }
    let result = live_dispatch::dispatch(&decision.workspace, approval, &request);
    finish(audit, request, decision.policy_revision, result)
}

/// SG-000135 OB-02: a `browser_full` broker shape, after the profile gate.
/// Its own form is checked, then (for an action that maps onto a live host
/// action) that action's live form, before anything runs.
fn handle_browser_full(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    request: RequestEnvelope,
    caller: &browser_remote::Caller,
) -> ResponseEnvelope {
    let deny = |request: RequestEnvelope, error: ProviderError| {
        let _ = audit.record(&request, POLICY_REVISION, "DENIED");
        ResponseEnvelope::failure(request.request_id, error.code, error.message)
    };
    let action = match browser_full::parse(&request) {
        Ok(action) => action,
        Err(error) => return deny(request, error),
    };
    // SG-000135 OB-09: a remote caller never uses or manages a persistent
    // Orcel-managed profile (the profile gate refused it already).
    if let Err(error) = browser_remote::refuse_remote_profile(caller, &action) {
        return deny(request, error);
    }
    if let Some(live) = action.live_request(&request, browser_full::VALIDATION_PAGE_ID, 0) {
        if let Err(error) = policy.authorize_live_browser(&live) {
            return deny(request, ProviderError::new(error.code, error.message));
        }
    }
    let Some(workspace) = policy.workspace(&request.workspace_id).cloned() else {
        return deny(
            request,
            ProviderError::new(
                FailureCode::WorkspaceDenied,
                "requested workspace is not configured",
            ),
        );
    };
    if let Err(refused) = audit_before_dispatch(audit, &request, POLICY_REVISION) {
        return *refused;
    }
    let result = live_dispatch::dispatch_full(&workspace, approval, &request, &action, caller);
    finish(audit, request, POLICY_REVISION, result)
}

fn handle_request(
    policy: &PolicyEngine,
    audit: &AuditLogger,
    approval: &impl ApprovalBroker,
    request: RequestEnvelope,
) -> ResponseEnvelope {
    let decision = match policy.authorize(&request) {
        Ok(decision) => decision,
        Err(error) => {
            let _ = audit.record(&request, POLICY_REVISION, "DENIED");
            return ResponseEnvelope::failure(request.request_id, error.code, error.message);
        }
    };

    if takes_authority_away(&request) {
        // A trust revoke or the emergency revoke runs whether or not it is
        // recorded (see `run_taking_away`).
        return run_taking_away(audit, request, decision.policy_revision, |request| {
            let browser_resolver = browser::system_resolver();
            let mut stores = DefaultStores::default();
            dispatch_with(
                policy,
                &decision.workspace,
                approval,
                &mut stores,
                request,
                &browser_resolver,
            )
        });
    }
    if let Err(refused) = audit_before_dispatch(audit, &request, decision.policy_revision) {
        return *refused;
    }
    let browser_resolver = browser::system_resolver();
    let mut stores = DefaultStores::default();
    let result = dispatch_with(
        policy,
        &decision.workspace,
        approval,
        &mut stores,
        &request,
        &browser_resolver,
    );
    finish(audit, request, decision.policy_revision, result)
}

/// WP1-03 write before dispatch (spec 4.8): the request's `dispatch` record
/// is in the audit chain, flushed, before anything runs; when it cannot be
/// written the request is refused and nothing is dispatched (its outcome is
/// still recorded as `AUDIT_REFUSED`, in the plain log at least). The cost
/// is availability, by design: while the chain cannot be written (a disk
/// error, a lock held past its wait, or a chain that does not verify) every
/// dispatch is refused, until the operator runs `orceld audit-verify` to
/// see why and `orceld audit-move-aside`, which keeps the file and opens a
/// new one linked to its last verifiable record.
///
/// The record waits for the chain's lock while the line of writers ahead
/// of it in this orceld keeps moving, up to 60 s for the whole record (one
/// record takes the lock two or three times; the bound covers them all,
/// see `orcel_audit::LockWait`). A request that only takes authority away
/// ([`takes_authority_away`]) never comes here: it is never refused for
/// want of a record, see [`run_taking_away`].
pub(crate) fn audit_before_dispatch(
    audit: &AuditLogger,
    request: &RequestEnvelope,
    policy_revision: &str,
) -> Result<(), Box<ResponseEnvelope>> {
    audit
        .record_dispatch(request, policy_revision)
        .map_err(|error| {
            let _ = audit.record(request, policy_revision, "AUDIT_REFUSED");
            Box::new(ResponseEnvelope::failure(
                request.request_id.clone(),
                FailureCode::InternalError,
                format!("audit write failed before dispatch; nothing was dispatched: {error}"),
            ))
        })
}

/// Whether `request` only takes authority away (a revoke of a lease, of a
/// workspace's trust, or the emergency revoke), so that its audit records
/// must not wait long for the chain's lock behind ordinary ones. (`task.stop`
/// on the app API is recorded the same way, in `app_api`.)
pub(crate) fn takes_authority_away(request: &RequestEnvelope) -> bool {
    matches!(
        (request.capability.as_str(), request.operation.as_str()),
        ("browser.lease.revoke", "revoke")
            | ("remote.lease.revoke", "revoke")
            | ("workspace.trust.revoke", "revoke")
            | ("trust.revoke_emergency", "revoke")
    )
}

/// WP1-03 for a request that only takes authority away
/// ([`takes_authority_away`]): its dispatch record first; then `run`,
/// whether or not that record was written, since refusing a revoke for
/// want of a record would leave the authority in place; then its outcome.
/// Granting authority is not done here and stays refused without a
/// record ([`audit_before_dispatch`]).
///
/// The dispatch record waits for the chain's lock about 1 s at most
/// (`LockWait::Brief`), still first whenever the lock is free; the outcome
/// record at most 10 s (`AuditLogger::taking_authority_away`). Each bound
/// is per record, over every attempt it makes to take the lock (an anchor
/// marker the record makes due included), never behind a long line of
/// ordinary records. (On Windows, a step under the lock that waits on
/// another program's opportunistic lock still gets about 1 s when it begins
/// near that bound, so a dispatch record can then take about 2 s.) The caller
/// always gets the real result: a revoke that ran is never reported failed
/// because a record was not written. What the chain did not take is kept
/// in the plain log for later: `DISPATCHED_UNRECORDED` when the dispatch
/// record failed, or the outcome's own plain line (written whether or not
/// the chain took it) when only the outcome record failed; and on stderr.
pub(crate) fn run_taking_away(
    audit: &AuditLogger,
    request: RequestEnvelope,
    policy_revision: &str,
    run: impl FnOnce(&RequestEnvelope) -> Result<Value, ProviderError>,
) -> ResponseEnvelope {
    let audit = audit.taking_authority_away();
    // Record first, but wait for the chain only about a second: the revoke
    // runs either way, so a longer wait would only delay it.
    let recorded = audit
        .waiting(orcel_audit::LockWait::Brief)
        .record_dispatch(&request, policy_revision)
        .is_ok();
    let result = run(&request);
    if !recorded {
        eprintln!(
            "orceld: {} ran although its dispatch record could not be written to the audit chain",
            request.capability
        );
        return finish_unrecorded(&audit, request, policy_revision, result);
    }
    let state = match &result {
        Ok(_) => "SUCCESS",
        Err(error) => outcome_state(error),
    };
    if let Err(error) = audit.record(&request, policy_revision, state) {
        eprintln!(
            "orceld: the outcome of {} ({state}) could not be written to the audit chain: {error}",
            request.capability
        );
    }
    respond(request, policy_revision, result)
}

/// The response of an authority-reducing request (a revoke) that ran
/// although its dispatch record could not be written: the plain log says
/// `DISPATCHED_UNRECORDED`, synced to disk before the chain is tried
/// again (about 1 s at most), and the caller gets the real result, never
/// an internal error for want of a record.
fn finish_unrecorded(
    audit: &AuditLogger,
    request: RequestEnvelope,
    policy_revision: &str,
    result: Result<Value, ProviderError>,
) -> ResponseEnvelope {
    let _ = audit
        .waiting(orcel_audit::LockWait::Brief)
        .record_unrecorded_dispatch(&request, policy_revision, None);
    respond(request, policy_revision, result)
}

/// The caller's response for `result`, recorded or not.
fn respond(
    request: RequestEnvelope,
    policy_revision: &str,
    result: Result<Value, ProviderError>,
) -> ResponseEnvelope {
    match result {
        Ok(value) => ResponseEnvelope::success(&request, value, policy_revision),
        Err(error) => ResponseEnvelope::failure(request.request_id, error.code, error.message),
    }
}

/// The audit outcome of a dispatch that failed with `error`.
fn outcome_state(error: &ProviderError) -> &'static str {
    match error.code {
        FailureCode::ApprovalDenied => "APPROVAL_DENIED",
        FailureCode::ApprovalUnavailable => "APPROVAL_UNAVAILABLE",
        FailureCode::TargetStale => "TARGET_STALE",
        FailureCode::HumanVerificationRequired => "HUMAN_VERIFICATION_REQUIRED",
        FailureCode::HumanTakeover => "HUMAN_TAKEOVER",
        FailureCode::ProcessTimeout => "PROCESS_TIMEOUT",
        FailureCode::ProcessTerminationUnverified => "PROCESS_TERMINATION_UNVERIFIED",
        FailureCode::OutputLimit => "OUTPUT_LIMIT",
        _ => "FAILED",
    }
}

/// Audit a dispatched request's outcome and build its response.
fn finish(
    audit: &AuditLogger,
    request: RequestEnvelope,
    policy_revision: &str,
    result: Result<Value, ProviderError>,
) -> ResponseEnvelope {
    // Founder decision of 2026-12-02: what a Git request did (its class and
    // the refs and object ids Git reported) goes to the audit chain before
    // its outcome record. A success whose evidence cannot be written is
    // answered as an audit failure.
    if let Some(Ok(class)) = git_classes::gate(&request) {
        let written = audit
            .chain()
            .append(git_classes::evidence(&request, class, &result));
        if let (Err(error), Ok(_)) = (&written, &result) {
            let _ = audit.record(&request, policy_revision, "AUDIT_REFUSED");
            return ResponseEnvelope::failure(
                request.request_id,
                FailureCode::InternalError,
                format!("audit write of the Git execution evidence failed: {error}"),
            );
        }
    }
    match result {
        Ok(value) => {
            if let Err(error) = audit.record(&request, policy_revision, "SUCCESS") {
                return ResponseEnvelope::failure(
                    request.request_id,
                    FailureCode::InternalError,
                    format!("audit write failed: {error}"),
                );
            }
            ResponseEnvelope::success(&request, value, policy_revision)
        }
        Err(error) => {
            let state = outcome_state(&error);
            let _ = audit.record(&request, policy_revision, state);
            ResponseEnvelope::failure(request.request_id, error.code, error.message)
        }
    }
}

/// XP-01B: the trust store and the browser profile root a request may use.
/// A request resolves only the stores it uses, so an unavailable store fails
/// closed only the requests that need it.
trait StateStores {
    fn trust_store(&mut self) -> Result<&mut trust::TrustStore, ProviderError>;
    fn browser_root(&mut self) -> Result<PathBuf, ProviderError>;
}

/// The default stores, each resolved from the process environment on first
/// use.
#[derive(Default)]
struct DefaultStores {
    trust: Option<trust::TrustStore>,
}

impl StateStores for DefaultStores {
    fn trust_store(&mut self) -> Result<&mut trust::TrustStore, ProviderError> {
        if self.trust.is_none() {
            self.trust = Some(load_trust_store()?);
        }
        self.trust.as_mut().ok_or_else(|| {
            ProviderError::new(FailureCode::InternalError, "trust store was not loaded")
        })
    }

    fn browser_root(&mut self) -> Result<PathBuf, ProviderError> {
        orcel_provider_browser::default_profile_root()
            .map_err(|error| state_unavailable("browser profile", &error))
    }
}

/// Stores the caller already resolved.
#[cfg(test)]
struct GivenStores<'a> {
    trust: &'a mut trust::TrustStore,
    browser_root: &'a Path,
}

#[cfg(test)]
impl StateStores for GivenStores<'_> {
    fn trust_store(&mut self) -> Result<&mut trust::TrustStore, ProviderError> {
        Ok(self.trust)
    }

    fn browser_root(&mut self) -> Result<PathBuf, ProviderError> {
        Ok(self.browser_root.to_path_buf())
    }
}

/// Every browser capability is named `browser.*`; no other dispatcher
/// handles one.
fn is_browser_request(request: &RequestEnvelope) -> bool {
    request.capability.starts_with("browser.")
}

#[cfg(test)]
fn dispatch(
    policy: &PolicyEngine,
    workspace: &Workspace,
    approval: &impl ApprovalBroker,
    trust_store: &mut trust::TrustStore,
    request: &RequestEnvelope,
    browser_resolver: &impl orcel_provider_browser::DnsResolver,
    browser_root: &Path,
) -> Result<Value, ProviderError> {
    let mut stores = GivenStores {
        trust: trust_store,
        browser_root,
    };
    dispatch_with(
        policy,
        workspace,
        approval,
        &mut stores,
        request,
        browser_resolver,
    )
}

fn dispatch_with(
    policy: &PolicyEngine,
    workspace: &Workspace,
    approval: &impl ApprovalBroker,
    stores: &mut impl StateStores,
    request: &RequestEnvelope,
    browser_resolver: &impl orcel_provider_browser::DnsResolver,
) -> Result<Value, ProviderError> {
    // SG-000120 RJ-02: an approval prompt for a target whose latest step has
    // an unknown outcome says so.
    let approval = &mutation_journal::UnknownNotice {
        approval,
        sink: mutation_journal::global(),
    };
    // SG-000126: report tasks have their own entry in the request loop
    // (`report_task::handle_envelope`); they never run on this path.
    if report_task::is_report_request(request) {
        return Err(ProviderError::new(
            FailureCode::CapabilityDenied,
            "report requests are handled only by the SG-000126 report task entry",
        ));
    }
    if let Some(result) = fs_mutation::dispatch_fs_mutation(workspace, approval, request)? {
        return Ok(result);
    }
    if let Some(result) = dispatch_trust(workspace, approval, stores, request)? {
        return Ok(result);
    }
    if let Some(result) = uia::dispatch_uia(workspace, approval, request)? {
        return Ok(result);
    }
    if let Some(result) = clipboard::dispatch_clipboard(workspace, approval, request)? {
        return Ok(result);
    }
    // WI-06: optional search adapters, after policy admitted the shape.
    if let Some(result) = search::dispatch_default(workspace, approval, request)? {
        return Ok(result);
    }
    if is_browser_request(request) {
        if let Some(result) =
            dispatch_browser(workspace, approval, stores, request, browser_resolver)?
        {
            return Ok(result);
        }
    }
    if orcel_policy::approval_class_for(&request.capability, &request.operation)
        == ApprovalClass::Strong
    {
        return Err(ProviderError::new(
            FailureCode::CapabilityDenied,
            "STRONG-class operations require platform-mediated presence and no STRONG execution authority is authorized for this shape; failing closed without SOFT downgrade",
        ));
    }
    let push_lookup = git_push::PolicyPushLookup { policy };
    let push_resolver = git_push::system_resolver();
    if let Some(result) =
        git_push::dispatch(workspace, approval, request, &push_lookup, &push_resolver)?
    {
        return Ok(result);
    }
    let fetch_lookup = git_fetch::PolicyFetchLookup { policy };
    let fetch_resolver = git_fetch::system_resolver();
    if let Some(result) =
        git_fetch::dispatch(workspace, approval, request, &fetch_lookup, &fetch_resolver)?
    {
        return Ok(result);
    }
    if let Some(result) = git_mutation::dispatch(workspace, approval, request)? {
        return Ok(result);
    }
    legacy::dispatch_bridge(policy, workspace, approval, request)
}

fn dispatch_browser(
    workspace: &Workspace,
    approval: &impl ApprovalBroker,
    stores: &mut impl StateStores,
    request: &RequestEnvelope,
    browser_resolver: &impl orcel_provider_browser::DnsResolver,
) -> Result<Option<Value>, ProviderError> {
    let browser_root = stores.browser_root()?;
    let browser_root = browser_root.as_path();
    if let Some(result) =
        browser::dispatch_navigation(workspace, approval, request, browser_resolver, browser_root)?
    {
        return Ok(Some(result));
    }
    if let Some(result) = browser::dispatch_observation(workspace, request, browser_root)? {
        return Ok(Some(result));
    }
    if let Some(result) = browser::dispatch_actuation(workspace, approval, request, browser_root)? {
        return Ok(Some(result));
    }
    if let Some(result) =
        browser::dispatch_download(workspace, approval, request, browser_resolver, browser_root)?
    {
        return Ok(Some(result));
    }
    if request.capability == "browser.upload" {
        let trust = stores.trust_store()?.get(&workspace.id);
        if let Some(result) = browser::dispatch_upload(
            workspace,
            approval,
            request,
            trust.trusted,
            trust.revision,
            browser_root,
        )? {
            return Ok(Some(result));
        }
    }
    browser::dispatch(workspace, request, browser_resolver, browser_root)
}

fn dispatch_trust(
    workspace: &Workspace,
    approval: &impl ApprovalBroker,
    stores: &mut impl StateStores,
    request: &RequestEnvelope,
) -> Result<Option<Value>, ProviderError> {
    match (request.capability.as_str(), request.operation.as_str()) {
        ("workspace.trust.get", "get") => {
            let status = stores.trust_store()?.get(&request.workspace_id);
            Ok(Some(json!({
                "workspace_id": status.workspace_id,
                "trusted": status.trusted,
                "revision": status.revision,
                "provenance_method": status.provenance_method,
                "updated_at_ms": status.updated_at_ms,
                "policy_revision": status.policy_revision,
            })))
        }
        ("workspace.trust.grant", "grant") => {
            change_trust(workspace, approval, stores.trust_store()?, request, true).map(Some)
        }
        ("workspace.trust.revoke", "revoke") => {
            change_trust(workspace, approval, stores.trust_store()?, request, false).map(Some)
        }
        ("trust.revoke_emergency", "revoke") => {
            let digest = revoke_digest(workspace, request);
            let prompt = orcel_approval::ApprovalPrompt::new_strong(
                workspace.id.clone(),
                POLICY_REVISION,
                "emergency revoke all pending approvals",
                request.workspace_id.clone(),
                format!("workspace={} policy={POLICY_REVISION}", workspace.id),
                digest.clone(),
            );
            let epoch = advance_epoch_and_stop_browsers(approval, &prompt)?;
            let (full_control_epoch, leases_revoked) = revoke_every_authority(
                || {
                    orcel_policy::full_control_store::revoke_default_if_present()
                        .map_err(|error| error.message)
                },
                || {
                    orcel_policy::remote_session::default_lease_store_path()
                        .map_err(|error| state_unavailable("remote-session lease store", &error))
                        .and_then(|lease_path| {
                            remote_lease::revoke_all(&lease_path, orcel_approval::now_ms())
                        })
                        .map_err(|error| error.message)
                },
            )?;
            Ok(Some(json!({
                "workspace_id": request.workspace_id,
                "revoke_epoch": epoch,
                "full_control_authority_epoch": full_control_epoch,
                "remote_leases_revoked": leases_revoked,
                "policy_revision": POLICY_REVISION,
            })))
        }
        ("approval.history.query", "query") => {
            let limit = history_limit(request)?;
            let entries = approval.history(limit);
            let items: Vec<Value> = entries
                .iter()
                .map(|entry| {
                    json!({
                        "id": entry.id,
                        "digest": entry.digest,
                        "workspace_id": entry.workspace_id,
                        "policy_revision": entry.policy_revision,
                        "decision": format!("{:?}", entry.decision),
                        "approval_class": entry.approval_class.as_str(),
                        "presence_outcome": entry.presence_outcome.as_str(),
                        "presence_method": entry.presence_method,
                        "epoch": entry.epoch,
                        "is_revoke": entry.is_revoke,
                        "requested_at_ms": entry.requested_at_ms,
                        "decided_at_ms": entry.decided_at_ms,
                        "expires_at_ms": entry.expires_at_ms,
                        "reuse_scope": entry.reuse_scope,
                        "consumed": entry.consumed,
                        // `null` for records written before origins were recorded.
                        "origin": entry.origin,
                    })
                })
                .collect();
            Ok(Some(json!({"entries": items})))
        }
        ("trust.history.query", "query") => {
            let limit = history_limit(request)?;
            let entries = stores.trust_store()?.history(limit);
            let items: Vec<Value> = entries
                .iter()
                .map(|entry| {
                    json!({
                        "workspace_id": entry.workspace_id,
                        "trusted": entry.trusted,
                        "revision": entry.revision,
                        "provenance_method": entry.provenance_method,
                        "updated_at_ms": entry.updated_at_ms,
                        "policy_revision": entry.policy_revision,
                    })
                })
                .collect();
            Ok(Some(json!({"entries": items})))
        }
        _ => Ok(None),
    }
}

fn change_trust(
    workspace: &Workspace,
    approval: &impl ApprovalBroker,
    trust_store: &mut trust::TrustStore,
    request: &RequestEnvelope,
    requested_trusted: bool,
) -> Result<Value, ProviderError> {
    let before = trust_store.get(&request.workspace_id);
    let digest = trust_digest(workspace, request, &before, requested_trusted);
    let action = if requested_trusted {
        "grant workspace trust"
    } else {
        "revoke workspace trust"
    };
    let prompt = orcel_approval::ApprovalPrompt::new_strong(
        workspace.id.clone(),
        POLICY_REVISION,
        action,
        request.workspace_id.clone(),
        format!(
            "workspace={} requested_trusted={requested_trusted} current_trusted={} current_revision={} policy={POLICY_REVISION}",
            request.workspace_id, before.trusted, before.revision
        ),
        digest.clone(),
    );
    let token = approval
        .request_token(&prompt)
        .map_err(|error| ProviderError::new(error.code, error.message))?;
    approval
        .consume(
            &token,
            &orcel_approval::ConsumeExpectation::strong(
                digest,
                workspace.id.clone(),
                POLICY_REVISION,
            ),
            orcel_approval::now_ms(),
        )
        .map_err(|error| ProviderError::new(error.code, error.message))?;
    let after = trust_store.get(&request.workspace_id);
    if after.trusted != before.trusted || after.revision != before.revision {
        return Err(ProviderError::new(
            FailureCode::TargetStale,
            "workspace trust state changed after approval; trust change fails closed",
        ));
    }
    let method = approval
        .history(1)
        .first()
        .map(|entry| entry.presence_method.clone())
        .unwrap_or_else(|| "unknown".to_owned());
    let status = if requested_trusted {
        trust_store.grant(
            &request.workspace_id,
            POLICY_REVISION,
            &method,
            orcel_approval::now_ms(),
        )?
    } else {
        trust_store.revoke_workspace(
            &request.workspace_id,
            POLICY_REVISION,
            &method,
            orcel_approval::now_ms(),
        )?
    };
    Ok(json!({
        "workspace_id": status.workspace_id,
        "trusted": status.trusted,
        "revision": status.revision,
        "provenance_method": status.provenance_method,
        "updated_at_ms": status.updated_at_ms,
        "policy_revision": status.policy_revision,
    }))
}

fn trust_digest(
    workspace: &Workspace,
    request: &RequestEnvelope,
    before: &trust::TrustStatus,
    requested_trusted: bool,
) -> String {
    let mut hasher = Sha256::new();
    digest_field(&mut hasher, b"ORCEL_TRUST_APPROVAL_V1");
    digest_field(&mut hasher, workspace.id.as_bytes());
    digest_field(&mut hasher, POLICY_REVISION.as_bytes());
    digest_field(&mut hasher, request.capability.as_bytes());
    digest_field(&mut hasher, request.operation.as_bytes());
    digest_field(&mut hasher, request.workspace_id.as_bytes());
    digest_field(
        &mut hasher,
        (if requested_trusted { "grant" } else { "revoke" }).as_bytes(),
    );
    digest_field(
        &mut hasher,
        (if before.trusted { "1" } else { "0" }).as_bytes(),
    );
    digest_field(&mut hasher, before.revision.to_string().as_bytes());
    hex_lower(&hasher.finalize())
}

fn revoke_digest(workspace: &Workspace, request: &RequestEnvelope) -> String {
    let mut hasher = Sha256::new();
    digest_field(&mut hasher, b"ORCEL_REVOKE_APPROVAL_V1");
    digest_field(&mut hasher, workspace.id.as_bytes());
    digest_field(&mut hasher, request.capability.as_bytes());
    digest_field(&mut hasher, request.operation.as_bytes());
    digest_field(&mut hasher, request.workspace_id.as_bytes());
    hex_lower(&hasher.finalize())
}

fn history_limit(request: &RequestEnvelope) -> Result<usize, ProviderError> {
    match request.arguments.get("limit") {
        None => Ok(50),
        Some(value) => {
            let limit = value.as_u64().ok_or_else(|| {
                ProviderError::new(
                    FailureCode::InvalidRequest,
                    "history query limit must be an unsigned integer",
                )
            })? as usize;
            if !(1..=200).contains(&limit) {
                return Err(ProviderError::new(
                    FailureCode::InvalidRequest,
                    "history query limit must be between 1 and 200",
                ));
            }
            Ok(limit)
        }
    }
}

fn digest_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcel_approval::test_support::FixedApprovalBroker;
    use orcel_approval::ApprovalDecision;
    use orcel_provider_browser::ProviderError as BrowserError;
    use serde_json::json;
    use std::fs;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct StaticBrowserResolver {
        addresses: Vec<IpAddr>,
    }

    impl orcel_provider_browser::DnsResolver for StaticBrowserResolver {
        fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, BrowserError> {
            Ok(self.addresses.clone())
        }
    }

    fn public_browser_resolver() -> StaticBrowserResolver {
        StaticBrowserResolver {
            addresses: vec!["93.184.216.34".parse().unwrap()],
        }
    }

    pub(super) fn next_temp_sequence() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        // macOS clocks tick in microseconds, so a timestamp alone can repeat
        // across parallel tests in one process.
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    }

    fn temp_root() -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        let root = std::env::temp_dir().join(format!("orcel-sg21-main-{suffix}"));
        fs::create_dir_all(&root).expect("root");
        root
    }

    fn temp_trust_path() -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        std::env::temp_dir().join(format!(
            "orcel-sg21-trust-{}-{suffix}.jsonl",
            std::process::id()
        ))
    }

    fn temp_browser_root(label: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        std::env::temp_dir().join(format!(
            "orcel-sg21-browser-{label}-{}-{suffix}",
            std::process::id()
        ))
    }

    fn trust_store_at(path: &Path) -> trust::TrustStore {
        trust::TrustStore::load_or_create(path.to_path_buf())
    }

    fn git(cwd: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_device())
            .output()
            .expect("git");
        assert!(
            output.status.success(),
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn policy_for(workspace: &Workspace) -> PolicyEngine {
        PolicyEngine::with_destinations(
            vec![workspace.clone()],
            Vec::new(),
            vec![orcel_policy::PushDestination {
                workspace_id: "default".into(),
                id: "test-origin".into(),
                canonical_url: "https://example.com/repo.git".into(),
                hostname: "example.com".into(),
                port: 443,
                credential_reference: "anonymous".into(),
            }],
        )
        .expect("policy")
    }

    fn browser_request(capability: &str, operation: &str, arguments: Value) -> RequestEnvelope {
        RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: "sg21-browser".into(),
            client_session_id: "session".into(),
            workspace_id: "default".into(),
            capability: capability.into(),
            operation: operation.into(),
            target: None,
            arguments,
        }
    }

    #[test]
    fn sg000021_profile_status_dispatches_isolated_identity() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let request = browser_request("browser.profile", "status", json!({}));
        policy.authorize(&request).expect("policy");
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("status");
        let result = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("dispatch");
        assert_eq!(result["isolated"], true);
        assert_eq!(result["personal_data"], false);
        assert_eq!(result["workspace_id"], "default");
        assert_eq!(result["policy_revision"], POLICY_REVISION);
        let marker = browser_root.join("ORCEL_AUTOMATION_PROFILE");
        assert!(marker.is_file(), "profile marker must exist");
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    /// XP-01B: stores whose private root may be unavailable, counting how
    /// often each is resolved.
    struct PartialStores {
        trust: Option<trust::TrustStore>,
        browser_root: Option<PathBuf>,
        trust_resolved: usize,
        browser_resolved: usize,
    }

    impl StateStores for PartialStores {
        fn trust_store(&mut self) -> Result<&mut trust::TrustStore, ProviderError> {
            self.trust_resolved += 1;
            self.trust.as_mut().ok_or_else(|| {
                state_unavailable(
                    "trust store",
                    &orcel_platform::PlatformError::StateRootUnavailable("test".into()),
                )
            })
        }

        fn browser_root(&mut self) -> Result<PathBuf, ProviderError> {
            self.browser_resolved += 1;
            self.browser_root.clone().ok_or_else(|| {
                state_unavailable(
                    "browser profile",
                    &orcel_platform::PlatformError::StateRootUnavailable("test".into()),
                )
            })
        }
    }

    fn lazy_store_fixture() -> (PathBuf, Workspace, PolicyEngine) {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        (root, workspace, policy)
    }

    #[test]
    fn xp01b_unavailable_browser_root_fails_only_browser_requests() {
        let (root, workspace, policy) = lazy_store_fixture();
        let trust_path = temp_trust_path();
        let mut stores = PartialStores {
            trust: Some(trust_store_at(&trust_path)),
            browser_root: None,
            trust_resolved: 0,
            browser_resolved: 0,
        };
        let approval = FixedApprovalBroker(ApprovalDecision::Denied);
        let resolver = public_browser_resolver();
        let run = |stores: &mut PartialStores, capability: &str, operation: &str| {
            let request = browser_request(capability, operation, json!({}));
            dispatch_with(&policy, &workspace, &approval, stores, &request, &resolver)
        };
        let history = run(&mut stores, "approval.history.query", "query").expect("history");
        assert!(history["entries"].is_array());
        let trust = run(&mut stores, "workspace.trust.get", "get").expect("trust");
        assert_eq!(trust["trusted"], false);
        assert_eq!(
            stores.browser_resolved, 0,
            "non-browser requests never resolve it"
        );
        let error = run(&mut stores, "browser.profile", "status").expect_err("browser");
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert!(error.message.contains("browser profile is unavailable"));
        assert_eq!(stores.browser_resolved, 1);
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
    }

    #[test]
    fn xp01b_unavailable_trust_store_fails_only_requests_that_use_it() {
        let (root, workspace, policy) = lazy_store_fixture();
        let browser_root = temp_browser_root("lazy-trust");
        let mut stores = PartialStores {
            trust: None,
            browser_root: Some(browser_root.clone()),
            trust_resolved: 0,
            browser_resolved: 0,
        };
        let approval = FixedApprovalBroker(ApprovalDecision::Denied);
        let resolver = public_browser_resolver();
        let run = |stores: &mut PartialStores, capability: &str, operation: &str| {
            let request = browser_request(capability, operation, json!({}));
            dispatch_with(&policy, &workspace, &approval, stores, &request, &resolver)
        };
        run(&mut stores, "approval.history.query", "query").expect("history");
        let status = run(&mut stores, "browser.profile", "status").expect("browser status");
        assert_eq!(status["isolated"], true);
        assert_eq!(
            stores.trust_resolved, 0,
            "neither request resolves the trust store"
        );
        for (capability, operation) in [
            ("workspace.trust.get", "get"),
            ("trust.history.query", "query"),
        ] {
            let error = run(&mut stores, capability, operation).expect_err(capability);
            assert_eq!(error.code, FailureCode::ProviderUnavailable, "{capability}");
            assert!(error.message.contains("trust store is unavailable"));
        }
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000021_destination_validate_accepts_public_and_denies_ssrf_and_widening() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("validate");

        let accepted = browser_request(
            "browser.destination",
            "validate",
            json!({"url": "https://example.com/docs"}),
        );
        policy.authorize(&accepted).expect("policy");
        let result = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &accepted,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("dispatch");
        assert_eq!(result["origin"], "https://example.com:443");

        let loopback = StaticBrowserResolver {
            addresses: vec!["127.0.0.1".parse().unwrap()],
        };
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &accepted,
            &loopback,
            &browser_root,
        )
        .expect_err("loopback must fail closed");
        assert_eq!(error.code, FailureCode::CapabilityDenied);

        let widened = browser_request(
            "browser.destination",
            "validate",
            json!({"url": "https://evil.example.com/", "expected_origin": "https://example.com/"}),
        );
        policy.authorize(&widened).expect("shape authorized");
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &widened,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("redirect widening must fail closed");
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000021_actuation_dispatch_fails_closed_without_soft_downgrade() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("actuation");
        for (capability, operation) in [
            ("browser.navigate", "navigate"),
            // NOTE (SG-000024 successor): structured browser.dom/click and
            // browser.dom/fill are authorized successor shapes covered by
            // the SG-000024 actuation tests; they no longer fail closed here.
            // NOTE (SG-000025 successor): scoped browser.download/preview and
            // browser.download/download are authorized successor shapes
            // covered by the SG-000025 download tests; they no longer fail
            // closed here. Downloaded-file execution, opening, extraction,
            // and upload remain denied in every successor grain.
            ("browser.download", "execute"),
            ("browser.download", "open"),
            ("browser.download", "extract"),
            ("browser.file", "execute"),
            ("browser.archive", "extract"),
            ("browser.upload", "upload"),
            ("browser.profile", "use_personal"),
            ("browser.script", "evaluate"),
            ("policy.change", "change"),
            ("fs.delete", "delete"),
        ] {
            assert_eq!(
                orcel_policy::approval_class_for(capability, operation),
                orcel_approval::ApprovalClass::Strong
            );
            let request = browser_request(capability, operation, json!({}));
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Approved),
                &mut trust_store,
                &request,
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("actuation dispatch must fail closed");
            assert_eq!(
                error.code,
                FailureCode::CapabilityDenied,
                "{capability}/{operation}"
            );
        }
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000021_personal_profile_root_never_reaches_disk() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let request = browser_request(
            "browser.profile",
            "status",
            json!({"profile_root": "C:\\Users\\Owner\\AppData\\Local\\Google\\Chrome\\User Data"}),
        );
        let error = policy
            .authorize(&request)
            .expect_err("personal profile root must be rejected");
        assert_eq!(error.code, FailureCode::InvalidRequest);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sg000021_trust_grant_still_requires_strong_presence() {
        use orcel_approval::test_support::{broker_with_presence, TestPresenceVerifier};
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let grant = RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: "sg21-grant".into(),
            client_session_id: "session".into(),
            workspace_id: "default".into(),
            capability: "workspace.trust.grant".into(),
            operation: "grant".into(),
            target: Some(".".into()),
            arguments: json!({}),
        };
        policy.authorize(&grant).expect("grant authorized");
        let approval_path = temp_trust_path();
        let broker = broker_with_presence(approval_path.clone(), TestPresenceVerifier::verified());
        let browser_root = temp_browser_root("trust");
        let result = dispatch(
            &policy,
            &workspace,
            &broker,
            &mut trust_store,
            &grant,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("dispatch");
        assert_eq!(result["trusted"], true);
        assert_eq!(result["revision"], 1);
        let weak = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &grant,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("weak grant must fail");
        assert!(matches!(
            weak.code,
            FailureCode::ApprovalDenied | FailureCode::ApprovalUnavailable
        ));
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_file(approval_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    /// Review: with the audit chain held (busy), a workspace trust revoke, the
    /// emergency revoke (its first step: the epoch, and every browser session
    /// ended) and a lease revoke each still take effect through
    /// `run_taking_away` within a few seconds (their dispatch records wait
    /// about a second), give the caller their real result, and are noted
    /// `DISPATCHED_UNRECORDED` in the plain log.
    #[test]
    fn take_aways_take_effect_while_the_audit_chain_is_busy() {
        use orcel_approval::test_support::{broker_with_presence, TestPresenceVerifier};
        use orcel_approval::{ApprovalError, ApprovalPrompt, ApprovedToken, ConsumeExpectation};
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Revoker;
        impl ApprovalBroker for Revoker {
            fn request_token(&self, _: &ApprovalPrompt) -> Result<ApprovedToken, ApprovalError> {
                Err(ApprovalError {
                    code: FailureCode::ApprovalUnavailable,
                    message: "test".into(),
                })
            }
            fn consume(
                &self,
                _: &ApprovedToken,
                _: &ConsumeExpectation,
                _: u64,
            ) -> Result<(), ApprovalError> {
                Err(ApprovalError {
                    code: FailureCode::ApprovalUnavailable,
                    message: "test".into(),
                })
            }
            fn emergency_revoke(&self, _: &ApprovalPrompt) -> Result<u64, ApprovalError> {
                Ok(7)
            }
        }
        let shaped = |id: &str, capability: &str, operation: &str| RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: id.into(),
            client_session_id: "session".into(),
            workspace_id: "default".into(),
            capability: capability.into(),
            operation: operation.into(),
            target: Some(".".into()),
            arguments: json!({}),
        };
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let approval_path = temp_trust_path();
        let broker = broker_with_presence(approval_path.clone(), TestPresenceVerifier::verified());
        let browser_root = temp_browser_root("busy-take-aways");
        // Trusted first, while the chain is free.
        dispatch(
            &policy,
            &workspace,
            &broker,
            &mut trust_store,
            &shaped("grant", "workspace.trust.grant", "grant"),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("grant");
        assert!(trust_store.get("default").trusted);
        let audit_dir = temp_root();
        let plain = audit_dir.join("audit.jsonl");
        let audit = AuditLogger::new(&plain).expect("audit");
        audit
            .record(&shaped("first", "fs.search", "search"), "p1", "SUCCESS")
            .expect("first record");
        let held = orcel_audit::prepare_reset(audit.chain().path(), orcel_audit::ORCELD_LOG)
            .expect("hold the chain");
        let began = std::time::Instant::now();
        let emergency = {
            let audit = audit.clone();
            let request = shaped("emergency", "trust.revoke_emergency", "revoke");
            std::thread::spawn(move || {
                live_dispatch::ENDED_CALLS.with(|calls| calls.borrow_mut().clear());
                let prompt =
                    ApprovalPrompt::new_strong("default", "rev", "emergency revoke", "w", "s", "d");
                let response = run_taking_away(&audit, request, POLICY_REVISION, |_| {
                    advance_epoch_and_stop_browsers(&Revoker, &prompt)
                        .map(|epoch| json!({ "revoke_epoch": epoch }))
                });
                let ended = live_dispatch::ENDED_CALLS.with(|calls| calls.borrow().clone());
                (response, ended)
            })
        };
        let lease = {
            let audit = audit.clone();
            let request = shaped("lease", "browser.lease.revoke", "revoke");
            std::thread::spawn(move || {
                let revoked = AtomicBool::new(false);
                let response = run_taking_away(&audit, request, POLICY_REVISION, |_| {
                    revoked.store(true, Ordering::SeqCst);
                    Ok(json!({ "revoked": ["bl-1"] }))
                });
                (response, revoked.load(Ordering::SeqCst))
            })
        };
        let trust = run_taking_away(
            &audit,
            shaped("trust", "workspace.trust.revoke", "revoke"),
            POLICY_REVISION,
            |request| {
                dispatch(
                    &policy,
                    &workspace,
                    &broker,
                    &mut trust_store,
                    request,
                    &public_browser_resolver(),
                    &browser_root,
                )
            },
        );
        let (emergency, ended) = emergency.join().expect("the emergency revoke panicked");
        let (lease, revoked) = lease.join().expect("the lease revoke panicked");
        let took = began.elapsed();
        drop(held);
        let plain_text = fs::read_to_string(&plain).expect("plain log");
        let still_trusted = trust_store.get("default").trusted;
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&audit_dir);
        let _ = fs::remove_file(&trust_path);
        let _ = fs::remove_file(&approval_path);
        let _ = fs::remove_dir_all(&browser_root);
        assert!(trust.error.is_none(), "{:?}", trust.error);
        assert!(!still_trusted, "the trust revoke did not take effect");
        assert!(emergency.error.is_none(), "{:?}", emergency.error);
        assert_eq!(
            emergency
                .result
                .as_ref()
                .map(|result| result["revoke_epoch"].clone()),
            Some(json!(7))
        );
        assert_eq!(ended, vec![browser_broker::EndReason::EmergencyStop]);
        assert!(lease.error.is_none(), "{:?}", lease.error);
        assert!(revoked, "the lease revoke did not run");
        // Each dispatch record and each retry waits about a second at most,
        // not the 10 s an outcome record may wait.
        assert!(
            took < std::time::Duration::from_secs(8),
            "the take-aways took {took:?} with the chain busy"
        );
        for id in ["trust", "emergency", "lease"] {
            let noted = format!("\"request_id\":\"{id}\"");
            assert!(
                plain_text
                    .lines()
                    .any(|line| line.contains(&noted) && line.contains("DISPATCHED_UNRECORDED")),
                "{id} is not noted unrecorded: {plain_text}"
            );
        }
    }

    #[test]
    fn sg000021_soft_push_preview_retained() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        git(&root, &["config", "user.name", "Orcel Test"]);
        git(&root, &["config", "user.email", "orcel@example.invalid"]);
        fs::write(root.join("a.txt"), "one\n").expect("write");
        git(&root, &["add", "a.txt"]);
        git(&root, &["commit", "-m", "initial"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        assert_eq!(
            orcel_policy::approval_class_for("git.push.preview", "preview"),
            orcel_approval::ApprovalClass::Soft
        );
        let preview_request = RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: "sg21-soft".into(),
            client_session_id: "session".into(),
            workspace_id: "default".into(),
            capability: "git.push.preview".into(),
            operation: "preview".into(),
            target: Some(".".into()),
            arguments: json!({"policy_id": "test-origin", "source_branch": "main", "dest_branch": "main", "credential_reference": "anonymous"}),
        };
        policy.authorize(&preview_request).expect("SOFT retained");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sg000022_page_open_preview_navigate_round_trip_with_soft_approval() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg22-roundtrip");
        let open_request = browser_request("browser.page", "open", json!({}));
        policy
            .authorize(&open_request)
            .expect("page open authorized");
        let opened = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &open_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("open dispatches");
        let page_id = opened["page_id"].as_str().expect("page id").to_owned();
        assert!(page_id.starts_with("pg-"));

        let preview_request = browser_request(
            "browser.navigation",
            "preview",
            json!({"page_id": page_id, "url": "https://example.com/docs"}),
        );
        policy
            .authorize(&preview_request)
            .expect("preview authorized");
        let preview = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &preview_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("preview dispatches");
        assert_eq!(preview["target_origin"], "https://example.com:443");

        let navigate_request = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": page_id,
                "url": "https://example.com/docs",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
            }),
        );
        policy
            .authorize(&navigate_request)
            .expect("navigate shape authorized");
        let evidence = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &navigate_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("navigate dispatches");
        assert_eq!(evidence["final_origin"], "https://example.com:443");
        assert_eq!(evidence["new_generation"], 1);
        assert_eq!(evidence["cookies"], false);
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000022_navigation_denies_widening_ssrf_download_and_stale_handles() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg22-denies");
        let opened = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &browser_request("browser.page", "open", json!({})),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("open")
        .clone();
        let page_id = opened["page_id"].as_str().expect("page id").to_owned();
        let navigate = |url: &str,
                        expected_origin: &str,
                        expected_generation: u64,
                        expected_pin: &str|
         -> RequestEnvelope {
            browser_request(
                "browser.navigation",
                "navigate",
                json!({
                    "page_id": page_id,
                    "url": url,
                    "expected_origin": expected_origin,
                    "expected_generation": expected_generation,
                    "expected_pinned_address": expected_pin,
                }),
            )
        };
        for (url, code) in [
            (
                "https://example.com/tool.exe",
                FailureCode::CapabilityDenied,
            ),
            ("https://example.com/", FailureCode::TargetStale),
        ] {
            let (origin, generation, pin) = if url == "https://example.com/" {
                ("https://wrong.example:443", 0, "93.184.216.34")
            } else {
                ("", 0, "93.184.216.34")
            };
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Approved),
                &mut trust_store,
                &navigate(url, origin, generation, pin),
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("navigation must fail closed");
            assert_eq!(error.code, code, "{url}");
        }
        let widened = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": page_id,
                "url": "https://example.com/",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
                "redirect_chain": ["https://evil.example.com/"],
            }),
        );
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &widened,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("redirect widening must fail closed");
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        let loopback = StaticBrowserResolver {
            addresses: vec!["127.0.0.1".parse().unwrap()],
        };
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &navigate("https://example.com/", "", 0, "93.184.216.34"),
            &loopback,
            &browser_root,
        )
        .expect_err("loopback must fail closed");
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        let forged = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": "pg-forged-handle",
                "url": "https://example.com/",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
            }),
        );
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &forged,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("forged handle must fail");
        assert_eq!(error.code, FailureCode::TargetStale);
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000022_dom_download_upload_scripting_debug_and_personal_remain_denied() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg22-denied");
        for (capability, operation) in [
            // NOTE (SG-000024 successor): structured browser.dom/click and
            // browser.dom/fill are lawfully authorized by the SG-000024
            // successor grain and are therefore no longer in this denied
            // set; they are covered by the SG-000024 actuation tests below.
            ("browser.dom", "snapshot"),
            ("browser.snapshot", "capture"),
            // NOTE (SG-000025 successor): scoped browser.download/preview and
            // browser.download/download are authorized successor shapes
            // covered by the SG-000025 download tests; they no longer fail
            // closed here. Downloaded-file execution, opening, extraction,
            // and upload remain denied in every successor grain.
            ("browser.download", "execute"),
            ("browser.download", "open"),
            ("browser.download", "extract"),
            ("browser.file", "execute"),
            ("browser.archive", "extract"),
            ("browser.upload", "upload"),
            ("browser.script", "evaluate"),
            ("browser.cdp", "command"),
            ("browser.profile", "use_personal"),
            ("browser.page", "close"),
            ("browser.navigation", "back"),
        ] {
            assert_eq!(
                orcel_policy::approval_class_for(capability, operation),
                orcel_approval::ApprovalClass::Strong
            );
            let request = browser_request(capability, operation, json!({}));
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Approved),
                &mut trust_store,
                &request,
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("denied shape must fail closed");
            assert_eq!(
                error.code,
                FailureCode::CapabilityDenied,
                "{capability}/{operation}"
            );
        }
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000023_snapshot_observe_round_trip_with_typed_node_identity() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg23-roundtrip");
        let opened = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &browser_request("browser.page", "open", json!({})),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("open")
        .clone();
        let page_id = opened["page_id"].as_str().expect("page id").to_owned();

        let denied_before_navigate = browser_request(
            "browser.snapshot",
            "observe",
            json!({
                "page_id": page_id,
                "expected_origin": "",
                "expected_generation": 0,
            }),
        );
        policy
            .authorize(&denied_before_navigate)
            .expect("snapshot shape authorized");
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &denied_before_navigate,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("open pages have no document and must fail closed");
        assert_eq!(error.code, FailureCode::TargetStale);

        let navigate_request = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": page_id,
                "url": "https://example.com/docs",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
            }),
        );
        policy
            .authorize(&navigate_request)
            .expect("navigate authorized");
        let evidence = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &navigate_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("navigate dispatches");
        assert_eq!(evidence["final_origin"], "https://example.com:443");

        let snapshot_request = browser_request(
            "browser.snapshot",
            "observe",
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
            }),
        );
        policy
            .authorize(&snapshot_request)
            .expect("snapshot authorized");
        let snapshot = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &snapshot_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("snapshot dispatches");
        assert_eq!(snapshot["page_id"], page_id.as_str());
        assert_eq!(snapshot["origin"], "https://example.com:443");
        assert_eq!(snapshot["page_generation"], 1);
        assert_eq!(snapshot["cookies"], false);
        assert_eq!(snapshot["credentials"], false);
        let nodes = snapshot["nodes"].as_array().expect("nodes");
        assert!(!nodes.is_empty());
        for node in nodes {
            assert!(node["node_id"]
                .as_str()
                .is_some_and(|value| value.starts_with("nd-")));
            assert_eq!(node["page_id"], page_id.as_str());
            assert_eq!(node["page_generation"], 1);
            assert_eq!(node["origin"], "https://example.com:443");
        }
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000023_snapshot_denies_stale_foreign_oversized_and_actuation() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg23-denies");
        let opened = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &browser_request("browser.page", "open", json!({})),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("open")
        .clone();
        let page_id = opened["page_id"].as_str().expect("page id").to_owned();
        let navigate_request = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": page_id,
                "url": "https://example.com/docs",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
            }),
        );
        dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &navigate_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("navigate");

        let observe = |arguments: Value| -> RequestEnvelope {
            browser_request("browser.snapshot", "observe", arguments)
        };
        for (arguments, code) in [
            (
                json!({
                    "page_id": page_id,
                    "expected_origin": "https://wrong.example:443",
                    "expected_generation": 1,
                }),
                FailureCode::TargetStale,
            ),
            (
                json!({
                    "page_id": page_id,
                    "expected_origin": "https://example.com:443",
                    "expected_generation": 9,
                }),
                FailureCode::TargetStale,
            ),
            (
                json!({
                    "page_id": "pg-forged-handle",
                    "expected_origin": "https://example.com:443",
                    "expected_generation": 1,
                }),
                FailureCode::TargetStale,
            ),
        ] {
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Denied),
                &mut trust_store,
                &observe(arguments),
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("stale snapshot must fail closed");
            assert_eq!(error.code, code);
        }

        let oversized = observe(json!({
            "page_id": page_id,
            "expected_origin": "https://example.com:443",
            "expected_generation": 1,
            "max_nodes": 201,
        }));
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &oversized,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("oversized snapshot must fail closed");
        assert!(matches!(
            error.code,
            FailureCode::InvalidRequest | FailureCode::OutputLimit
        ));

        for (capability, operation) in [
            // NOTE (SG-000024 successor): browser.dom/click and
            // browser.dom/fill are authorized successor shapes covered by
            // the SG-000024 actuation tests below.
            ("browser.snapshot", "capture"),
            ("browser.script", "evaluate"),
            ("browser.cdp", "command"),
        ] {
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Approved),
                &mut trust_store,
                &browser_request(capability, operation, json!({})),
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("actuation must fail closed");
            assert_eq!(
                error.code,
                FailureCode::CapabilityDenied,
                "{capability}/{operation}"
            );
        }
        let widened = observe(json!({
            "page_id": page_id,
            "expected_origin": "https://example.com:443",
            "expected_generation": 1,
            "script": "alert(1)",
        }));
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &widened,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("script widening must fail closed");
        assert!(matches!(
            error.code,
            FailureCode::InvalidRequest | FailureCode::CapabilityDenied
        ));
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    fn open_navigate_snapshot_for_actuation(
        policy: &PolicyEngine,
        workspace: &Workspace,
        trust_store: &mut trust::TrustStore,
        browser_root: &Path,
    ) -> (String, Value) {
        let opened = dispatch(
            policy,
            workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            trust_store,
            &browser_request("browser.page", "open", json!({})),
            &public_browser_resolver(),
            browser_root,
        )
        .expect("open")
        .clone();
        let page_id = opened["page_id"].as_str().expect("page id").to_owned();
        let navigate_request = browser_request(
            "browser.navigation",
            "navigate",
            json!({
                "page_id": page_id,
                "url": "https://example.com/docs",
                "expected_origin": "",
                "expected_generation": 0,
                "expected_pinned_address": "93.184.216.34",
            }),
        );
        policy
            .authorize(&navigate_request)
            .expect("navigate authorized");
        dispatch(
            policy,
            workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            trust_store,
            &navigate_request,
            &public_browser_resolver(),
            browser_root,
        )
        .expect("navigate");
        let snapshot_request = browser_request(
            "browser.snapshot",
            "observe",
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
            }),
        );
        policy
            .authorize(&snapshot_request)
            .expect("snapshot authorized");
        let snapshot = dispatch(
            policy,
            workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            trust_store,
            &snapshot_request,
            &public_browser_resolver(),
            browser_root,
        )
        .expect("snapshot");
        (page_id, snapshot)
    }

    #[test]
    fn sg000024_click_round_trip_with_soft_approval_and_generation_bump() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg24-click");
        let (page_id, snapshot) = open_navigate_snapshot_for_actuation(
            &policy,
            &workspace,
            &mut trust_store,
            &browser_root,
        );
        let link = snapshot["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .find(|node| node["role"] == "link")
            .expect("link node")
            .clone();
        let node_id = link["node_id"].as_str().expect("node id").to_owned();
        let click_request = browser_request(
            "browser.dom",
            "click",
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
                "expected_document_generation": 1,
                "node_id": node_id,
                "expected_role": "link",
                "expected_state": "enabled",
            }),
        );
        policy.authorize(&click_request).expect("click authorized");
        let evidence = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &click_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("click dispatches");
        assert!(evidence["actuation_id"]
            .as_str()
            .is_some_and(|value| value.starts_with("ac-")));
        assert_eq!(evidence["node_id"], node_id.as_str());
        assert_eq!(evidence["action"], "click");
        assert_eq!(evidence["prior_generation"], 1);
        assert_eq!(evidence["new_generation"], 2);
        assert_eq!(evidence["cookies"], false);
        assert!(evidence.get("value").is_none());
        let replay = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &click_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("replayed generation must fail");
        assert_eq!(replay.code, FailureCode::TargetStale);
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000024_fill_round_trip_binds_value_digest_without_value_leakage() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg24-fill");
        let (page_id, snapshot) = open_navigate_snapshot_for_actuation(
            &policy,
            &workspace,
            &mut trust_store,
            &browser_root,
        );
        let textbox = snapshot["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .find(|node| node["role"] == "textbox")
            .expect("textbox node")
            .clone();
        let node_id = textbox["node_id"].as_str().expect("node id").to_owned();
        let fill_request = browser_request(
            "browser.dom",
            "fill",
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
                "expected_document_generation": 1,
                "node_id": node_id,
                "expected_role": "textbox",
                "expected_state": "enabled",
                "value": "hello orcel",
            }),
        );
        policy.authorize(&fill_request).expect("fill authorized");
        let evidence = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &fill_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect("fill dispatches");
        assert_eq!(evidence["action"], "fill");
        assert_eq!(evidence["new_generation"], 2);
        assert!(!evidence["value_digest"].as_str().unwrap_or("").is_empty());
        assert!(evidence.get("value").is_none());
        assert!(evidence.get("password").is_none());
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    #[test]
    fn sg000024_actuation_denies_stale_mismatch_oversized_and_extended_verbs() {
        let root = temp_root();
        git(&root, &["init", "-b", "main"]);
        let workspace = Workspace {
            id: "default".into(),
            root: fs::canonicalize(&root).expect("canonical"),
        };
        let policy = policy_for(&workspace);
        let trust_path = temp_trust_path();
        let mut trust_store = trust_store_at(&trust_path);
        let browser_root = temp_browser_root("sg24-denies");
        let (page_id, snapshot) = open_navigate_snapshot_for_actuation(
            &policy,
            &workspace,
            &mut trust_store,
            &browser_root,
        );
        let link = snapshot["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .find(|node| node["role"] == "link")
            .expect("link node")
            .clone();
        let node_id = link["node_id"].as_str().expect("node id").to_owned();
        let click = |arguments: Value| -> RequestEnvelope {
            browser_request("browser.dom", "click", arguments)
        };
        let base = || {
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
                "expected_document_generation": 1,
                "node_id": node_id,
                "expected_role": "link",
                "expected_state": "enabled",
            })
        };
        let mut stale_generation = base();
        stale_generation["expected_generation"] = json!(9);
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &click(stale_generation),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("stale generation must fail");
        assert_eq!(error.code, FailureCode::TargetStale);

        let mut wrong_role = base();
        wrong_role["expected_role"] = json!("button");
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &click(wrong_role),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("role mismatch must fail");
        assert_eq!(error.code, FailureCode::TargetStale);

        let fill_request = browser_request(
            "browser.dom",
            "fill",
            json!({
                "page_id": page_id,
                "expected_origin": "https://example.com:443",
                "expected_generation": 1,
                "expected_document_generation": 1,
                "node_id": node_id,
                "expected_role": "link",
                "expected_state": "enabled",
                "value": "x",
            }),
        );
        let error = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Approved),
            &mut trust_store,
            &fill_request,
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("fill on link must fail");
        assert_eq!(error.code, FailureCode::CapabilityDenied);

        let denied_approval = dispatch(
            &policy,
            &workspace,
            &FixedApprovalBroker(ApprovalDecision::Denied),
            &mut trust_store,
            &click(base()),
            &public_browser_resolver(),
            &browser_root,
        )
        .expect_err("denied approval must fail");
        assert_eq!(denied_approval.code, FailureCode::ApprovalDenied);

        for (capability, operation) in [
            ("browser.dom", "select"),
            ("browser.dom", "type"),
            ("browser.snapshot", "capture"),
            ("browser.script", "evaluate"),
            ("browser.cdp", "command"),
            // NOTE (SG-000025 successor): scoped browser.download/preview and
            // browser.download/download are authorized successor shapes
            // covered by the SG-000025 download tests; they no longer fail
            // closed here. Downloaded-file execution, opening, extraction,
            // and upload remain denied in every successor grain.
            ("browser.download", "execute"),
            ("browser.download", "open"),
            ("browser.download", "extract"),
            ("browser.file", "execute"),
            ("browser.archive", "extract"),
            ("browser.shell", "run"),
            ("browser.upload", "upload"),
        ] {
            let error = dispatch(
                &policy,
                &workspace,
                &FixedApprovalBroker(ApprovalDecision::Approved),
                &mut trust_store,
                &browser_request(capability, operation, json!({})),
                &public_browser_resolver(),
                &browser_root,
            )
            .expect_err("extended verb must fail closed");
            assert_eq!(
                error.code,
                FailureCode::CapabilityDenied,
                "{capability}/{operation}"
            );
        }
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_file(trust_path);
        let _ = fs::remove_dir_all(browser_root);
    }

    // Git for Windows maps `/dev/null` to the null device; Git 2.56 rejects `NUL`.
    fn null_device() -> &'static str {
        "/dev/null"
    }
}

#[cfg(test)]
mod sg000055_envelope_tests {
    use super::tests::next_temp_sequence;
    use super::*;
    use orcel_approval::test_support::FixedApprovalBroker;
    use orcel_approval::ApprovalDecision;
    use orcel_contracts::RemoteContext;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> (PolicyEngine, AuditLogger, std::path::PathBuf) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        let root = std::env::temp_dir().join(format!(
            "orcel-sg55-envelope-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("workspace")).expect("workspace");
        let workspace = Workspace {
            id: "default".into(),
            root: std::fs::canonicalize(root.join("workspace")).expect("canonical"),
        };
        let policy = PolicyEngine::new(vec![workspace]).expect("policy");
        let audit = AuditLogger::new(root.join("audit.jsonl")).expect("audit");
        (policy, audit, root)
    }

    fn request(capability: &str, operation: &str, workspace: &str) -> RequestEnvelope {
        RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: "sg55".into(),
            client_session_id: "remote".into(),
            workspace_id: workspace.into(),
            capability: capability.into(),
            operation: operation.into(),
            target: Some("README.md".into()),
            arguments: json!({}),
        }
    }

    fn remote() -> RemoteContext {
        RemoteContext {
            principal: format!("rp-{}", "1".repeat(32)),
            remote_connection_id: format!("rc-{}", "2".repeat(32)),
            connection_id: "conn-sg55-test".into(),
            device_id: format!("dev-{}", "3".repeat(32)),
            device_epoch: 1,
            provider_kind: "generic".into(),
            client_profile_id: "profile-test".into(),
            client_profile_revision: 1,
            tool_surface_profile: "core".into(),
            scopes: vec!["orcel.read".into()],
        }
    }

    /// Every approval a remote request raises carries its remote origin, built from the
    /// authenticated context: the prompt says it is remote and names the device.
    #[test]
    fn a_remote_requests_approvals_are_marked_remote() {
        use orcel_approval::{
            ApprovalError, ApprovalPrompt, ApprovedToken, ConsumeExpectation, RequestOrigin,
        };
        struct Recording(std::cell::RefCell<Vec<RequestOrigin>>);
        impl ApprovalBroker for Recording {
            fn request_token(
                &self,
                prompt: &ApprovalPrompt,
            ) -> Result<ApprovedToken, ApprovalError> {
                self.0.borrow_mut().push(prompt.origin.clone());
                Err(ApprovalError {
                    code: FailureCode::ApprovalDenied,
                    message: "recorded only".into(),
                })
            }
            fn consume(
                &self,
                _: &ApprovedToken,
                _: &ConsumeExpectation,
                _: u64,
            ) -> Result<(), ApprovalError> {
                Err(ApprovalError {
                    code: FailureCode::ApprovalDenied,
                    message: "recorded only".into(),
                })
            }
        }
        let inner = Recording(std::cell::RefCell::new(Vec::new()));
        let stamp = OriginStamp::new(&inner, &remote());
        let prompt = ApprovalPrompt::new("default", "rev", "delete file", "a.txt", "s", "d");
        assert_eq!(prompt.origin, RequestOrigin::Local);
        let _ = stamp.request(&prompt);
        let _ = stamp.request_token(&prompt);
        let seen = inner.0.borrow();
        assert_eq!(seen.len(), 2);
        for origin in seen.iter() {
            assert_eq!(
                origin,
                &RequestOrigin::Remote {
                    provider: "generic".into(),
                    device: remote().device_id,
                    connection: remote().remote_connection_id,
                }
            );
        }
    }

    fn code(response: &ResponseEnvelope) -> FailureCode {
        response.error.as_ref().expect("failure").code.clone()
    }

    #[test]
    fn remote_requests_without_an_exact_active_lease_never_reach_dispatch() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        for (capability, operation) in [
            ("fs.read", "read"),
            ("system.status", "get"),
            ("fs.write", "write"),
            ("process.spawn", "spawn"),
        ] {
            let response = handle_envelope(
                &policy,
                &audit,
                &approval,
                &workspaces,
                RemoteRequestEnvelope {
                    request: request(capability, operation, "default"),
                    remote: Some(remote()),
                    profile: None,
                },
            );
            assert!(!response.ok);
            assert_eq!(code(&response), FailureCode::RemoteSessionInactive);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn remote_requests_can_never_manage_leases_trust_or_approvals() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        for (capability, operation) in [
            ("remote.lease.create", "create"),
            ("remote.lease.revoke", "revoke"),
            ("workspace.trust.grant", "grant"),
            ("trust.revoke_emergency", "revoke"),
            ("approval.history.query", "query"),
        ] {
            let response = handle_envelope(
                &policy,
                &audit,
                &approval,
                &workspaces,
                RemoteRequestEnvelope {
                    request: request(capability, operation, "default"),
                    remote: Some(remote()),
                    profile: None,
                },
            );
            assert_eq!(code(&response), FailureCode::CapabilityDenied);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// SG-000135 OB-09: a remote browser_full request is gated before any
    /// dispatch: under the core profile it never reaches a broker shape, the
    /// persistent profile shapes stay local-only, and a remote-safe shape
    /// with no exact active SG-000055 remote-session lease is refused
    /// REMOTE_SESSION_INACTIVE. Each refusal is audited.
    #[test]
    fn ob09_remote_browser_full_without_a_strong_session_lease_never_reaches_dispatch() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        let browser = RemoteContext {
            tool_surface_profile: "browser_full".into(),
            scopes: vec!["orcel.read".into(), "orcel.execute".into()],
            ..remote()
        };
        let send = |operation: &str, arguments: Value, remote: RemoteContext| {
            let mut request = request("browser.session", operation, "default");
            request.target = None;
            request.arguments = arguments;
            handle_envelope(
                &policy,
                &audit,
                &approval,
                &workspaces,
                RemoteRequestEnvelope {
                    request,
                    remote: Some(remote),
                    profile: None,
                },
            )
        };
        let session = json!({"session_id": "bs-0123456789abcdef-1-0001020304050607"});
        for (operation, arguments) in [
            ("create", json!({})),
            ("snapshot", session.clone()),
            ("status", session.clone()),
        ] {
            let core = send(operation, arguments.clone(), remote());
            assert_eq!(code(&core), FailureCode::CapabilityDenied, "{operation}");
            let unleased = send(operation, arguments, browser.clone());
            assert_eq!(
                code(&unleased),
                FailureCode::RemoteSessionInactive,
                "{operation}"
            );
        }
        for (operation, arguments) in [
            ("profiles", json!({})),
            ("profile_create", json!({"name": "work"})),
            ("profile_delete", json!({"name": "work"})),
            ("create", json!({"profile": "work"})),
        ] {
            let refused = send(operation, arguments, browser.clone());
            assert_eq!(code(&refused), FailureCode::CapabilityDenied, "{operation}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// SG-000108 slice 3c: the gate's wiring for the six live shapes. Only a
    /// local `browser_structured` request reaches the live route; there,
    /// policy authorizes the live form (malformed arguments, authority
    /// fields and unknown workspaces are refused) and, in every build without
    /// the live browser, the dispatch answers typed unavailable. Each refusal
    /// is audited.
    #[test]
    fn live_browser_shapes_reach_the_live_route_only_through_the_gate() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        let live = |capability: &str, operation: &str, workspace: &str, arguments: Value| {
            let mut request = request(capability, operation, workspace);
            request.target = None;
            request.arguments = arguments;
            request
        };
        let send =
            |request: RequestEnvelope, profile: Option<&str>, remote: Option<RemoteContext>| {
                handle_envelope(
                    &policy,
                    &audit,
                    &approval,
                    &workspaces,
                    RemoteRequestEnvelope {
                        request,
                        remote,
                        profile: profile.map(str::to_owned),
                    },
                )
            };
        let shapes = [
            ("browser.page", "open", json!({})),
            (
                "browser.navigation",
                "navigate",
                json!({"page_id": "pg-a1", "url": "https://example.org/", "expected_generation": 0}),
            ),
            (
                "browser.snapshot",
                "observe",
                json!({"page_id": "pg-a1", "expected_generation": 0}),
            ),
            (
                "browser.dom",
                "click",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "expected_generation": 1}),
            ),
            (
                "browser.download",
                "preview",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "file_name": "r.pdf", "expected_generation": 1}),
            ),
            (
                "browser.download",
                "download",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "file_name": "r.pdf", "expected_generation": 1}),
            ),
        ];
        // Slice 3c's six; SG-000122's six (slices A3 and A4) are covered below.
        assert_eq!(
            shapes.len(),
            profile_gate::LIVE_BROWSER_SHAPES.len() - profile_gate::SG122_MCP_SHAPES.len()
        );
        for (capability, operation, arguments) in shapes {
            let shape = || live(capability, operation, "default", arguments.clone());
            // No profile, another profile, or a remote request: refused at the gate.
            for profile in [None, Some("desktop_structured"), Some("core")] {
                assert_eq!(
                    code(&send(shape(), profile, None)),
                    FailureCode::CapabilityDenied,
                    "{capability}/{operation} {profile:?}"
                );
            }
            assert_eq!(
                code(&send(shape(), Some("browser_structured"), Some(remote()))),
                FailureCode::CapabilityDenied
            );
            // Through the gate: an unconfigured workspace and an authority
            // field are refused by the live policy.
            assert_eq!(
                code(&send(
                    live(capability, operation, "missing", arguments.clone()),
                    Some("browser_structured"),
                    None
                )),
                FailureCode::WorkspaceDenied
            );
            let mut widened = arguments.clone();
            widened["folder"] = json!("C:\\");
            assert_eq!(
                code(&send(
                    live(capability, operation, "default", widened),
                    Some("browser_structured"),
                    None
                )),
                FailureCode::CapabilityDenied
            );
            // A well-formed live request in a build without the live browser.
            #[cfg(not(all(windows, feature = "live-browser-dev")))]
            {
                let response = send(shape(), Some("browser_structured"), None);
                assert_eq!(code(&response), FailureCode::ProviderUnavailable);
                assert!(response
                    .error
                    .as_ref()
                    .is_some_and(|error| error.message.contains("live-browser-dev")));
            }
        }
        // The model-only shapes are not live and keep their own route.
        for (capability, operation) in [("browser.upload", "submit"), ("browser.dom", "press")] {
            assert!(!profile_gate::is_live_shape(&request(
                capability, operation, "default"
            )));
        }
        let audited = std::fs::read_to_string(audit.path()).unwrap_or_default();
        assert!(audited.contains("PROFILE_DENIED"));
        let _ = std::fs::remove_dir_all(root);
    }

    /// SG-000135 OB-01: the exit guard ends browser sessions on every exit
    /// path, an early `?` return (a failed response write) included.
    #[test]
    fn ob01_every_exit_path_ends_browser_sessions() {
        fn run_until(fail_write: bool) -> Result<(), String> {
            let _guard = OnExit::new(|| {
                live_dispatch::end_browser_sessions(browser_broker::EndReason::McpSessionEnded);
            });
            if fail_write {
                return Err("write response: broken pipe".into());
            }
            Ok(())
        }
        for fail_write in [false, true] {
            live_dispatch::ENDED_CALLS.with(|calls| calls.borrow_mut().clear());
            let _ = run_until(fail_write);
            let calls = live_dispatch::ENDED_CALLS.with(|calls| calls.borrow().clone());
            assert_eq!(
                calls,
                vec![browser_broker::EndReason::McpSessionEnded],
                "{fail_write}"
            );
        }
        // run() holds the guard from before its request loop.
        let source = include_str!("sg000039_main.rs");
        let guard = source
            .find("let _end_browser_sessions = OnExit::new")
            .unwrap_or(usize::MAX);
        let read_loop = source.find("for line in stdin.lock().lines()").unwrap_or(0);
        assert!(
            guard < read_loop,
            "the guard is set before the request loop"
        );
    }

    /// SG-000135 OB-01: the emergency revoke ends browser sessions as soon
    /// as the epoch advanced, before any later step; a revoke the broker
    /// refused ends nothing.
    #[test]
    fn ob01_emergency_revoke_ends_browser_sessions_right_after_the_epoch_moves() {
        use orcel_approval::{ApprovalError, ApprovalPrompt, ApprovedToken, ConsumeExpectation};
        struct Revoker(Result<u64, FailureCode>);
        impl ApprovalBroker for Revoker {
            fn request_token(&self, _: &ApprovalPrompt) -> Result<ApprovedToken, ApprovalError> {
                Err(ApprovalError {
                    code: FailureCode::ApprovalUnavailable,
                    message: "test".into(),
                })
            }
            fn consume(
                &self,
                _: &ApprovedToken,
                _: &ConsumeExpectation,
                _: u64,
            ) -> Result<(), ApprovalError> {
                Err(ApprovalError {
                    code: FailureCode::ApprovalUnavailable,
                    message: "test".into(),
                })
            }
            fn emergency_revoke(&self, _: &ApprovalPrompt) -> Result<u64, ApprovalError> {
                self.0.clone().map_err(|code| ApprovalError {
                    code,
                    message: "refused".into(),
                })
            }
        }
        let prompt =
            ApprovalPrompt::new_strong("default", "rev", "emergency revoke", "w", "s", "d");
        live_dispatch::ENDED_CALLS.with(|calls| calls.borrow_mut().clear());
        assert_eq!(
            advance_epoch_and_stop_browsers(&Revoker(Ok(7)), &prompt).ok(),
            Some(7)
        );
        let calls = live_dispatch::ENDED_CALLS.with(|calls| calls.borrow().clone());
        assert_eq!(calls, vec![browser_broker::EndReason::EmergencyStop]);
        live_dispatch::ENDED_CALLS.with(|calls| calls.borrow_mut().clear());
        assert!(advance_epoch_and_stop_browsers(
            &Revoker(Err(FailureCode::ApprovalDenied)),
            &prompt
        )
        .is_err());
        assert!(live_dispatch::ENDED_CALLS.with(|calls| calls.borrow().is_empty()));
        // The dispatcher's revoke goes through it before the later steps.
        let source = include_str!("sg000039_main.rs");
        let arm = source
            .find("(\"trust.revoke_emergency\", \"revoke\") => {")
            .unwrap_or(0);
        let stop = source[arm..]
            .find("advance_epoch_and_stop_browsers(approval")
            .map(|at| arm + at);
        let later = source[arm..]
            .find("revoke_default_if_present")
            .map(|at| arm + at);
        assert!(stop.is_some() && stop < later);
    }

    /// MAC-M2-01 review: an emergency revoke attempts every revoke. A Full
    /// User step that fails (a key refused as not private) still lets the
    /// remote-session leases be revoked, and every failure is reported.
    #[test]
    fn emergency_revoke_attempts_every_step_and_reports_every_failure() {
        let remote_ran = std::cell::Cell::new(false);
        let error = revoke_every_authority(
            || Err("full-control authority key is not private".into()),
            || {
                remote_ran.set(true);
                Ok(3usize)
            },
        )
        .unwrap_err();
        assert!(remote_ran.get(), "the remote leases were skipped");
        assert_eq!(error.code, FailureCode::InternalError);
        assert!(error.message.contains("Full User desktop authority could not be revoked: full-control authority key is not private"), "{}", error.message);
        assert!(!error.message.contains("remote-session leases could not"));

        let error = revoke_every_authority(
            || Err("key refused".into()),
            || Err::<usize, _>("lease store unavailable".into()),
        )
        .unwrap_err();
        assert!(error.message.contains("key refused"), "{}", error.message);
        assert!(
            error
                .message
                .contains("remote-session leases could not be revoked: lease store unavailable"),
            "{}",
            error.message
        );

        let full_ran = std::cell::Cell::new(false);
        let error = revoke_every_authority(
            || {
                full_ran.set(true);
                Ok(Some(4))
            },
            || Err::<usize, _>("lease store unavailable".into()),
        )
        .unwrap_err();
        assert!(full_ran.get());
        assert!(!error
            .message
            .contains("Full User desktop authority could not"));

        assert_eq!(
            revoke_every_authority(|| Ok(None), || Ok::<_, String>(0usize)).unwrap(),
            (None, 0)
        );
    }

    /// SG-000135 OB-02: the broker shapes reach the broker only through the
    /// gate: a local `browser_full` request. There, the broker form and the
    /// mapped live form are checked (unknown fields, a malformed session id,
    /// a non-HTTPS URL, an unknown workspace), and every build without the
    /// live browser answers typed unavailable, before any approval or any
    /// worker. `browser_structured` shapes stay out of `browser_full`.
    #[test]
    fn ob02_browser_full_shapes_reach_the_broker_only_through_the_gate() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        let full = |operation: &str, workspace: &str, arguments: Value| {
            let mut request = request("browser.session", operation, workspace);
            request.target = None;
            request.arguments = arguments;
            request
        };
        let send =
            |request: RequestEnvelope, profile: Option<&str>, remote: Option<RemoteContext>| {
                handle_envelope(
                    &policy,
                    &audit,
                    &approval,
                    &workspaces,
                    RemoteRequestEnvelope {
                        request,
                        remote,
                        profile: profile.map(str::to_owned),
                    },
                )
            };
        let session = "bs-0123456789abcdef-1-0001020304050607";
        let shapes = [
            ("create", json!({"task": "fixture form"})),
            (
                "open",
                json!({"session_id": session, "url": "https://example.org/"}),
            ),
            ("snapshot", json!({"session_id": session})),
            (
                "click",
                json!({"session_id": session, "node_id": "d1-e2", "expected_generation": 1}),
            ),
            (
                "fill",
                json!({"session_id": session, "node_id": "d1-e2", "value": "Ada", "expected_generation": 1}),
            ),
            (
                "select",
                json!({"session_id": session, "node_id": "d1-e2", "option": "Two", "expected_generation": 1}),
            ),
            (
                "verify",
                json!({"session_id": session, "checks": [{"kind": "element_visible", "node_id": "d1-e2"}], "expected_generation": 1}),
            ),
            (
                "extract",
                json!({"session_id": session, "expected_generation": 1}),
            ),
            (
                "screenshot",
                json!({"session_id": session, "expected_generation": 1, "full_page": false}),
            ),
            (
                "tabs",
                json!({"session_id": session, "action": "new", "url": "https://example.org/b"}),
            ),
            ("close", json!({"session_id": session})),
            ("status", json!({"session_id": session})),
            ("profiles", json!({})),
            ("profile_create", json!({"name": "work"})),
            ("profile_delete", json!({"name": "work"})),
        ];
        assert_eq!(shapes.len(), profile_gate::BROWSER_FULL_SHAPES.len());
        let full_profile = Some(profile_gate::BROWSER_FULL_PROFILE);
        for (operation, arguments) in shapes {
            let shape = || full(operation, "default", arguments.clone());
            for profile in [
                None,
                Some("browser_structured"),
                Some("desktop_structured"),
                Some("core"),
            ] {
                assert_eq!(
                    code(&send(shape(), profile, None)),
                    FailureCode::CapabilityDenied,
                    "{operation} {profile:?}"
                );
            }
            assert_eq!(
                code(&send(shape(), full_profile, Some(remote()))),
                FailureCode::CapabilityDenied
            );
            assert_eq!(
                code(&send(
                    full(operation, "missing", arguments.clone()),
                    full_profile,
                    None
                )),
                FailureCode::WorkspaceDenied,
                "{operation}"
            );
            let mut widened = arguments.clone();
            widened["profile_root"] =
                json!("C:\\Users\\me\\AppData\\Local\\Google\\Chrome\\User Data");
            assert_eq!(
                code(&send(
                    full(operation, "default", widened),
                    full_profile,
                    None
                )),
                FailureCode::InvalidRequest,
                "{operation}"
            );
            #[cfg(not(all(windows, feature = "live-browser-dev")))]
            {
                let response = send(shape(), full_profile, None);
                assert_eq!(
                    code(&response),
                    FailureCode::ProviderUnavailable,
                    "{operation}"
                );
                assert!(response
                    .error
                    .as_ref()
                    .is_some_and(|error| error.message.contains("live-browser-dev")));
            }
        }
        // The mapped live form is checked before anything runs.
        for (operation, arguments) in [
            (
                "open",
                json!({"session_id": session, "url": "http://example.org/"}),
            ),
            (
                "open",
                json!({"session_id": "bs-1", "url": "https://example.org/"}),
            ),
            (
                "fill",
                json!({"session_id": session, "node_id": "d1-e2", "value": "a\u{202e}b", "expected_generation": 1}),
            ),
            (
                "tabs",
                json!({"session_id": session, "action": "new", "url": "http://example.org/"}),
            ),
        ] {
            let response = send(full(operation, "default", arguments), full_profile, None);
            assert!(!response.ok);
            assert_ne!(
                code(&response),
                FailureCode::ProviderUnavailable,
                "{operation}"
            );
        }
        // browser_structured's shapes are refused under browser_full.
        let mut structured = request("browser.page", "open", "default");
        structured.target = None;
        assert_eq!(
            code(&send(structured, full_profile, None)),
            FailureCode::CapabilityDenied
        );
        let audited = std::fs::read_to_string(audit.path()).unwrap_or_default();
        assert!(audited.contains("PROFILE_DENIED"));
        let _ = std::fs::remove_dir_all(root);
    }

    /// SG-000122 slice A2: the live form shapes take the same route. Only a
    /// local `browser_structured` request reaches them; policy refuses an
    /// unknown workspace, an authority field and a value the prompt could not
    /// show exactly; and every build without the live browser (release
    /// builds, and macOS and Linux) answers typed unavailable, before any
    /// approval is asked for.
    #[test]
    fn sg122_live_form_shapes_reach_the_live_route_only_through_the_gate() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        // A broker that would approve anything: no approval is asked for in
        // these builds, so nothing reaches it.
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        let live = |capability: &str, operation: &str, workspace: &str, arguments: Value| {
            let mut request = request(capability, operation, workspace);
            request.target = None;
            request.arguments = arguments;
            request
        };
        let send =
            |request: RequestEnvelope, profile: Option<&str>, remote: Option<RemoteContext>| {
                handle_envelope(
                    &policy,
                    &audit,
                    &approval,
                    &workspaces,
                    RemoteRequestEnvelope {
                        request,
                        remote,
                        profile: profile.map(str::to_owned),
                    },
                )
            };
        let shapes = [
            (
                "browser.dom",
                "fill",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "value": "Ada", "expected_generation": 1}),
            ),
            (
                "browser.form",
                "select",
                json!({"page_id": "pg-a1", "node_id": "d1-e3", "option": "Porto", "expected_generation": 1}),
            ),
            (
                "browser.form",
                "check",
                json!({"page_id": "pg-a1", "node_id": "d1-e4", "checked": true, "expected_generation": 1}),
            ),
            (
                "browser.form",
                "enter",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "expected_generation": 1}),
            ),
            (
                "browser.wait",
                "text",
                json!({"page_id": "pg-a1", "text": "Saved", "appear": true, "timeout_ms": 1000, "expected_generation": 1}),
            ),
            (
                "browser.verify",
                "check",
                json!({"page_id": "pg-a1", "checks": [{"kind": "text_visible", "text": "Saved"}], "expected_generation": 1}),
            ),
        ];
        assert_eq!(
            shapes.len(),
            orcel_policy::live_browser::LIVE_FORM_SHAPES.len()
        );
        for (capability, operation, arguments) in shapes {
            let shape = || live(capability, operation, "default", arguments.clone());
            for profile in [None, Some("desktop_structured"), Some("core")] {
                assert_eq!(
                    code(&send(shape(), profile, None)),
                    FailureCode::CapabilityDenied,
                    "{capability}/{operation} {profile:?}"
                );
            }
            assert_eq!(
                code(&send(shape(), Some("browser_structured"), Some(remote()))),
                FailureCode::CapabilityDenied
            );
            assert_eq!(
                code(&send(
                    live(capability, operation, "missing", arguments.clone()),
                    Some("browser_structured"),
                    None
                )),
                FailureCode::WorkspaceDenied
            );
            for field in ["selector", "record_id", "binding", "digest"] {
                let mut widened = arguments.clone();
                widened[field] = json!("x");
                assert_eq!(
                    code(&send(
                        live(capability, operation, "default", widened),
                        Some("browser_structured"),
                        None
                    )),
                    FailureCode::CapabilityDenied,
                    "{capability}/{operation} {field}"
                );
            }
            #[cfg(not(all(windows, feature = "live-browser-dev")))]
            {
                let response = send(shape(), Some("browser_structured"), None);
                assert_eq!(code(&response), FailureCode::ProviderUnavailable);
                assert!(response
                    .error
                    .as_ref()
                    .is_some_and(|error| error.message.contains("live-browser-dev")));
            }
        }
        // A value the prompt would cut or escape is refused by policy, before
        // any dispatch.
        for value in ["a".repeat(1025), "a\u{202e}b".into(), "tab\there".into()] {
            assert_eq!(
                code(&send(
                    live(
                        "browser.dom",
                        "fill",
                        "default",
                        json!({"page_id": "pg-a1", "node_id": "d1-e2", "value": value, "expected_generation": 1})
                    ),
                    Some("browser_structured"),
                    None
                )),
                FailureCode::InvalidRequest
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// SG-000122 slices A3 and A4: the grain's six shapes, each with an MCP
    /// tool (`browser_fill`, `browser_wait_text`, `browser_verify`, then
    /// `browser_select`, `browser_check` and `browser_enter`), are in the
    /// gate's MCP table and, with exactly the arguments those tools send
    /// (`apps/orcel-mcp/src/browser-live.test.ts`), pass the gate and the live
    /// policy and reach A2's live dispatch: in every build without the live
    /// browser, its own typed answer, before any approval is asked for (the
    /// broker here would deny anything it were asked).
    #[test]
    fn sg122_mcp_shapes_route_to_the_live_dispatch() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Denied);
        let shapes = [
            (
                "browser.dom",
                "fill",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "value": "Ada Lovelace", "expected_generation": 1}),
            ),
            (
                "browser.wait",
                "text",
                json!({"page_id": "pg-a1", "text": "Saved", "appear": true, "timeout_ms": 5000, "expected_generation": 1}),
            ),
            (
                "browser.verify",
                "check",
                json!({"page_id": "pg-a1", "checks": [
                    {"kind": "element_visible", "node_id": "d1-e2"},
                    {"kind": "text_visible", "text": "Saved"},
                    {"kind": "value_equals", "node_id": "d1-e2", "value": "Ada Lovelace"},
                    {"kind": "checked", "node_id": "d1-e4", "checked": true},
                    {"kind": "url_is", "url": "https://example.org/done"}
                ], "expected_generation": 1}),
            ),
            // Slice A4: one option label, a checked state, and Enter with no key.
            (
                "browser.form",
                "select",
                json!({"page_id": "pg-a1", "node_id": "d1-e3", "option": "Porto", "expected_generation": 1}),
            ),
            (
                "browser.form",
                "check",
                json!({"page_id": "pg-a1", "node_id": "d1-e4", "checked": true, "expected_generation": 1}),
            ),
            (
                "browser.form",
                "enter",
                json!({"page_id": "pg-a1", "node_id": "d1-e2", "expected_generation": 1}),
            ),
        ];
        assert_eq!(shapes.len(), profile_gate::SG122_MCP_SHAPES.len());
        for (capability, operation, arguments) in shapes {
            assert!(profile_gate::SG122_MCP_SHAPES.contains(&(capability, operation)));
            assert!(profile_gate::LIVE_BROWSER_SHAPES.contains(&(capability, operation)));
            let mut live = request(capability, operation, "default");
            live.target = None;
            live.arguments = arguments;
            assert!(profile_gate::is_live_shape(&live));
            assert_eq!(
                profile_gate::gate(&live, Some("browser_structured"), None),
                Ok(())
            );
            // The live policy authorizes the MCP tool's arguments as they are.
            assert!(
                policy.authorize_live_browser(&live).is_ok(),
                "{capability}/{operation}"
            );
            #[cfg(not(all(windows, feature = "live-browser-dev")))]
            {
                let response = handle_envelope(
                    &policy,
                    &audit,
                    &approval,
                    &workspaces,
                    RemoteRequestEnvelope {
                        request: live,
                        remote: None,
                        profile: Some("browser_structured".into()),
                    },
                );
                let expected = live_dispatch::unavailable();
                assert_eq!(code(&response), expected.code, "{capability}/{operation}");
                assert_eq!(
                    response.error.as_ref().map(|error| error.message.as_str()),
                    Some(expected.message.as_str()),
                    "{capability}/{operation}"
                );
            }
        }
        let _ = (&workspaces, &approval, &audit);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn local_lease_management_requires_a_configured_workspace() {
        let (policy, audit, root) = fixture();
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), root.join("workspace"))]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);
        let response = handle_envelope(
            &policy,
            &audit,
            &approval,
            &workspaces,
            RemoteRequestEnvelope {
                request: request("remote.lease.status", "get", "missing"),
                remote: None,
                profile: None,
            },
        );
        assert_eq!(code(&response), FailureCode::WorkspaceDenied);
        let unknown = handle_envelope(
            &policy,
            &audit,
            &approval,
            &workspaces,
            RemoteRequestEnvelope {
                request: request("remote.lease.extend", "extend", "default"),
                remote: None,
                profile: None,
            },
        );
        assert_eq!(code(&unknown), FailureCode::CapabilityDenied);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod sg000058_lease_boundary_tests {
    use super::tests::next_temp_sequence;
    use super::*;
    use orcel_approval::test_support::FixedApprovalBroker;
    use orcel_approval::ApprovalDecision;
    use orcel_contracts::RemoteContext;
    use orcel_policy::remote_session::{
        build_lease, revoke_leases, save_leases, GateEnvironment, LeaseRequest, ReadMode,
        WorkstationState,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn remote(connection: &str) -> RemoteContext {
        RemoteContext {
            principal: format!("rp-{}", "5".repeat(32)),
            remote_connection_id: format!("rc-{}", "6".repeat(32)),
            connection_id: connection.into(),
            device_id: format!("dev-{}", "7".repeat(32)),
            device_epoch: 1,
            provider_kind: "generic".into(),
            client_profile_id: "remote-default".into(),
            client_profile_revision: 1,
            tool_surface_profile: "core".into(),
            scopes: vec!["orcel.read".into()],
        }
    }

    fn read(workspace: &str) -> RemoteRequestEnvelope {
        RemoteRequestEnvelope {
            request: RequestEnvelope {
                version: INTERNAL_PROTOCOL_VERSION,
                request_id: "sg58".into(),
                client_session_id: "remote".into(),
                workspace_id: workspace.into(),
                capability: "fs.read".into(),
                operation: "read".into(),
                target: Some("README.md".into()),
                arguments: json!({}),
            },
            remote: Some(remote("conn-sg58-a")),
            profile: None,
        }
    }

    fn code(response: &ResponseEnvelope) -> Option<FailureCode> {
        response.error.as_ref().map(|error| error.code.clone())
    }

    /// Real orceld lease boundary on this host: the real workstation probe,
    /// the real lease store, trust store, policy, and dispatch.
    #[test]
    fn sg000058_real_lease_boundary_on_this_workstation() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        let root = std::env::temp_dir().join(format!("orcel-sg58-{}-{suffix}", std::process::id()));
        std::fs::create_dir_all(root.join("workspace")).expect("workspace");
        // XP-01B: the store overrides below must sit in a private directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod root");
        }
        std::fs::write(
            root.join("workspace").join("README.md"),
            b"sg58 lease boundary",
        )
        .expect("file");
        let workspace_root = std::fs::canonicalize(root.join("workspace")).expect("canonical");
        let trust_path = root.join("trust.jsonl");
        let lease_path = root.join("remote_leases.json");
        std::env::set_var("ORCEL_TRUST_PATH", &trust_path);
        std::env::set_var("ORCEL_REMOTE_LEASE_PATH", &lease_path);
        let mut trust_store = trust::TrustStore::load_or_create(trust_path.clone());
        trust_store
            .grant("default", POLICY_REVISION, "test", orcel_approval::now_ms())
            .expect("grant");
        let policy = PolicyEngine::new(vec![Workspace {
            id: "default".into(),
            root: workspace_root.clone(),
        }])
        .expect("policy");
        let audit = AuditLogger::new(root.join("audit.jsonl")).expect("audit");
        let workspaces =
            remote_lease::WorkspaceSet::from_pairs(&[("default".into(), workspace_root.clone())]);
        let approval = FixedApprovalBroker(ApprovalDecision::Approved);

        // No lease: denied before policy and dispatch.
        let denied = handle_envelope(&policy, &audit, &approval, &workspaces, read("default"));
        assert_eq!(code(&denied), Some(FailureCode::RemoteSessionInactive));

        let state = workstation::current();
        let trust_revision = |id: &str| {
            let status = trust::TrustStore::load_or_create(trust_path.clone()).get(id);
            status.trusted.then_some(status.revision)
        };
        let env = GateEnvironment {
            now_ms: orcel_approval::now_ms(),
            policy_revision: POLICY_REVISION,
            workspace_set_digest: &workspaces.digest,
            workstation: state.clone(),
            trust_revision: &trust_revision,
        };
        let request = LeaseRequest {
            principal: remote("x").principal,
            remote_connection_id: remote("x").remote_connection_id,
            device_id: remote("x").device_id,
            device_epoch: 1,
            provider_kind: "generic".into(),
            client_profile_id: "remote-default".into(),
            client_profile_revision: 1,
            tool_surface_profile: "core".into(),
            scope_ceiling: vec!["orcel.read".into()],
            workspace_ids: vec!["default".into()],
            read_mode: ReadMode::Session,
            duration_ms: 5 * 60 * 1000,
            tunnel_id: None,
        };
        let WorkstationState::Unlocked(_) = state else {
            assert!(build_lease(&request, "lease-sg58".into(), &env, &workspaces.ids).is_err());
            eprintln!("SG-000058 lease boundary: workstation is not an unlocked interactive session on this host ({state:?}); lease creation and every remote dispatch fail closed; allowed path UNVERIFIED here");
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        let lease =
            build_lease(&request, "lease-sg58".into(), &env, &workspaces.ids).expect("lease");
        save_leases(&lease_path, std::slice::from_ref(&lease)).expect("save");

        // Exact active lease on this real unlocked session: dispatch runs.
        let allowed = handle_envelope(&policy, &audit, &approval, &workspaces, read("default"));
        assert!(allowed.ok, "{:?}", allowed.error);
        assert!(allowed
            .result
            .as_ref()
            .expect("result")
            .to_string()
            .contains("sg58 lease boundary"));

        // A lease whose reads each need approval: the read's prompt reaches the broker marked
        // remote, through handle_envelope's wiring, with the context's provider and device.
        {
            use orcel_approval::{
                ApprovalPrompt, ApprovedToken, ConsumeExpectation, RequestOrigin,
            };
            struct Recording {
                inner: FixedApprovalBroker,
                seen: std::cell::RefCell<Vec<RequestOrigin>>,
            }
            impl ApprovalBroker for Recording {
                fn request_token(
                    &self,
                    prompt: &ApprovalPrompt,
                ) -> Result<ApprovedToken, orcel_approval::ApprovalError> {
                    self.seen.borrow_mut().push(prompt.origin.clone());
                    self.inner.request_token(prompt)
                }
                fn consume(
                    &self,
                    token: &ApprovedToken,
                    expected: &ConsumeExpectation,
                    now_ms: u64,
                ) -> Result<(), orcel_approval::ApprovalError> {
                    self.inner.consume(token, expected, now_ms)
                }
            }
            // The store as it is now (the session lease, pinned to its connection), put back after.
            let saved_store = std::fs::read(&lease_path).expect("lease store");
            let per_request = LeaseRequest {
                read_mode: ReadMode::PerRequest,
                ..request.clone()
            };
            let lease_pr = build_lease(&per_request, "lease-sg58-pr".into(), &env, &workspaces.ids)
                .expect("per-request lease");
            save_leases(&lease_path, std::slice::from_ref(&lease_pr)).expect("save");
            let recording = Recording {
                inner: FixedApprovalBroker(ApprovalDecision::Approved),
                seen: std::cell::RefCell::new(Vec::new()),
            };
            let read_once =
                handle_envelope(&policy, &audit, &recording, &workspaces, read("default"));
            assert!(read_once.ok, "{:?}", read_once.error);
            let seen = recording.seen.borrow();
            assert!(!seen.is_empty(), "the per-request read raised no approval");
            for origin in seen.iter() {
                assert!(
                    matches!(origin, RequestOrigin::Remote { device, provider, .. }
                        if device == &remote("x").device_id && provider == "generic"),
                    "{origin:?}"
                );
            }
            std::fs::write(&lease_path, saved_store).expect("restore lease store");
        }

        // Reconnect (different short-lived connection) never extends the lease.
        let mut reconnect = read("default");
        if let Some(remote) = reconnect.remote.as_mut() {
            remote.connection_id = "conn-sg58-b".into();
        }
        let reconnected = handle_envelope(&policy, &audit, &approval, &workspaces, reconnect);
        assert_eq!(code(&reconnected), Some(FailureCode::RemoteSessionInactive));

        // A workspace outside the lease is never reachable.
        let outside = handle_envelope(&policy, &audit, &approval, &workspaces, read("other"));
        assert!(!outside.ok);

        // Expired lease (queue-after-lease-expiry): denied.
        let mut expired = lease.clone();
        expired.created_at_ms -= 10 * 60 * 1000;
        expired.expires_at_ms = orcel_approval::now_ms() - 1;
        save_leases(&lease_path, &[expired]).expect("save");
        let late = handle_envelope(&policy, &audit, &approval, &workspaces, read("default"));
        assert_eq!(code(&late), Some(FailureCode::RemoteSessionInactive));

        // Revoked lease (queue-after-revoke): denied.
        let (revoked, _) =
            revoke_leases(std::slice::from_ref(&lease), None, orcel_approval::now_ms());
        save_leases(&lease_path, &revoked).expect("save");
        let after_revoke =
            handle_envelope(&policy, &audit, &approval, &workspaces, read("default"));
        assert_eq!(
            code(&after_revoke),
            Some(FailureCode::RemoteSessionInactive)
        );

        // Workspace trust revoke invalidates an otherwise active lease.
        save_leases(&lease_path, std::slice::from_ref(&lease)).expect("save");
        assert!(handle_envelope(&policy, &audit, &approval, &workspaces, read("default")).ok);
        trust::TrustStore::load_or_create(trust_path.clone())
            .revoke_workspace("default", POLICY_REVISION, "test", orcel_approval::now_ms())
            .expect("revoke trust");
        let untrusted = handle_envelope(&policy, &audit, &approval, &workspaces, read("default"));
        assert_eq!(code(&untrusted), Some(FailureCode::RemoteSessionInactive));

        // Policy drift (a different workspace set) invalidates the lease.
        let drifted = remote_lease::WorkspaceSet::from_pairs(&[
            ("default".into(), workspace_root.clone()),
            ("added".into(), root.clone()),
        ]);
        let policy_change = handle_envelope(&policy, &audit, &approval, &drifted, read("default"));
        assert_eq!(
            code(&policy_change),
            Some(FailureCode::RemoteSessionInactive)
        );
        eprintln!("SG-000058 lease boundary: allowed, reconnect, outside-workspace, expiry, revoke, trust-revoke, and policy-drift paths exercised on a real unlocked interactive Windows session");
        let _ = std::fs::remove_dir_all(&root);
    }
}
