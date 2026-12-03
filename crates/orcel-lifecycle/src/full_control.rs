//! SG-000095 local Full User authority control and runtime-session binding.
//!
//! This module is reachable only from the human-invoked orcel lifecycle CLI.
//! It never exposes a grant operation through MCP. Full User grant requires a
//! STRONG platform-presence approval and binds the lease to one live orcel
//! owner process, Windows user/logon session, local device key, policy
//! revision, authority epoch, and finite expiry.
//!
//! MAC-M2-01: the same lease on macOS. The authority key comes from
//! `getentropy`; the lease binds the effective uid and the audit session id
//! (`orcel_policy::full_control::current_macos_identity`) in place of the
//! Windows user SID and logon LUID; the runtime session's owner is the
//! process instance named by its pid and BSD start time, with its
//! executable from `proc_pidpath`; STRONG presence is LocalAuthentication
//! through the same approval broker (an OS dialog, never an in-app
//! control). Revoke, expiry and a new runtime session (a restart) void the
//! lease exactly as on Windows. Until the macOS activation spec switches it
//! on, nothing on macOS reaches this code: `MacosPlatform` opens no runtime
//! session and `orcel full-control` is outside `per_os::MACOS_COMMANDS`.

#[cfg(any(windows, target_os = "macos"))]
use crate::layout::write_json_atomic;
use crate::layout::{read_json, Layout};
use crate::LifecycleError;
#[cfg(any(windows, target_os = "macos"))]
use orcel_approval::{ApprovalBroker, ApprovalDecision, ApprovalPrompt, LocalApprovalBroker};
use orcel_policy::full_control::FullControlLease;
#[cfg(any(windows, target_os = "macos"))]
use orcel_policy::full_control::{AuthorityMode, NativeWindowsIdentity};
use orcel_policy::full_control_store;
#[cfg(any(windows, target_os = "macos", test))]
use orcel_policy::POLICY_REVISION;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(any(windows, target_os = "macos", test))]
use sha2::{Digest, Sha256};
#[cfg(any(windows, target_os = "macos"))]
use std::path::Path;
use std::path::PathBuf;

pub const RUNTIME_SESSION_SCHEMA: &str = "orcel-runtime-session/1";
pub const RUNTIME_SESSION_ENV: &str = "ORCEL_ORCEL_SESSION_ID";
pub const MAX_FULL_USER_MINUTES: u64 = 12 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSessionRecord {
    pub schema: String,
    pub session_id: String,
    pub owner_pid: u32,
    pub owner_creation_time: u64,
    pub owner_image: String,
    pub started_at_ms: u64,
}

pub fn session_record_path(layout: &Layout) -> PathBuf {
    layout.run_dir().join("full-control-session.json")
}

fn policy_error(error: orcel_policy::PolicyError) -> LifecycleError {
    LifecycleError::state(format!(
        "full-control policy denied the request: {}",
        error.message
    ))
}

/// The typed code's wire name (`APPROVAL_UNAVAILABLE`, ...), or
/// [`UNNAMED_APPROVAL_CODE`] if it has none. That marker never looks like
/// an `APPROVAL_` code, so evidence that requires one fails on it instead of
/// passing on a guessed code.
#[cfg(any(windows, target_os = "macos", test))]
fn approval_code_name(code: &orcel_contracts::FailureCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| UNNAMED_APPROVAL_CODE.into())
}

#[cfg(any(windows, target_os = "macos", test))]
const UNNAMED_APPROVAL_CODE: &str = "unnamed-code";

/// The approval failure, with its typed code (for example
/// `APPROVAL_UNAVAILABLE` when nobody can answer) in the message.
#[cfg(any(windows, target_os = "macos"))]
fn approval_error(error: orcel_approval::ApprovalError) -> LifecycleError {
    let orcel_approval::ApprovalError { code, message } = error;
    let code = approval_code_name(&code);
    LifecycleError::state(format!(
        "full-control presence approval failed ({code}): {message}"
    ))
}

#[cfg(any(windows, target_os = "macos", test))]
fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(any(windows, target_os = "macos", test))]
fn session_id(pid: u32, creation_time: u64, image: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"orcel/sg000095/runtime-session/v1");
    hasher.update(pid.to_le_bytes());
    hasher.update(creation_time.to_le_bytes());
    hasher.update(image.as_bytes());
    hasher.update(crate::nonce().as_bytes());
    let digest = lower_hex(&hasher.finalize());
    format!("orcel-session-{pid}-{creation_time:016x}-{}", &digest[..32])
}

#[cfg(any(windows, target_os = "macos", test))]
fn record_shape_valid(record: &RuntimeSessionRecord) -> bool {
    if record.schema != RUNTIME_SESSION_SCHEMA
        || record.owner_pid == 0
        || record.owner_creation_time == 0
    {
        return false;
    }
    let expected_prefix = format!(
        "orcel-session-{}-{:016x}-",
        record.owner_pid, record.owner_creation_time
    );
    let Some(nonce) = record.session_id.strip_prefix(&expected_prefix) else {
        return false;
    };
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A runtime session's owner as the OS reports it: Windows, the pid, the
/// process creation time (FILETIME) and the image; macOS, the pid, the BSD
/// start time (microseconds since the epoch) and the `proc_pidpath` image.
#[cfg(any(windows, target_os = "macos"))]
struct OwnerIdentity {
    pid: u32,
    creation_time: u64,
    image: String,
}

#[cfg(windows)]
fn current_owner() -> Option<OwnerIdentity> {
    crate::runtime::identify(std::process::id()).map(|identity| OwnerIdentity {
        pid: identity.pid,
        creation_time: identity.creation_time,
        image: identity.image,
    })
}

#[cfg(windows)]
fn owner_is_live(record: &RuntimeSessionRecord) -> bool {
    use crate::runtime::{self, ProcessIdentity};
    let identity = ProcessIdentity {
        pid: record.owner_pid,
        creation_time: record.owner_creation_time,
        image: record.owner_image.clone(),
    };
    runtime::open_verified(&identity).is_some()
}

/// The executable `pid` runs (`proc_pidpath`), or `None` when there is no
/// such process or the path is not UTF-8.
#[cfg(target_os = "macos")]
fn process_image(pid: u32) -> Option<String> {
    let raw_pid = libc::c_int::try_from(pid).ok()?;
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buffer` is writable for the length passed, and the call
    // writes at most that many bytes.
    let length = unsafe {
        libc::proc_pidpath(
            raw_pid,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
            buffer.len() as u32,
        )
    };
    let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
    buffer.truncate(length);
    String::from_utf8(buffer).ok()
}

#[cfg(target_os = "macos")]
fn current_owner() -> Option<OwnerIdentity> {
    let instance = orcel_platform::process::current_instance().ok()?;
    let image = process_image(instance.pid)?;
    Some(OwnerIdentity {
        pid: instance.pid,
        creation_time: instance.generation,
        image,
    })
}

/// The recorded owner still runs: the same start time before and after its
/// executable is read, and the same executable.
#[cfg(target_os = "macos")]
fn owner_is_live(record: &RuntimeSessionRecord) -> bool {
    let same_instance = || {
        orcel_platform::process::start_generation(record.owner_pid)
            .is_ok_and(|now| now.generation == record.owner_creation_time)
    };
    same_instance()
        && process_image(record.owner_pid).as_deref() == Some(record.owner_image.as_str())
        && same_instance()
}

/// Whether `image` is the active install's `orcel`. On macOS the kernel
/// reports the executable with symbolic links resolved (`/var` is
/// `/private/var`), so the install root is also compared resolved.
#[cfg(any(windows, target_os = "macos"))]
fn is_installed_owner(layout: &Layout, image: &Path) -> bool {
    if crate::lifecycle::is_installed_cli(layout, image) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if let Ok(root) = std::fs::canonicalize(&layout.root) {
        return crate::lifecycle::is_installed_cli(&Layout::new(root), image);
    }
    false
}

#[cfg(any(windows, target_os = "macos"))]
fn invalidate_existing_authority(
    layout: &Layout,
) -> Result<Option<u64>, orcel_policy::PolicyError> {
    let Some(key) = full_control_store::read_key_if_present(
        &full_control_store::authority_key_path(&layout.root),
    )?
    else {
        return Ok(None);
    };
    full_control_store::invalidate(
        &full_control_store::authority_store_path(&layout.root),
        &key,
    )
    .map(Some)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn begin_runtime_session(layout: &Layout) -> Result<RuntimeSessionRecord, LifecycleError> {
    let owner = current_owner()
        .ok_or_else(|| LifecycleError::state("the orcel runtime owner identity is unavailable"))?;
    if !is_installed_owner(layout, Path::new(&owner.image)) {
        return Err(LifecycleError::state(
            "full-control runtime sessions require the active installed orcel executable",
        ));
    }
    open_runtime_session(layout, owner)
}

/// Opens a runtime session for `owner`: any lease in force is invalidated
/// first (a new session, such as a restart, always starts in Safe mode),
/// then the record is written.
///
/// A key or store refused as not private (#883 review) cannot be
/// invalidated with the key, so every lease is voided without it instead
/// ([`void_refused_store`]: the store is removed by name), and the session
/// opens in Safe mode. Otherwise a lease of an older session that still
/// runs would count again once the file is private again (a repaired ACL,
/// `chmod 600`, a reinstall, or a grant whose approval is cancelled after
/// it reset the folder). If the store cannot be removed, the session still
/// opens in Safe mode (every lease check reads the same refused file and
/// fails) and the failure is reported. So MCP and the tunnel still start,
/// and `orcel full-control grant` can run. Any other failure stops here.
#[cfg(any(windows, target_os = "macos"))]
fn open_runtime_session(
    layout: &Layout,
    owner: OwnerIdentity,
) -> Result<RuntimeSessionRecord, LifecycleError> {
    match invalidate_existing_authority(layout) {
        Ok(_) => {}
        Err(error) if full_control_store::is_not_private(&error) => {
            match void_refused_store(layout) {
                Ok(()) => eprintln!(
                    "orcel: every Full User lease was voided at session start (the authority store was removed): {}",
                    error.message
                ),
                Err(void_error) => eprintln!(
                    "orcel: Full User leases were not invalidated at session start: {} {} Desktop control stays Safe while the file is refused.",
                    error.message, void_error.message
                ),
            }
        }
        Err(error) => return Err(policy_error(error)),
    }
    std::fs::create_dir_all(layout.run_dir())
        .map_err(|error| LifecycleError::io("create orcel runtime directory", error))?;
    let record = RuntimeSessionRecord {
        schema: RUNTIME_SESSION_SCHEMA.into(),
        session_id: session_id(owner.pid, owner.creation_time, &owner.image),
        owner_pid: owner.pid,
        owner_creation_time: owner.creation_time,
        owner_image: owner.image,
        started_at_ms: crate::lifecycle::now_ms(),
    };
    write_json_atomic(&session_record_path(layout), &record)?;
    Ok(record)
}

/// Voids every Full User lease without the key, by removing the store by
/// name (`full_control_store::void_without_key`), for a key or store
/// refused as not private. It never follows a link and changes nothing
/// outside the authority folder; a failure is returned for the caller to
/// report, and desktop control stays Safe while the refusal lasts.
#[cfg(any(windows, target_os = "macos"))]
fn void_refused_store(layout: &Layout) -> Result<(), LifecycleError> {
    full_control_store::void_without_key(
        &layout.root,
        &full_control_store::authority_store_path(&layout.root),
    )
    .map_err(|error| {
        LifecycleError::state(format!(
            "the Full User authority store could not be removed to void its leases: {}",
            error.message
        ))
    })
}

/// The refusal, if the key or the store is refused as not private now. A
/// missing key, or a store that fails for any other reason, is left to the
/// step that reads it.
#[cfg(any(windows, target_os = "macos"))]
fn not_private_refusal(layout: &Layout) -> Option<orcel_policy::PolicyError> {
    let refusal = match full_control_store::read_key_if_present(
        &full_control_store::authority_key_path(&layout.root),
    ) {
        Ok(None) => return None,
        Ok(Some(key)) => full_control_store::load_store(
            &full_control_store::authority_store_path(&layout.root),
            &key,
        )
        .err()?,
        Err(error) => error,
    };
    full_control_store::is_not_private(&refusal).then_some(refusal)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn begin_runtime_session(_layout: &Layout) -> Result<RuntimeSessionRecord, LifecycleError> {
    Err(LifecycleError::prerequisite(
        "Full User runtime sessions are available only on Windows and macOS",
    ))
}

#[cfg(any(windows, target_os = "macos"))]
pub fn active_runtime_session(layout: &Layout) -> Result<RuntimeSessionRecord, LifecycleError> {
    let record: RuntimeSessionRecord = read_json(&session_record_path(layout))?
        .ok_or_else(|| LifecycleError::state("no active Orcel runtime session is recorded"))?;
    if !record_shape_valid(&record) {
        return Err(LifecycleError::state(
            "the Orcel runtime session record is malformed",
        ));
    }
    if !is_installed_owner(layout, Path::new(&record.owner_image)) {
        return Err(LifecycleError::state(
            "the Orcel runtime session owner is outside the active install",
        ));
    }
    check_runtime_session(&record)?;
    Ok(record)
}

/// The recorded owner is still the live process instance it names.
#[cfg(any(windows, target_os = "macos"))]
fn check_runtime_session(record: &RuntimeSessionRecord) -> Result<(), LifecycleError> {
    if !owner_is_live(record) {
        return Err(LifecycleError::state(
            "the recorded Orcel runtime session owner is no longer live",
        ));
    }
    orcel_policy::full_control_store::validate_runtime_session(&record.session_id)
        .map_err(policy_error)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn active_runtime_session(_layout: &Layout) -> Result<RuntimeSessionRecord, LifecycleError> {
    Err(LifecycleError::prerequisite(
        "Full User runtime sessions are available only on Windows and macOS",
    ))
}

pub fn end_runtime_session(layout: &Layout, session_id: &str) {
    let path = session_record_path(layout);
    let current: Option<RuntimeSessionRecord> = read_json(&path).ok().flatten();
    if current.as_ref().map(|record| record.session_id.as_str()) == Some(session_id) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn grant_digest(
    workspace_id: &str,
    session: &RuntimeSessionRecord,
    windows_sid: &str,
    logon_session_id: u64,
    device_id: &str,
    duration_ms: u64,
) -> String {
    let mut hasher = Sha256::new();
    for value in [
        "orcel/sg000095/full-user-grant/v1".to_owned(),
        workspace_id.to_owned(),
        POLICY_REVISION.to_owned(),
        session.session_id.clone(),
        windows_sid.to_owned(),
        logon_session_id.to_string(),
        device_id.to_owned(),
        duration_ms.to_string(),
    ] {
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    lower_hex(&hasher.finalize())
}

#[cfg(any(windows, target_os = "macos"))]
pub fn grant_full_user(
    layout: &Layout,
    workspace_id: &str,
    minutes: u64,
) -> Result<FullControlLease, LifecycleError> {
    if minutes == 0 || minutes > MAX_FULL_USER_MINUTES {
        return Err(LifecycleError::usage(format!(
            "--minutes must be from 1 to {MAX_FULL_USER_MINUTES}"
        )));
    }
    // Neither the session check nor the identity reads the key or the
    // store, so a key refused as not private does not stop the grant
    // before `protect_authority_dir` repairs it (NOT_PRIVATE_RECOVERY).
    let session = active_runtime_session(layout)?;
    let identity = orcel_policy::full_control::current_lease_identity().map_err(policy_error)?;
    grant_after_repair(
        layout,
        workspace_id,
        minutes,
        session,
        identity,
        LocalApprovalBroker::new,
    )
}

/// The grant once the session and identity are known. A key or store
/// refused as not private voids every lease first ([`void_refused_store`];
/// if that fails, nothing is repaired or granted), then the folder is reset
/// to owner-only ([`protect_authority_dir`]), then [`grant_approved`] asks.
/// So a repair made here never brings back a lease from before the
/// refusal, even when the approval is then denied or cancelled.
#[cfg(any(windows, target_os = "macos"))]
fn grant_after_repair<B: ApprovalBroker>(
    layout: &Layout,
    workspace_id: &str,
    minutes: u64,
    session: RuntimeSessionRecord,
    identity: NativeWindowsIdentity,
    broker: impl FnOnce() -> Result<B, orcel_approval::ApprovalError>,
) -> Result<FullControlLease, LifecycleError> {
    if let Some(refusal) = not_private_refusal(layout) {
        void_refused_store(layout).map_err(|error| {
            LifecycleError::state(format!("{} {}", refusal.message, error.message))
        })?;
    }
    protect_authority_dir(layout)?;
    grant_approved(layout, workspace_id, minutes, session, identity, broker)
}

/// Creates the authority folder and resets it, and everything in it, to
/// owner-only (`protect_tree`), before anything reads the key or the store.
/// A new authority.key and its temporary install file then inherit the
/// owner-only ACL from birth, and a key or store refused only for a wider
/// DACL or mode is private again. A link, a second name or another owner is
/// not repaired, and stays refused.
///
/// The folder and every folder between it and the root must be real folders, and on
/// Windows nothing in it may be a link or reparse point (as `protect_root`
/// checks the install tree), so the reset never reaches outside it. The
/// macOS `protect_tree` refuses links itself.
#[cfg(any(windows, target_os = "macos"))]
fn protect_authority_dir(layout: &Layout) -> Result<(), LifecycleError> {
    let authority_dir = full_control_store::authority_dir(&layout.root);
    std::fs::create_dir_all(&authority_dir)
        .map_err(|error| LifecycleError::io("create full-control authority directory", error))?;
    full_control_store::check_real_folders(&layout.root, &authority_dir).map_err(policy_error)?;
    #[cfg(windows)]
    crate::install::reject_links_in(&authority_dir, true, "the Full User authority folder")?;
    crate::host_platform().protect_tree(&authority_dir)
}

/// The grant once the session and identity are known: the key, the epoch
/// the person approves at, the STRONG prompt through `broker`, then the
/// store's grant at that epoch. Nothing is granted unless the broker's
/// decision is [`ApprovalDecision::Approved`]: a denial or an unanswered
/// prompt is refused as `APPROVAL_DENIED`.
#[cfg(any(windows, target_os = "macos"))]
fn grant_approved<B: ApprovalBroker>(
    layout: &Layout,
    workspace_id: &str,
    minutes: u64,
    session: RuntimeSessionRecord,
    identity: NativeWindowsIdentity,
    broker: impl FnOnce() -> Result<B, orcel_approval::ApprovalError>,
) -> Result<FullControlLease, LifecycleError> {
    let key_path = full_control_store::authority_key_path(&layout.root);
    let key = full_control_store::ensure_key(&key_path).map_err(policy_error)?;
    let device_id = full_control_store::derive_device_id(&key);
    let store_path = full_control_store::authority_store_path(&layout.root);
    // What this grant is approved against: the epoch and the void record. A revoke,
    // emergency stop, restart or void while the approval prompt is open changes one of
    // them, and the grant is then refused rather than overwriting the revoke.
    let approved = full_control_store::approval_basis(&store_path, &key).map_err(policy_error)?;
    let duration_ms = minutes
        .checked_mul(60_000)
        .ok_or_else(|| LifecycleError::usage("--minutes overflow"))?;
    let digest = grant_digest(
        workspace_id,
        &session,
        &identity.windows_user_sid,
        identity.logon_session_id,
        &device_id,
        duration_ms,
    );
    let prompt = ApprovalPrompt::new_strong(
        workspace_id.to_owned(),
        POLICY_REVISION,
        "grant Full User desktop control",
        session.session_id.clone(),
        format!(
            "mode=full_user session={} device={} duration_minutes={minutes}",
            session.session_id, device_id
        ),
        digest,
    );
    let decision = broker()
        .map_err(approval_error)?
        .request(&prompt)
        .map_err(approval_error)?;
    match decision {
        ApprovalDecision::Approved => {}
        ApprovalDecision::Denied => {
            return Err(approval_error(orcel_approval::ApprovalError {
                code: orcel_contracts::FailureCode::ApprovalDenied,
                message: "Full User was not approved; nothing was granted".into(),
            }))
        }
        ApprovalDecision::Unanswered => {
            return Err(approval_error(orcel_approval::ApprovalError {
                code: orcel_contracts::FailureCode::ApprovalDenied,
                message: orcel_approval::UNANSWERED_DENIAL.into(),
            }))
        }
    }
    full_control_store::grant_local_approved(
        &store_path,
        &key,
        &approved,
        AuthorityMode::FullUser,
        duration_ms,
        identity.windows_user_sid,
        identity.logon_session_id,
        session.session_id,
        orcel_approval::now_ms(),
    )
    .map_err(policy_error)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn grant_full_user(
    _layout: &Layout,
    _workspace_id: &str,
    _minutes: u64,
) -> Result<FullControlLease, LifecycleError> {
    Err(LifecycleError::prerequisite(
        "Full User desktop control is available only on Windows and macOS",
    ))
}

/// The key at `layout`'s authority folder, or `None` when there is none.
/// It is read without following a link and only when private
/// (`full_control_store::read_key_if_present`), so a link or a file others
/// can use there is refused rather than read or taken for "no key".
fn present_key(layout: &Layout) -> Result<Option<[u8; 32]>, LifecycleError> {
    full_control_store::read_key_if_present(&full_control_store::authority_key_path(&layout.root))
        .map_err(policy_error)
}

/// Revokes Full User: the new epoch, or `None` when no key exists. A key or
/// store refused as not private is revoked by removing the store by name
/// (`full_control_store::revoke_if_present`), which voids every lease
/// without the key, so revoke works while the refusal lasts; the epoch is
/// then the initial one.
pub fn revoke_full_user(layout: &Layout) -> Result<Option<u64>, LifecycleError> {
    full_control_store::revoke_if_present(&layout.root).map_err(policy_error)
}

pub fn status(layout: &Layout) -> Result<Value, LifecycleError> {
    let Some(key) = present_key(layout)? else {
        return Ok(json!({
            "mode": "safe",
            "active": false,
            "authority_epoch": full_control_store::INITIAL_AUTHORITY_EPOCH,
            "reason": "no local Full User grant exists"
        }));
    };
    let stored = full_control_store::load_store(
        &full_control_store::authority_store_path(&layout.root),
        &key,
    )
    .map_err(policy_error)?;
    let Some(lease) = stored.lease else {
        return Ok(json!({
            "mode": "safe",
            "active": false,
            "authority_epoch": stored.authority_epoch,
            "reason": "Full User is revoked or has not been granted"
        }));
    };

    let active = match active_runtime_session(layout) {
        Ok(session) => match orcel_policy::full_control::current_lease_identity() {
            Ok(identity) => full_control_store::check_desktop_input(
                &full_control_store::authority_store_path(&layout.root),
                &key,
                &identity.windows_user_sid,
                identity.logon_session_id,
                &session.session_id,
                orcel_approval::now_ms(),
            )
            .is_ok(),
            Err(_) => false,
        },
        Err(_) => false,
    };
    Ok(json!({
        "mode": "full_user",
        "active": active,
        "lease_id": lease.lease_id,
        "authority_epoch": stored.authority_epoch,
        "issued_at_ms": lease.issued_at_ms,
        "expires_at_ms": lease.expires_at_ms,
        "session_id": lease.orcel_session_id,
        "policy_revision": lease.policy_revision
    }))
}

#[cfg(all(test, target_os = "macos"))]
#[path = "full_control_macos_tests.rs"]
mod macos_tests;

/// The scripted test broker for [`grant_approved`] lives in its own
/// `*_tests.rs` file so it never sits in production source.
#[cfg(all(test, any(windows, target_os = "macos")))]
#[path = "full_control_broker_tests.rs"]
mod broker_tests;
#[cfg(all(test, any(windows, target_os = "macos")))]
use broker_tests::ScriptedBroker;

#[cfg(test)]
mod tests {
    use super::*;

    /// The code in an approval failure is the typed code's own name; a code
    /// without one gets a marker that never reads as an `APPROVAL_` code.
    #[test]
    fn approval_codes_are_named_never_guessed() {
        use orcel_contracts::FailureCode;
        assert_eq!(
            approval_code_name(&FailureCode::ApprovalUnavailable),
            "APPROVAL_UNAVAILABLE"
        );
        assert_eq!(
            approval_code_name(&FailureCode::ApprovalDenied),
            "APPROVAL_DENIED"
        );
        assert!(!UNNAMED_APPROVAL_CODE.starts_with("APPROVAL_"));
        assert!(!UNNAMED_APPROVAL_CODE
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'_'));
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn scripted_grant(
        label: &str,
        decision: ApprovalDecision,
    ) -> (
        Layout,
        RuntimeSessionRecord,
        NativeWindowsIdentity,
        Result<FullControlLease, LifecycleError>,
        bool,
    ) {
        let layout = Layout::new(crate::test_support::temp_dir(label));
        let session = RuntimeSessionRecord {
            schema: RUNTIME_SESSION_SCHEMA.into(),
            session_id: "orcel-session-42-0000000000001234-0123456789abcdef0123456789abcdef".into(),
            owner_pid: 42,
            owner_creation_time: 0x1234,
            owner_image: "orcel".into(),
            started_at_ms: 1,
        };
        let identity = NativeWindowsIdentity {
            windows_user_sid: "S-1-5-21-1".into(),
            logon_session_id: 9,
        };
        let asked = std::rc::Rc::new(std::cell::Cell::new(false));
        let broker = ScriptedBroker {
            decision,
            asked: asked.clone(),
        };
        let result = grant_approved(
            &layout,
            "default",
            30,
            session.clone(),
            identity.clone(),
            move || Ok::<_, orcel_approval::ApprovalError>(broker),
        );
        (layout, session, identity, result, asked.get())
    }

    /// MAC-M2-01 review: an approving broker grants exactly one lease, bound
    /// to the session and identity, at the next epoch.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn grant_approved_grants_when_the_broker_approves() {
        let (layout, session, identity, result, asked) =
            scripted_grant("grant-approved", ApprovalDecision::Approved);
        assert!(asked);
        let lease = result.unwrap();
        assert_eq!(lease.mode, AuthorityMode::FullUser);
        assert_eq!(lease.orcel_session_id, session.session_id);
        assert_eq!(lease.windows_user_sid, identity.windows_user_sid);
        assert_eq!(lease.logon_session_id, identity.logon_session_id);
        assert_eq!(lease.expires_at_ms - lease.issued_at_ms, 30 * 60_000);
        let key =
            full_control_store::read_key(&full_control_store::authority_key_path(&layout.root))
                .unwrap();
        let stored = full_control_store::load_store(
            &full_control_store::authority_store_path(&layout.root),
            &key,
        )
        .unwrap();
        assert_eq!(
            stored.authority_epoch,
            full_control_store::INITIAL_AUTHORITY_EPOCH + 1
        );
        assert_eq!(stored.lease.as_ref(), Some(&lease));
        full_control_store::check_desktop_input(
            &full_control_store::authority_store_path(&layout.root),
            &key,
            &identity.windows_user_sid,
            identity.logon_session_id,
            &session.session_id,
            lease.issued_at_ms + 1,
        )
        .unwrap();
        if cfg!(target_os = "macos") {
            println!(
                "MAC-M2-01-EVIDENCE grant_approved broker=scripted_approve asked=strong lease_recorded=true epoch_advanced=true check=active"
            );
        }
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    /// MAC-M2-01 review: only `Approved` grants. A denial or an unanswered
    /// prompt returned as a decision (not an error) grants nothing.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn grant_approved_refuses_any_other_decision() {
        for decision in [ApprovalDecision::Denied, ApprovalDecision::Unanswered] {
            let (layout, _, _, result, asked) = scripted_grant("grant-not-approved", decision);
            assert!(asked);
            let error = result.unwrap_err();
            assert!(
                error.message.contains("(APPROVAL_DENIED)"),
                "{decision:?}: {}",
                error.message
            );
            let key =
                full_control_store::read_key(&full_control_store::authority_key_path(&layout.root))
                    .unwrap();
            let stored = full_control_store::load_store(
                &full_control_store::authority_store_path(&layout.root),
                &key,
            )
            .unwrap();
            assert!(stored.lease.is_none(), "{decision:?}");
            assert_eq!(
                stored.authority_epoch,
                full_control_store::INITIAL_AUTHORITY_EPOCH
            );
            let _ = std::fs::remove_dir_all(&layout.root);
        }
        if cfg!(target_os = "macos") {
            println!(
                "MAC-M2-01-EVIDENCE grant_not_approved denied=refused unanswered=refused code=APPROVAL_DENIED lease_recorded=false"
            );
        }
    }

    /// #883 review: on Windows a key or store refused as not private keeps
    /// desktop control Safe without stopping a runtime session from opening
    /// (`begin_runtime_session` is the install check, then this), so MCP and
    /// the tunnel still start. And the recovery the refusal names works:
    /// `protect_authority_dir`, which `grant_full_user` runs before it reads
    /// the key or the store, makes a key or store with a wider DACL private
    /// again, and a grant for the new session then works. A second name is
    /// not repaired, as the refusal says.
    #[cfg(windows)]
    #[test]
    fn a_key_or_store_refused_as_not_private_keeps_safe_but_sessions_open() {
        let layout = Layout::new(crate::test_support::temp_dir("fc-not-private"));
        protect_authority_dir(&layout).unwrap();
        let key_path = full_control_store::authority_key_path(&layout.root);
        let store_path = full_control_store::authority_store_path(&layout.root);
        let key = full_control_store::ensure_key(&key_path).unwrap();
        let identity = NativeWindowsIdentity {
            windows_user_sid: "S-1-5-21-1".into(),
            logon_session_id: 9,
        };
        let open = || {
            open_runtime_session(&layout, current_owner().expect("this process's identity"))
                .expect("the runtime session opens")
        };
        // The whole desktop-input check, the key read included.
        let honoured = |session: &RuntimeSessionRecord| {
            full_control_store::read_key(&key_path)
                .and_then(|key| {
                    full_control_store::check_desktop_input(
                        &store_path,
                        &key,
                        &identity.windows_user_sid,
                        identity.logon_session_id,
                        &session.session_id,
                        orcel_approval::now_ms(),
                    )
                })
                .is_ok()
        };
        let widen = |path: &Path| {
            let status = std::process::Command::new("icacls")
                .arg(path)
                .args(["/grant", "*S-1-1-0:(R)"])
                .stdout(std::process::Stdio::null())
                .status()
                .expect("icacls");
            assert!(status.success());
        };
        let refused_as_not_private = |error: orcel_policy::PolicyError| {
            assert!(
                full_control_store::is_not_private(&error),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("orcel full-control grant"),
                "{}",
                error.message
            );
            error.message
        };

        let first = open();
        full_control_store::grant_local(
            &store_path,
            &key,
            AuthorityMode::FullUser,
            60_000,
            identity.windows_user_sid.clone(),
            identity.logon_session_id,
            first.session_id.clone(),
            orcel_approval::now_ms(),
        )
        .unwrap();
        assert!(honoured(&first));

        // A key with a wider DACL: the session opens, nothing is honoured.
        widen(&key_path);
        refused_as_not_private(full_control_store::read_key(&key_path).unwrap_err());
        let second = open();
        assert!(record_shape_valid(&second));
        assert_ne!(second.session_id, first.session_id);
        assert!(!honoured(&first));
        assert!(!honoured(&second));
        // Even with the key's bytes, nothing is honoured: the refusal at
        // session start removed the store, and with it the lease.
        assert!(full_control_store::check_desktop_input(
            &store_path,
            &key,
            &identity.windows_user_sid,
            identity.logon_session_id,
            &second.session_id,
            orcel_approval::now_ms(),
        )
        .is_err());
        // The recovery: grant's folder reset, then its approval.
        protect_authority_dir(&layout).unwrap();
        assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
        assert!(!honoured(&second));
        let lease = grant_approved(
            &layout,
            "default",
            30,
            second.clone(),
            identity.clone(),
            move || {
                Ok::<_, orcel_approval::ApprovalError>(ScriptedBroker {
                    decision: ApprovalDecision::Approved,
                    asked: std::rc::Rc::new(std::cell::Cell::new(false)),
                })
            },
        )
        .unwrap();
        assert_eq!(lease.orcel_session_id, second.session_id);
        assert!(honoured(&second));

        // A store with a wider DACL: the same.
        widen(&store_path);
        refused_as_not_private(full_control_store::load_store(&store_path, &key).unwrap_err());
        let third = open();
        assert!(!honoured(&second));
        assert!(!honoured(&third));
        protect_authority_dir(&layout).unwrap();
        full_control_store::load_store(&store_path, &key).unwrap();
        assert!(!honoured(&third));

        // A key with a second name: the session opens, and the folder reset
        // does not repair it; removing the second name does.
        let alias = full_control_store::authority_dir(&layout.root).join("alias.key");
        std::fs::hard_link(&key_path, &alias).unwrap();
        let message = refused_as_not_private(full_control_store::read_key(&key_path).unwrap_err());
        assert!(
            message.contains(orcel_platform::files::SECOND_NAME_REASON),
            "{message}"
        );
        let fourth = open();
        assert!(!honoured(&fourth));
        protect_authority_dir(&layout).unwrap();
        refused_as_not_private(full_control_store::read_key(&key_path).unwrap_err());
        std::fs::remove_file(&alias).unwrap();
        assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
        assert!(!honoured(&fourth));

        // A session-start failure that is not a privacy refusal still stops
        // the session: a key of the wrong length.
        std::fs::remove_file(&key_path).unwrap();
        orcel_platform::files::write_private_new(&key_path, b"short").unwrap();
        let other = full_control_store::read_key(&key_path).unwrap_err();
        assert!(
            !full_control_store::is_not_private(&other),
            "{}",
            other.message
        );
        assert!(
            open_runtime_session(&layout, current_owner().expect("this process's identity"))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    /// #883 follow-up, Windows: a key or store refused as not private voids
    /// every lease by removing the store, so a lease of an older session
    /// that still runs (here this process's own) is not honoured again once
    /// the file is private: after a session start, after a grant whose
    /// approval is denied once it reset the folder, and after a revoke made
    /// while the key is refused. A grant approved before a void is refused
    /// though the epoch it saw comes round again. A junction in place of the
    /// authority folder is never followed: the session still opens, Safe,
    /// and nothing under the junction changes.
    #[cfg(windows)]
    #[test]
    fn a_refusal_voids_every_lease_so_a_repair_revives_none() {
        let layout = Layout::new(crate::test_support::temp_dir("fc-void"));
        protect_authority_dir(&layout).unwrap();
        let key_path = full_control_store::authority_key_path(&layout.root);
        let store_path = full_control_store::authority_store_path(&layout.root);
        let key = full_control_store::ensure_key(&key_path).unwrap();
        let identity = NativeWindowsIdentity {
            windows_user_sid: "S-1-5-21-1".into(),
            logon_session_id: 9,
        };
        let open = |layout: &Layout| {
            open_runtime_session(layout, current_owner().expect("this process's identity"))
                .expect("the runtime session opens")
        };
        let lease_for = |session: &RuntimeSessionRecord| {
            full_control_store::grant_local(
                &store_path,
                &key,
                AuthorityMode::FullUser,
                60_000,
                identity.windows_user_sid.clone(),
                identity.logon_session_id,
                session.session_id.clone(),
                orcel_approval::now_ms(),
            )
            .unwrap();
        };
        // The whole desktop-input check, the key read included.
        let honoured = |session: &RuntimeSessionRecord| {
            full_control_store::read_key(&key_path)
                .and_then(|key| {
                    full_control_store::check_desktop_input(
                        &store_path,
                        &key,
                        &identity.windows_user_sid,
                        identity.logon_session_id,
                        &session.session_id,
                        orcel_approval::now_ms(),
                    )
                })
                .is_ok()
        };
        let widen = |path: &Path| {
            let status = std::process::Command::new("icacls")
                .arg(path)
                .args(["/grant", "*S-1-1-0:(R)"])
                .stdout(std::process::Stdio::null())
                .status()
                .expect("icacls");
            assert!(status.success());
        };
        let gone = |path: &Path| {
            std::fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        };

        // A session start that meets a refused key, then a refused store.
        let older = open(&layout);
        for refused in [&key_path, &store_path] {
            lease_for(&older);
            assert!(honoured(&older));
            widen(refused);
            let newer = open(&layout);
            assert!(gone(&store_path));
            protect_authority_dir(&layout).unwrap();
            assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
            assert!(!honoured(&older));
            assert!(!honoured(&newer));
        }

        // A grant whose approval is denied after it reset the folder.
        lease_for(&older);
        widen(&key_path);
        let asked = std::rc::Rc::new(std::cell::Cell::new(false));
        let broker = ScriptedBroker {
            decision: ApprovalDecision::Denied,
            asked: asked.clone(),
        };
        let denied = grant_after_repair(
            &layout,
            "default",
            30,
            older.clone(),
            identity.clone(),
            move || Ok::<_, orcel_approval::ApprovalError>(broker),
        )
        .unwrap_err();
        assert!(asked.get());
        assert!(
            denied.message.contains("(APPROVAL_DENIED)"),
            "{}",
            denied.message
        );
        assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
        assert!(!honoured(&older));

        // A revoke while the key is refused.
        lease_for(&older);
        widen(&key_path);
        assert_eq!(
            revoke_full_user(&layout).unwrap(),
            Some(full_control_store::INITIAL_AUTHORITY_EPOCH)
        );
        assert!(gone(&store_path));
        protect_authority_dir(&layout).unwrap();
        assert!(!honoured(&older));

        // A grant approved before a void, at the epoch there is again after it.
        let approved = full_control_store::approval_basis(&store_path, &key).unwrap();
        assert_eq!(
            approved.authority_epoch,
            full_control_store::INITIAL_AUTHORITY_EPOCH
        );
        widen(&key_path);
        revoke_full_user(&layout).unwrap();
        protect_authority_dir(&layout).unwrap();
        let stale = full_control_store::grant_local_approved(
            &store_path,
            &key,
            &approved,
            AuthorityMode::FullUser,
            60_000,
            identity.windows_user_sid.clone(),
            identity.logon_session_id,
            older.session_id.clone(),
            orcel_approval::now_ms(),
        )
        .unwrap_err();
        assert_eq!(stale.code, orcel_contracts::FailureCode::CapabilityDenied);
        assert!(!honoured(&older));

        // A junction in place of the authority folder.
        let linked = Layout::new(crate::test_support::temp_dir("fc-void-junction"));
        let elsewhere = linked.root.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let linked_dir = full_control_store::authority_dir(&linked.root);
        std::fs::create_dir_all(linked_dir.parent().unwrap()).unwrap();
        let junction = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&linked_dir)
            .arg(&elsewhere)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("mklink");
        assert!(junction.success());
        let elsewhere_key = elsewhere.join("authority.key");
        let elsewhere_key_value = full_control_store::ensure_key(&elsewhere_key).unwrap();
        let elsewhere_store = elsewhere.join("full_control.json");
        full_control_store::grant_local(
            &elsewhere_store,
            &elsewhere_key_value,
            AuthorityMode::FullUser,
            60_000,
            identity.windows_user_sid.clone(),
            identity.logon_session_id,
            older.session_id.clone(),
            orcel_approval::now_ms(),
        )
        .unwrap();
        let before = std::fs::read(&elsewhere_store).unwrap();
        widen(&elsewhere_key);
        open(&linked);
        assert!(revoke_full_user(&linked).is_err());
        assert!(protect_authority_dir(&linked).is_err());
        assert_eq!(std::fs::read(&elsewhere_store).unwrap(), before);
        assert!(gone(&elsewhere.join("full_control.json.void")));
        std::fs::remove_dir(&linked_dir).unwrap();
        let _ = std::fs::remove_dir_all(&linked.root);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    #[test]
    fn runtime_session_shape_binds_pid_and_creation_time() {
        let id = session_id(42, 0x1234, "C:/Orcel/orcel.exe");
        let record = RuntimeSessionRecord {
            schema: RUNTIME_SESSION_SCHEMA.into(),
            session_id: id,
            owner_pid: 42,
            owner_creation_time: 0x1234,
            owner_image: "C:/Orcel/orcel.exe".into(),
            started_at_ms: 1,
        };
        assert!(record_shape_valid(&record));
        let mut drifted = record.clone();
        drifted.owner_creation_time += 1;
        assert!(!record_shape_valid(&drifted));
    }

    #[test]
    fn grant_digest_changes_on_every_security_binding() {
        let session = RuntimeSessionRecord {
            schema: RUNTIME_SESSION_SCHEMA.into(),
            session_id: "orcel-session-42-0000000000001234-0123456789abcdef0123456789abcdef".into(),
            owner_pid: 42,
            owner_creation_time: 0x1234,
            owner_image: "C:/Orcel/orcel.exe".into(),
            started_at_ms: 1,
        };
        let base = grant_digest("default", &session, "S-1-5-21-1", 9, "device-a", 60_000);
        assert_ne!(
            base,
            grant_digest("other", &session, "S-1-5-21-1", 9, "device-a", 60_000)
        );
        assert_ne!(
            base,
            grant_digest("default", &session, "S-1-5-21-2", 9, "device-a", 60_000)
        );
        assert_ne!(
            base,
            grant_digest("default", &session, "S-1-5-21-1", 10, "device-a", 60_000)
        );
        assert_ne!(
            base,
            grant_digest("default", &session, "S-1-5-21-1", 9, "device-b", 60_000)
        );
        assert_ne!(
            base,
            grant_digest("default", &session, "S-1-5-21-1", 9, "device-a", 120_000)
        );
    }
}
