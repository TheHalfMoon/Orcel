//! MAC-M2-01 on the hosted macOS runners: the macOS Full User lease, in
//! this process, with the real key source (`getentropy`), the real identity
//! (uid and audit session id), the real runtime-session owner checks
//! (`proc_pidinfo` start time and `proc_pidpath`) and, for the STRONG gate,
//! the real approval broker with its LocalAuthentication verifier.
//!
//! The STRONG test asks LocalAuthentication, which on a Mac with a person
//! at it would show the Touch ID or password sheet. It therefore runs only
//! where `ORCEL_REQUIRE_MAC_M2_LEASE` is set on a CI runner (`CI` or
//! `GITHUB_ACTIONS`), where nobody can answer and the broker fails closed;
//! elsewhere it says it skipped. Approving on a real Mac is UNVERIFIED here.
//!
//! The revoke, expiry and restart tests issue through the store's
//! `grant_local`, the step `grant_approved` takes after an approval, so
//! they need no prompt. Each `MAC-M2-01-EVIDENCE` line is printed only after
//! the assertions before it passed; CI requires each line.

use super::*;
use orcel_contracts::FailureCode;
use std::os::unix::fs::PermissionsExt;

const LEASE_MS: u64 = 60_000;

fn strong_required() -> bool {
    std::env::var_os("ORCEL_REQUIRE_MAC_M2_LEASE").is_some()
        && (std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some())
}

/// A private state root of its own for each test.
fn layout(label: &str) -> Layout {
    let root = std::env::temp_dir().join(format!(
        "orcel-mac-m2-01-{label}-{}-{}",
        std::process::id(),
        crate::nonce()
    ));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    Layout::new(root)
}

/// A runtime session owned by this test process, opened the way
/// `begin_runtime_session` opens one after its install check.
fn session(layout: &Layout) -> RuntimeSessionRecord {
    let owner = current_owner().expect("this process's identity");
    let record = open_runtime_session(layout, owner).unwrap();
    assert!(record_shape_valid(&record));
    check_runtime_session(&record).unwrap();
    record
}

fn key(layout: &Layout) -> [u8; 32] {
    let dir = full_control_store::authority_dir(&layout.root);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    full_control_store::ensure_key(&full_control_store::authority_key_path(&layout.root)).unwrap()
}

fn store(layout: &Layout) -> PathBuf {
    full_control_store::authority_store_path(&layout.root)
}

fn grant(
    layout: &Layout,
    key: &[u8; 32],
    identity: &NativeWindowsIdentity,
    session: &RuntimeSessionRecord,
    now: u64,
) -> FullControlLease {
    full_control_store::grant_local(
        &store(layout),
        key,
        AuthorityMode::FullUser,
        LEASE_MS,
        identity.windows_user_sid.clone(),
        identity.logon_session_id,
        session.session_id.clone(),
        now,
    )
    .unwrap()
}

fn check(
    layout: &Layout,
    key: &[u8; 32],
    identity: &NativeWindowsIdentity,
    session_id: &str,
    now: u64,
) -> Result<FullControlLease, orcel_policy::PolicyError> {
    full_control_store::check_desktop_input(
        &store(layout),
        key,
        &identity.windows_user_sid,
        identity.logon_session_id,
        session_id,
        now,
    )
}

/// The whole desktop-input check as `status` runs it: the key read from
/// the layout (never through a link), then the store.
fn full_check(
    layout: &Layout,
    identity: &NativeWindowsIdentity,
    session_id: &str,
    now: u64,
) -> Result<FullControlLease, orcel_policy::PolicyError> {
    let key = full_control_store::read_key(&full_control_store::authority_key_path(&layout.root))?;
    check(layout, &key, identity, session_id, now)
}

fn identity() -> NativeWindowsIdentity {
    orcel_policy::full_control::current_lease_identity().expect("the macOS lease identity")
}

#[test]
fn mac_m2_01_key_and_identity_are_native() {
    let layout = layout("key");
    let key = key(&layout);
    assert!(key.iter().any(|byte| *byte != 0));
    let key_path = full_control_store::authority_key_path(&layout.root);
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "authority.key mode {mode:o}");
    assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
    let identity = identity();
    let uid = orcel_platform::session::effective_uid().unwrap();
    assert_eq!(
        identity.windows_user_sid,
        orcel_policy::full_control::macos_principal(uid)
    );
    assert_ne!(identity.logon_session_id, 0);
    let record = session(&layout);
    assert_eq!(record.owner_pid, std::process::id());
    println!(
        "MAC-M2-01-EVIDENCE key source=getentropy bytes=32 nonzero=true mode={mode:o} identity=macos-uid audit_session_bound=true session_owner=live"
    );
    let _ = std::fs::remove_dir_all(&layout.root);
}

/// Any process of the same user can put a symbolic link at the key's or
/// the store's name. Status and grant refuse it instead of reading through
/// it, and a store others can read is refused too. Revoke voids instead
/// (#883 follow-up): it removes the store's name, a link there included,
/// never what a link names, so the link's target is unchanged.
#[test]
fn mac_m2_01_state_files_are_never_read_through_a_link() {
    let real = layout("link-target");
    let record = session(&real);
    let key = key(&real);
    let identity = identity();
    let now = orcel_approval::now_ms();
    grant(&real, &key, &identity, &record, now);
    let real_store_bytes = std::fs::read(store(&real)).unwrap();

    // The key's name is a link to a real, private key.
    let linked = layout("link-key");
    let dir = full_control_store::authority_dir(&linked.root);
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(
        full_control_store::authority_key_path(&real.root),
        full_control_store::authority_key_path(&linked.root),
    )
    .unwrap();
    assert!(status(&linked).is_err());
    assert_eq!(
        revoke_full_user(&linked).unwrap(),
        Some(full_control_store::INITIAL_AUTHORITY_EPOCH)
    );
    assert_eq!(
        full_control_store::read_key(&full_control_store::authority_key_path(&real.root)).unwrap(),
        key
    );
    assert_eq!(std::fs::read(store(&real)).unwrap(), real_store_bytes);
    let asked = std::rc::Rc::new(std::cell::Cell::new(false));
    let broker = ScriptedBroker {
        decision: orcel_approval::ApprovalDecision::Approved,
        asked: asked.clone(),
    };
    assert!(grant_approved(
        &linked,
        "default",
        30,
        record.clone(),
        identity.clone(),
        move || { Ok::<_, orcel_approval::ApprovalError>(broker) }
    )
    .is_err());
    assert!(!asked.get(), "the prompt opened before the key was refused");

    // The store's name is a link to a real store, with a private key here.
    let linked_store = layout("link-store");
    let own_key = self::key(&linked_store);
    std::os::unix::fs::symlink(store(&real), store(&linked_store)).unwrap();
    let refused = full_control_store::load_store(&store(&linked_store), &own_key).unwrap_err();
    assert_eq!(refused.code, FailureCode::CapabilityDenied);
    assert!(status(&linked_store).is_err());
    assert_eq!(
        revoke_full_user(&linked_store).unwrap(),
        Some(full_control_store::INITIAL_AUTHORITY_EPOCH)
    );
    assert!(std::fs::symlink_metadata(store(&linked_store))
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound));
    assert_eq!(std::fs::read(store(&real)).unwrap(), real_store_bytes);

    // A real store others can read is refused.
    std::fs::set_permissions(store(&real), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(status(&real).is_err());
    assert_eq!(
        full_check(&real, &identity, &record.session_id, now + 1)
            .unwrap_err()
            .code,
        FailureCode::CapabilityDenied
    );
    println!(
        "MAC-M2-01-EVIDENCE no_follow key_link=refused store_link=refused status=refused revoke=voided grant=refused prompt_shown=false shared_store=refused target_unchanged=true"
    );
    for layout in [real, linked, linked_store] {
        let _ = std::fs::remove_dir_all(&layout.root);
    }
}

#[test]
fn mac_m2_01_grant_is_refused_without_strong_presence() {
    if !strong_required() {
        eprintln!(
            "MAC-M2-01 STRONG test skipped: set ORCEL_REQUIRE_MAC_M2_LEASE on a CI runner (it would ask LocalAuthentication)"
        );
        return;
    }
    let layout = layout("strong");
    let record = session(&layout);
    let key = key(&layout);
    let before = full_control_store::load_store(&store(&layout), &key).unwrap();
    let ledger = layout.root.join("approvals.jsonl");
    let error = grant_approved(&layout, "default", 30, record, identity(), move || {
        Ok::<_, orcel_approval::ApprovalError>(LocalApprovalBroker::with_path(ledger))
    })
    .unwrap_err();
    let code = error
        .message
        .split_once("failed (")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(code, _)| code.to_owned())
        .unwrap_or_default();
    // The code is the broker's own typed code, named by its wire name: it
    // parses back as a FailureCode, and it is an approval code.
    let typed: FailureCode = serde_json::from_value(serde_json::Value::String(code.clone()))
        .unwrap_or_else(|_| panic!("not a typed failure code: {}", error.message));
    assert!(
        matches!(
            typed,
            FailureCode::ApprovalUnavailable
                | FailureCode::ApprovalDenied
                | FailureCode::ApprovalRequired
        ),
        "{}",
        error.message
    );
    assert_ne!(code, UNNAMED_APPROVAL_CODE);
    let after = full_control_store::load_store(&store(&layout), &key).unwrap();
    assert!(after.lease.is_none());
    assert_eq!(after.authority_epoch, before.authority_epoch);
    let status = status(&layout).unwrap();
    assert_eq!(status["mode"], "safe");
    assert_eq!(status["active"], false);
    println!(
        "MAC-M2-01-EVIDENCE grant_without_strong broker=local_approval_broker strong=refused code={code} lease_recorded=false epoch_unchanged=true status=safe"
    );
    let _ = std::fs::remove_dir_all(&layout.root);
}

#[test]
fn mac_m2_01_revoke_voids_the_lease() {
    let layout = layout("revoke");
    let record = session(&layout);
    let key = key(&layout);
    let identity = identity();
    let now = orcel_approval::now_ms();
    let lease = grant(&layout, &key, &identity, &record, now);
    assert_eq!(lease.windows_user_sid, identity.windows_user_sid);
    assert_eq!(lease.logon_session_id, identity.logon_session_id);
    check(&layout, &key, &identity, &record.session_id, now + 1).unwrap();
    // The same lease from another audit session or another user is refused.
    let mut other_session = identity.clone();
    other_session.logon_session_id += 1;
    assert!(check(&layout, &key, &other_session, &record.session_id, now + 1).is_err());
    let mut other_user = identity.clone();
    other_user.windows_user_sid = "macos-uid-4294967294".into();
    assert!(check(&layout, &key, &other_user, &record.session_id, now + 1).is_err());
    let epoch = revoke_full_user(&layout).unwrap().expect("a key exists");
    assert!(epoch > lease.authority_epoch);
    let refused = check(&layout, &key, &identity, &record.session_id, now + 1).unwrap_err();
    assert_eq!(refused.code, FailureCode::CapabilityDenied);
    assert!(full_control_store::load_store(&store(&layout), &key)
        .unwrap()
        .lease
        .is_none());
    assert_eq!(status(&layout).unwrap()["mode"], "safe");
    println!(
        "MAC-M2-01-EVIDENCE revoke active_before=true other_audit_session_refused=true other_uid_refused=true after_revoke=refused code=CAPABILITY_DENIED lease_recorded=false epoch_advanced=true"
    );
    let _ = std::fs::remove_dir_all(&layout.root);
}

#[test]
fn mac_m2_01_an_expired_lease_is_refused() {
    let layout = layout("expiry");
    let record = session(&layout);
    let key = key(&layout);
    let identity = identity();
    let now = orcel_approval::now_ms();
    let lease = grant(&layout, &key, &identity, &record, now);
    assert_eq!(lease.expires_at_ms, now + LEASE_MS);
    check(
        &layout,
        &key,
        &identity,
        &record.session_id,
        lease.expires_at_ms - 1,
    )
    .unwrap();
    let refused = check(
        &layout,
        &key,
        &identity,
        &record.session_id,
        lease.expires_at_ms,
    )
    .unwrap_err();
    assert_eq!(refused.code, FailureCode::CapabilityDenied);
    // A missing store refuses the whole desktop-input check (key read, then
    // the store), even inside the lease's lifetime, and status says safe.
    full_check(&layout, &identity, &record.session_id, now + 1).unwrap();
    std::fs::remove_file(store(&layout)).unwrap();
    let no_store = full_check(&layout, &identity, &record.session_id, now + 1).unwrap_err();
    assert_eq!(no_store.code, FailureCode::CapabilityDenied);
    assert_eq!(status(&layout).unwrap()["active"], false);
    // A missing key refuses it as well, with the lease back in the store.
    grant(&layout, &key, &identity, &record, now);
    full_check(&layout, &identity, &record.session_id, now + 1).unwrap();
    std::fs::remove_file(full_control_store::authority_key_path(&layout.root)).unwrap();
    full_check(&layout, &identity, &record.session_id, now + 1).unwrap_err();
    assert!(present_key(&layout).unwrap().is_none());
    let safe = status(&layout).unwrap();
    assert_eq!(safe["mode"], "safe");
    assert_eq!(safe["active"], false);
    println!(
        "MAC-M2-01-EVIDENCE expired before_expiry=active at_expiry=refused code=CAPABILITY_DENIED missing_store=refused missing_store_code=CAPABILITY_DENIED missing_key=refused status=safe"
    );
    let _ = std::fs::remove_dir_all(&layout.root);
}

#[test]
fn mac_m2_01_a_restart_voids_the_lease_as_on_windows() {
    let layout = layout("restart");
    let first = session(&layout);
    let key = key(&layout);
    let identity = identity();
    let now = orcel_approval::now_ms();
    let lease = grant(&layout, &key, &identity, &first, now);
    // An approval a person gave before the restart, at this epoch.
    let approved_at = full_control_store::approval_basis(&store(&layout), &key).unwrap();
    // The restart: a new runtime session invalidates the lease in force.
    let second = session(&layout);
    assert_ne!(second.session_id, first.session_id);
    let after = full_control_store::load_store(&store(&layout), &key).unwrap();
    assert!(after.lease.is_none());
    assert!(after.authority_epoch > lease.authority_epoch);
    assert!(check(&layout, &key, &identity, &first.session_id, now + 1).is_err());
    // The approval from before the restart grants nothing now.
    let stale = full_control_store::grant_local_approved(
        &store(&layout),
        &key,
        &approved_at,
        AuthorityMode::FullUser,
        LEASE_MS,
        identity.windows_user_sid.clone(),
        identity.logon_session_id,
        second.session_id.clone(),
        now,
    )
    .unwrap_err();
    assert_eq!(stale.code, FailureCode::CapabilityDenied);
    // A lease for the new session does not serve the old one.
    grant(&layout, &key, &identity, &second, now);
    check(&layout, &key, &identity, &second.session_id, now + 1).unwrap();
    assert!(check(&layout, &key, &identity, &first.session_id, now + 1).is_err());
    // A session whose owner exited is no longer live.
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let child_pid = child.id();
    // Until the child has called exec, the kernel still reports this test's
    // executable for it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let child_image = loop {
        match process_image(child_pid) {
            Some(image) if image.ends_with("/sleep") => break image,
            _ if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            other => panic!("the child never ran /bin/sleep: {other:?}"),
        }
    };
    let child_start = orcel_platform::process::start_generation(child_pid)
        .unwrap()
        .generation;
    let child_record = RuntimeSessionRecord {
        schema: RUNTIME_SESSION_SCHEMA.into(),
        session_id: session_id(child_pid, child_start, &child_image),
        owner_pid: child_pid,
        owner_creation_time: child_start,
        owner_image: child_image,
        started_at_ms: now,
    };
    check_runtime_session(&child_record).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(check_runtime_session(&child_record).is_err());
    println!(
        "MAC-M2-01-EVIDENCE restart new_session_voided_lease=true epoch_advanced=true old_session_refused=true approval_from_before_restart_refused=true exited_owner_refused=true"
    );
    let _ = std::fs::remove_dir_all(&layout.root);
}

/// #883 review: a key others can read keeps desktop control Safe without
/// stopping a runtime session from opening, and both recoveries the
/// refusal names work: grant's folder reset (`protect_authority_dir`,
/// run before the key is read) and `chmod 600`.
#[test]
fn mac_m2_01_a_key_refused_as_not_private_keeps_safe_but_sessions_open() {
    let layout = layout("not-private");
    let first = session(&layout);
    let key = key(&layout);
    let identity = identity();
    let now = orcel_approval::now_ms();
    grant(&layout, &key, &identity, &first, now);
    let key_path = full_control_store::authority_key_path(&layout.root);
    for repair in ["grant", "chmod"] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let refused = full_control_store::read_key(&key_path).unwrap_err();
        assert!(
            full_control_store::is_not_private(&refused),
            "{}",
            refused.message
        );
        let next = session(&layout);
        assert_ne!(next.session_id, first.session_id);
        assert!(full_check(&layout, &identity, &first.session_id, now + 1).is_err());
        assert!(full_check(&layout, &identity, &next.session_id, now + 1).is_err());
        if repair == "grant" {
            protect_authority_dir(&layout).unwrap();
        } else {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
        assert!(full_check(&layout, &identity, &next.session_id, now + 1).is_err());
        assert!(full_check(&layout, &identity, &first.session_id, now + 1).is_err());
    }
    let _ = std::fs::remove_dir_all(&layout.root);
}

/// #883 follow-up: a key or store refused as not private voids every lease
/// by removing the store, so a lease of an older session that still runs
/// (here this process's own) is not honoured again once the file is mode
/// 600: after a session start, after a grant whose approval is denied once
/// it reset the folder, and after a revoke made while the key is refused. A
/// grant approved before a void is refused though the epoch it saw comes
/// round again. A linked authority folder is never followed: the session
/// still opens, Safe, and nothing under the link changes.
#[test]
fn mac_m2_01_a_refusal_voids_every_lease_so_a_repair_revives_none() {
    let layout = layout("void");
    let older = session(&layout);
    let key = key(&layout);
    let identity = identity();
    let now = orcel_approval::now_ms();
    let key_path = full_control_store::authority_key_path(&layout.root);
    let store_path = store(&layout);
    let set_mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let gone = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };

    // A session start that meets a key, then a store, others can read.
    for refused in [&key_path, &store_path] {
        grant(&layout, &key, &identity, &older, now);
        full_check(&layout, &identity, &older.session_id, now + 1).unwrap();
        set_mode(refused, 0o644);
        let newer = session(&layout);
        assert!(gone(&store_path));
        if *refused == key_path {
            set_mode(&key_path, 0o600);
        }
        assert_eq!(full_control_store::read_key(&key_path).unwrap(), key);
        assert!(full_check(&layout, &identity, &older.session_id, now + 1).is_err());
        assert!(full_check(&layout, &identity, &newer.session_id, now + 1).is_err());
    }

    // A grant whose approval is denied after it reset the folder.
    grant(&layout, &key, &identity, &older, now);
    set_mode(&key_path, 0o644);
    let asked = std::rc::Rc::new(std::cell::Cell::new(false));
    let broker = ScriptedBroker {
        decision: orcel_approval::ApprovalDecision::Denied,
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
    assert!(full_check(&layout, &identity, &older.session_id, now + 1).is_err());

    // A revoke while the key is refused.
    grant(&layout, &key, &identity, &older, now);
    set_mode(&key_path, 0o644);
    assert_eq!(
        revoke_full_user(&layout).unwrap(),
        Some(full_control_store::INITIAL_AUTHORITY_EPOCH)
    );
    assert!(gone(&store_path));
    set_mode(&key_path, 0o600);
    assert!(full_check(&layout, &identity, &older.session_id, now + 1).is_err());

    // A grant approved before a void, at the epoch there is again after it.
    let approved = full_control_store::approval_basis(&store_path, &key).unwrap();
    assert_eq!(
        approved.authority_epoch,
        full_control_store::INITIAL_AUTHORITY_EPOCH
    );
    set_mode(&key_path, 0o644);
    revoke_full_user(&layout).unwrap();
    set_mode(&key_path, 0o600);
    let stale = full_control_store::grant_local_approved(
        &store_path,
        &key,
        &approved,
        AuthorityMode::FullUser,
        LEASE_MS,
        identity.windows_user_sid.clone(),
        identity.logon_session_id,
        older.session_id.clone(),
        now,
    )
    .unwrap_err();
    assert_eq!(stale.code, FailureCode::CapabilityDenied);
    assert!(full_check(&layout, &identity, &older.session_id, now + 1).is_err());

    // A linked authority folder.
    let linked = self::layout("void-link");
    let elsewhere = linked.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    set_mode(&elsewhere, 0o700);
    let linked_dir = full_control_store::authority_dir(&linked.root);
    std::fs::create_dir_all(linked_dir.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &linked_dir).unwrap();
    let elsewhere_key = elsewhere.join("authority.key");
    let elsewhere_key_value = full_control_store::ensure_key(&elsewhere_key).unwrap();
    let elsewhere_store = elsewhere.join("full_control.json");
    full_control_store::grant_local(
        &elsewhere_store,
        &elsewhere_key_value,
        AuthorityMode::FullUser,
        LEASE_MS,
        identity.windows_user_sid.clone(),
        identity.logon_session_id,
        older.session_id.clone(),
        now,
    )
    .unwrap();
    let before = std::fs::read(&elsewhere_store).unwrap();
    set_mode(&elsewhere_key, 0o644);
    open_runtime_session(&linked, current_owner().expect("this process's identity")).unwrap();
    assert!(revoke_full_user(&linked).is_err());
    assert!(protect_authority_dir(&linked).is_err());
    assert_eq!(std::fs::read(&elsewhere_store).unwrap(), before);
    assert!(gone(&elsewhere.join("full_control.json.void")));
    println!(
        "MAC-M2-01-EVIDENCE void_on_refusal session_start=store_removed older_session_refused=true denied_grant_after_repair=no_lease revoke_while_refused=store_removed approval_before_void_refused=true linked_folder=refused target_unchanged=true"
    );
    for layout in [layout, linked] {
        let _ = std::fs::remove_dir_all(&layout.root);
    }
}
