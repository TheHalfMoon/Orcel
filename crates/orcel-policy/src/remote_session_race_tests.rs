//! The remote-session lease store under concurrent changes: creations,
//! renewals, revokes and connection pins from many threads at once, and from
//! separate processes (this test binary run again as a child). Afterwards no
//! revoke is lost, no remote connection has two leases, and the file is a
//! whole, well-formed store.

use crate::remote_session::{
    self, create_lease_in_store, pin_in_store, read_store_strictly, revocation_mark,
    revoke_in_store, RemoteSessionLease, MAX_LEASES,
};
use crate::PolicyError;
use orcel_contracts::FailureCode;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The time every lease is checked at: leases from `tests::lease()` run ten
/// minutes from it, so none expires during a test.
fn now() -> u64 {
    remote_session::tests::lease().created_at_ms
}

fn connection(index: usize) -> String {
    format!("rc-{index:032x}")
}

fn lease_for(index: usize, serial: &str) -> RemoteSessionLease {
    let mut lease = remote_session::tests::lease();
    lease.remote_connection_id = connection(index);
    lease.lease_id = format!("lease-{serial}");
    lease
}

fn live(lease: &RemoteSessionLease) -> bool {
    !lease.revoked && now() < lease.expires_at_ms
}

fn scratch(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "orcel-lease-race-{label}-{}",
        orcel_platform::files::unique_token()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("remote_leases.json");
    (dir, path)
}

/// A revoke is authority-reducing, so the caller tries again while the store
/// is busy rather than giving up on it.
fn revoke(path: &Path, target: Option<&str>) -> usize {
    for _ in 0..100 {
        match revoke_in_store(path, target, now()) {
            Ok(count) => return count,
            Err(error) if error.code == FailureCode::ProviderUnavailable => {}
            Err(error) => panic!("revoke failed: {}", error.message),
        }
    }
    panic!("the store stayed busy for every revoke attempt");
}

/// Creates (or renews) the lease for `index`, as `orceld` does: the mark is
/// read first, as before the approval prompt. `None` when it was refused.
fn create(path: &Path, index: usize, serial: &str) -> Option<String> {
    let mark = revocation_mark(path);
    let lease = lease_for(index, serial);
    let id = lease.lease_id.clone();
    match create_lease_in_store(path, lease, now(), &mark) {
        Ok(()) => Some(id),
        Err(error)
            if matches!(
                error.code,
                FailureCode::TargetStale | FailureCode::ProviderUnavailable
            ) =>
        {
            None
        }
        Err(error) => panic!("create failed: {}", error.message),
    }
}

/// Pins a connection the way `orceld` does on first remote use: only on a
/// lease that is live in the store as it is now.
fn pin(path: &Path, index: usize, connection_id: &str) {
    let remote_connection_id = connection(index);
    let _ = pin_in_store(path, &remote_connection_id, connection_id, |current| {
        if current
            .iter()
            .any(|lease| lease.remote_connection_id == remote_connection_id && live(lease))
        {
            Ok(())
        } else {
            Err(PolicyError {
                code: FailureCode::RemoteSessionInactive,
                message: "no live lease to pin".into(),
            })
        }
    });
}

/// What one owner of a remote connection did: leases it revoked after
/// creating them, and the last lease it created and left live.
#[derive(Default)]
struct OwnerLog {
    revoked: Vec<String>,
    kept: Option<String>,
}

/// Creates and revokes the lease of connection `index` `rounds` times, then
/// creates one more and leaves it. Each revoke returns before the next
/// round, so every lease it revoked must stay revoked.
fn own(path: &Path, index: usize, rounds: usize, tag: &str) -> OwnerLog {
    let mut log = OwnerLog::default();
    for round in 0..rounds {
        let created = create(path, index, &format!("{tag}-{index}-{round}"));
        revoke(path, Some(&connection(index)));
        log.revoked.extend(created);
    }
    // A revoke by another owner may refuse a creation approved meanwhile;
    // ask again, as a person would. The other owners stop revoking once their
    // own rounds are done, so this keeps asking, backing off, until they
    // have; the deadline is far beyond that even on a slow runner.
    let deadline = std::time::Instant::now() + KEPT_CREATION_DEADLINE;
    let mut pause = std::time::Duration::from_millis(1);
    let mut attempt = 0u64;
    loop {
        if let Some(id) = create(path, index, &format!("{tag}-{index}-kept-{attempt}")) {
            log.kept = Some(id);
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        attempt += 1;
        std::thread::sleep(pause);
        pause = (pause * 2).min(std::time::Duration::from_millis(100));
    }
    log
}

/// How long an owner keeps asking for its last lease while other owners
/// still revoke theirs.
const KEPT_CREATION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(180);

/// The store afterwards: a whole, well-formed file, one lease at most per
/// remote connection, no revoked lease live again, every kept lease live.
fn check_store(path: &Path, logs: &[OwnerLog]) -> Vec<RemoteSessionLease> {
    let leases = read_store_strictly(path)
        .unwrap_or_else(|error| panic!("the lease store is not whole: {error}"));
    assert!(leases.len() <= MAX_LEASES);
    let mut connections = HashSet::new();
    let mut ids = HashSet::new();
    for lease in &leases {
        assert!(
            connections.insert(lease.remote_connection_id.clone()),
            "two leases for {}",
            lease.remote_connection_id
        );
        assert!(ids.insert(lease.lease_id.clone()), "two {}", lease.lease_id);
    }
    let live_ids: HashSet<&str> = leases
        .iter()
        .filter(|lease| live(lease))
        .map(|lease| lease.lease_id.as_str())
        .collect();
    for log in logs {
        for id in &log.revoked {
            assert!(
                !live_ids.contains(id.as_str()),
                "{id} was revoked and is live again"
            );
        }
        let kept = log.kept.as_deref().expect("the last creation was stored");
        assert!(live_ids.contains(kept), "{kept} was stored and is lost");
    }
    leases
}

#[test]
fn threads_creating_renewing_revoking_and_pinning_never_lose_a_change() {
    const OWNERS: usize = 6;
    const ROUNDS: usize = 25;
    let (dir, path) = scratch("threads");
    let stop = Arc::new(AtomicBool::new(false));
    let pinners: Vec<_> = (0..2)
        .map(|pinner| {
            let path = path.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut serial = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    for index in 0..OWNERS {
                        serial += 1;
                        pin(&path, index, &format!("cn-{pinner}-{serial}"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            })
        })
        .collect();
    let owners: Vec<_> = (0..OWNERS)
        .map(|index| {
            let path = path.clone();
            std::thread::spawn(move || own(&path, index, ROUNDS, "thread"))
        })
        .collect();
    let logs: Vec<OwnerLog> = owners
        .into_iter()
        .map(|owner| owner.join().expect("owner thread"))
        .collect();
    stop.store(true, Ordering::SeqCst);
    for pinner in pinners {
        pinner.join().expect("pinner thread");
    }
    let leases = check_store(&path, &logs);
    assert_eq!(leases.iter().filter(|lease| live(lease)).count(), OWNERS);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_revoke_of_every_lease_is_never_lost_to_concurrent_creations() {
    const CREATORS: usize = 4;
    const ROUNDS: usize = 30;
    const REVOKES: usize = 12;
    let (dir, path) = scratch("revoke-all");
    // One order for every event: a creation takes its number after it read
    // the mark, a revoke before it starts. A revoke numbered after a
    // creation began after that creation read the mark, so the lease is
    // either revoked by it or refused because of it.
    let sequence = Arc::new(AtomicU64::new(0));
    let created: Arc<Mutex<HashMap<String, u64>>> = Arc::default();
    let creators: Vec<_> = (0..CREATORS)
        .map(|index| {
            let (path, sequence, created) =
                (path.clone(), Arc::clone(&sequence), Arc::clone(&created));
            std::thread::spawn(move || {
                for round in 0..ROUNDS {
                    let mark = revocation_mark(&path);
                    let read_at = sequence.fetch_add(1, Ordering::SeqCst);
                    let lease = lease_for(index, &format!("all-{index}-{round}"));
                    let id = lease.lease_id.clone();
                    if create_lease_in_store(&path, lease, now(), &mark).is_ok() {
                        created.lock().unwrap().insert(id, read_at);
                    }
                }
            })
        })
        .collect();
    let revoker = {
        let (path, sequence) = (path.clone(), Arc::clone(&sequence));
        std::thread::spawn(move || {
            let mut started = Vec::new();
            for _ in 0..REVOKES {
                started.push(sequence.fetch_add(1, Ordering::SeqCst));
                revoke(&path, None);
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            started
        })
    };
    for creator in creators {
        creator.join().expect("creator thread");
    }
    let revokes_started = revoker.join().expect("revoker thread");
    let last_revoke = *revokes_started.last().expect("revokes ran");
    let leases = read_store_strictly(&path)
        .unwrap_or_else(|error| panic!("the lease store is not whole: {error}"));
    let mut connections = HashSet::new();
    let created = created.lock().unwrap();
    for lease in &leases {
        assert!(connections.insert(lease.remote_connection_id.clone()));
        if live(lease) {
            let read_at = created.get(&lease.lease_id).copied().unwrap_or(0);
            assert!(
                read_at > last_revoke,
                "{} was created before a revoke of every lease started and is live",
                lease.lease_id
            );
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Set for a child process: `<store path>|<connection index>|<log path>`.
const CHILD_ENV: &str = "ORCEL_LEASE_RACE_CHILD";
const CHILD_TEST: &str = "remote_session_race_tests::lease_race_child_process";
const CHILD_ROUNDS: usize = 20;

/// The child's part of the cross-process test; it does nothing unless the
/// parent set [`CHILD_ENV`]. It owns one remote connection, pins every
/// connection between rounds, and writes what it revoked and kept.
#[test]
fn lease_race_child_process() {
    let Ok(spec) = std::env::var(CHILD_ENV) else {
        return;
    };
    let parts: Vec<&str> = spec.split('|').collect();
    let [path, index, log_path] = parts[..] else {
        panic!("bad {CHILD_ENV}: {spec}");
    };
    let (path, index) = (Path::new(path), index.parse::<usize>().unwrap());
    let mut log = OwnerLog::default();
    for round in 0..CHILD_ROUNDS {
        let created = create(path, index, &format!("proc-{index}-{round}"));
        for other in 0..4 {
            pin(path, other, &format!("cn-{index}-{round}"));
        }
        revoke(path, Some(&connection(index)));
        log.revoked.extend(created);
    }
    let kept = own(path, index, 0, "proc");
    log.kept = kept.kept;
    let mut text = String::new();
    for id in &log.revoked {
        text.push_str(&format!("revoked {id}\n"));
    }
    if let Some(id) = &log.kept {
        text.push_str(&format!("kept {id}\n"));
    }
    std::fs::write(log_path, text).unwrap();
}

#[test]
fn separate_processes_never_lose_a_revoke_or_a_lease() {
    const CHILDREN: usize = 4;
    let (dir, path) = scratch("processes");
    let exe = std::env::current_exe().expect("test binary");
    let children: Vec<_> = (0..CHILDREN)
        .map(|index| {
            let log = dir.join(format!("child-{index}.log"));
            let child = std::process::Command::new(&exe)
                .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(
                    CHILD_ENV,
                    format!("{}|{index}|{}", path.display(), log.display()),
                )
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("start the child test process");
            (child, log)
        })
        .collect();
    let mut logs = Vec::new();
    for (mut child, log) in children {
        assert!(child.wait().expect("child exit").success(), "child failed");
        let text = std::fs::read_to_string(&log).expect("child log");
        assert!(
            text.contains("kept "),
            "the child ran its rounds and kept a lease"
        );
        let mut owner = OwnerLog::default();
        for line in text.lines() {
            match line.split_once(' ') {
                Some(("revoked", id)) => owner.revoked.push(id.to_owned()),
                Some(("kept", id)) => owner.kept = Some(id.to_owned()),
                _ => panic!("bad child log line {line}"),
            }
        }
        assert_eq!(owner.revoked.len() + 1, text.lines().count());
        logs.push(owner);
    }
    let leases = check_store(&path, &logs);
    assert_eq!(leases.iter().filter(|lease| live(lease)).count(), CHILDREN);
    let _ = std::fs::remove_dir_all(dir);
}
