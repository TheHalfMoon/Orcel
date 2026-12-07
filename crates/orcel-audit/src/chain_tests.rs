//! WP1-03 chain tests (`cargo test -p orcel-audit chain_`): linking,
//! tamper detection (edit, delete, reorder, truncation), writers in several
//! processes, torn-write recovery, size bounds, anchors and redaction.

use crate::anchor::{AnchorOutcome, Anchorer, UNANCHORED_NOTE};
use crate::chain::forced::{self, Collisions, Fault};
use crate::chain::{
    chain_error_in, move_aside, patience_ends, waiting_for_turn, ChainError, ChainErrorText,
    ChainLink, ChainWriter, EventDraft, FairTurn, LockWait, ASIDE_ATTEMPTS, BRIEF_WAIT, LOCK_WAIT,
    LOCK_WAIT_MOST, MAX_EVENT_BYTES,
};
use crate::verify::{verify_file, verify_with_anchors, Verdict};
use crate::{AuditLogger, ORCELD_LOG};
use orcel_contracts::event::{
    AnchorRef, AuditEvent, AuditEventKind, ANCHOR_INTERVAL_EVENTS, GENESIS_PREV_DIGEST,
};
use orcel_contracts::RequestEnvelope;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

type TestResult = Result<(), String>;

fn sandbox(label: &str) -> Result<PathBuf, String> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "orcel-audit-chain-{label}-{}-{}-{}",
        std::process::id(),
        crate::chain::now_ms(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

fn draft(n: u64) -> EventDraft {
    EventDraft {
        request_id: Some(format!("r-{n}")),
        capability: Some("fs.search".to_owned()),
        operation: Some("search".to_owned()),
        ..EventDraft::new(AuditEventKind::Request, json!({"n": n}))
    }
}

fn write(path: &Path, count: u64) -> Result<ChainWriter, String> {
    let writer = ChainWriter::open(path, ORCELD_LOG).map_err(|e| e.to_string())?;
    for n in 0..count {
        writer.append(draft(n)).map_err(|e| e.to_string())?;
    }
    Ok(writer)
}

fn lines(path: &Path) -> Result<Vec<String>, String> {
    Ok(std::fs::read_to_string(path)
        .map_err(|e| e.to_string())?
        .lines()
        .map(str::to_owned)
        .collect())
}

fn events(path: &Path) -> Result<Vec<AuditEvent>, String> {
    lines(path)?
        .iter()
        .map(|line| serde_json::from_str(line).map_err(|e| e.to_string()))
        .collect()
}

fn rewrite(path: &Path, lines: &[String]) -> TestResult {
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(path, text).map_err(|e| e.to_string())
}

#[test]
fn chain_links_every_event_to_the_one_before() -> TestResult {
    let dir = sandbox("links")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 5)?;
    let events = events(&path)?;
    assert_eq!(events.len(), 6, "an opening event and five");
    assert_eq!(events[0].kind, AuditEventKind::Rotation);
    assert_eq!(events[0].prev_digest, GENESIS_PREV_DIGEST);
    assert!(!events[0].asserted_by_session);
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.seq, index as u64);
        assert_eq!(event.contract, "orcel.audit-event/1");
        assert_eq!(event.digest.len(), 64);
        if index > 0 {
            assert_eq!(event.prev_digest, events[index - 1].digest);
            assert!(event.asserted_by_session);
        }
    }
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    assert_eq!(report.events, 6);
    assert_eq!(report.file_id.as_deref(), Some(events[0].digest.as_str()));
    assert_eq!(report.head_seq, Some(5));
    // A second writer, as a later orceld, continues the same chain.
    write(&path, 2)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!((report.verdict, report.events), (Verdict::Intact, 8));
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn chain_an_edit_is_detected_and_refused() -> TestResult {
    let dir = sandbox("edit")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 4)?;
    let mut all = lines(&path)?;
    all[2] = all[2].replace("\"n\":1", "\"n\":9");
    rewrite(&path, &all)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    let broken = report.broken.ok_or("a break")?;
    assert_eq!((broken.line, broken.seq), (3, 2));
    assert!(broken.reason.contains("edited"), "{}", broken.reason);
    // A new writer refuses to append after it.
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let refused = writer.append(draft(99));
    assert!(
        matches!(refused, Err(ChainError::Broken { seq: 2, .. })),
        "{refused:?}"
    );
    assert_eq!(lines(&path)?.len(), 5, "nothing appended");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn chain_a_deleted_record_is_detected() -> TestResult {
    let dir = sandbox("delete")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 4)?;
    let mut all = lines(&path)?;
    all.remove(2);
    rewrite(&path, &all)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    let reason = report.broken.ok_or("a break")?.reason;
    assert!(reason.contains("seq 3 where 2"), "{reason}");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn chain_reordered_records_are_detected() -> TestResult {
    let dir = sandbox("reorder")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 4)?;
    let mut all = lines(&path)?;
    all.swap(2, 3);
    rewrite(&path, &all)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert_eq!(report.broken.ok_or("a break")?.seq, 2);
    // Moving the opening record is refused too.
    let mut all = lines(&path)?;
    all.swap(0, 1);
    rewrite(&path, &all)?;
    assert_eq!(
        verify_file(&path).map_err(|e| e.to_string())?.verdict,
        Verdict::Broken
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A cut inside a line is a torn tail. A cut of whole records verifies on
/// its own (the report says so), and is caught by an anchor held outside
/// the file; a running writer refuses a file that shrank under it.
#[test]
fn chain_truncation_is_reported() -> TestResult {
    let dir = sandbox("truncate")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = write(&path, 6)?;
    let all = lines(&path)?;
    let last: AuditEvent = serde_json::from_str(&all[6]).map_err(|e| e.to_string())?;
    let held = AnchorRef {
        log: ORCELD_LOG.to_owned(),
        file_id: serde_json::from_str::<AuditEvent>(&all[0])
            .map_err(|e| e.to_string())?
            .digest,
        seq: last.seq,
        digest: last.digest.clone(),
    };
    let report =
        verify_with_anchors(&path, std::slice::from_ref(&held)).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    assert_eq!(report.anchor_checks[0].result, "match");

    // Whole records cut.
    rewrite(&path, &all[..4])?;
    let alone = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(alone.verdict, Verdict::Intact);
    assert!(alone.tamper_evidence.starts_with(UNANCHORED_NOTE));
    let anchored =
        verify_with_anchors(&path, std::slice::from_ref(&held)).map_err(|e| e.to_string())?;
    assert_eq!(anchored.verdict, Verdict::Truncated);
    assert_eq!(anchored.anchor_checks[0].result, "beyond_end");
    let refused = writer.append(draft(7));
    assert!(
        matches!(&refused, Err(ChainError::Broken { reason, .. }) if reason.contains("shrank")),
        "{refused:?}"
    );

    // A cut inside a line.
    let mut text = all[..4].join("\n");
    text.push('\n');
    text.push_str(&all[4][..20]);
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    let torn = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(torn.verdict, Verdict::TornTail);
    assert_eq!((torn.events, torn.torn_tail_bytes), (4, 20));

    // A conflicting anchor.
    let conflicting = AnchorRef { seq: 2, ..held };
    rewrite(&path, &all)?;
    let report = verify_with_anchors(&path, &[conflicting]).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert_eq!(report.anchor_checks[0].result, "conflict");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A crash mid-write leaves a torn line: the next append moves it to a
/// quarantine file, cuts it, and records the cut in the chain.
#[test]
fn chain_a_torn_write_is_quarantined_and_recorded() -> TestResult {
    let dir = sandbox("torn")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let mut text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    text.push_str("{\"contract\":\"orcel.audit-event/1\",\"seq\":4,\"prev");
    std::fs::write(&path, &text).map_err(|e| e.to_string())?;
    let appended = write(&path, 0)?
        .append(draft(10))
        .map_err(|e| e.to_string())?;
    assert_eq!(appended.event.seq, 5, "after the recovery record");
    let events = events(&path)?;
    assert_eq!(events[4].kind, AuditEventKind::Rotation);
    assert_eq!(events[4].detail["action"], "quarantined_torn_tail");
    let name = events[4].detail["quarantine_file"]
        .as_str()
        .ok_or("quarantine name")?;
    let kept = std::fs::read_to_string(dir.join(name)).map_err(|e| e.to_string())?;
    assert!(kept.starts_with("{\"contract\""), "{kept}");
    assert_eq!(events[4].detail["bytes"], kept.len());
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Recovered, "{report:?}");
    assert_eq!(report.quarantined_tails, 1);
    // A torn opening record: the file starts over from a new opening.
    let fresh = dir.join("fresh-chain.jsonl");
    std::fs::write(&fresh, "{\"contr").map_err(|e| e.to_string())?;
    write(&fresh, 1)?;
    let events = self::events(&fresh)?;
    assert_eq!(events[0].detail["action"], "open");
    assert_eq!(events[1].detail["action"], "quarantined_torn_tail");
    assert_eq!(
        verify_file(&fresh).map_err(|e| e.to_string())?.verdict,
        Verdict::Recovered
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Removing only the last line end is not what a crash does; cutting the
/// record would delete it, so the writer refuses.
#[test]
fn chain_a_whole_record_without_its_line_end_is_refused() -> TestResult {
    let dir = sandbox("no-newline")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    std::fs::write(&path, text.trim_end()).map_err(|e| e.to_string())?;
    let refused = ChainWriter::open(&path, ORCELD_LOG)
        .map_err(|e| e.to_string())?
        .append(draft(3));
    assert!(
        matches!(&refused, Err(ChainError::Broken { reason, .. }) if reason.contains("line end")),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn chain_records_are_bounded() -> TestResult {
    let dir = sandbox("bounded")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let big = "x".repeat(200_000);
    let appended = writer
        .append(EventDraft {
            request_id: Some("é".repeat(10_000)),
            caller_image: Some("p".repeat(10_000)),
            ..EventDraft::new(AuditEventKind::Request, json!({"blob": big}))
        })
        .map_err(|e| e.to_string())?;
    let detail = &appended.event.detail["oversized_detail"];
    assert!(detail["bytes"]
        .as_u64()
        .is_some_and(|bytes| bytes > 200_000));
    assert_eq!(detail["sha256"].as_str().map(str::len), Some(64));
    let id = appended.event.request_id.as_deref().ok_or("request id")?;
    assert_eq!(
        id.chars().count(),
        crate::MAX_FIELD_CHARS + "…[truncated]".chars().count()
    );
    for line in lines(&path)? {
        assert!(line.len() < MAX_EVENT_BYTES, "{} bytes", line.len());
    }
    assert_eq!(
        verify_file(&path).map_err(|e| e.to_string())?.verdict,
        Verdict::Intact
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

struct HeldAnchors(std::sync::Mutex<Vec<AnchorRef>>);

/// A holder like the authority service: it holds anchors per log, refuses
/// a file that does not continue the held one, and answers what it holds.
struct StrictHolder(std::sync::Mutex<Option<AnchorRef>>);

impl Anchorer for StrictHolder {
    fn anchor(
        &self,
        anchor: &AnchorRef,
        link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        let Ok(mut held) = self.0.lock() else {
            return AnchorOutcome::Unanchored {
                reason: "poisoned".to_owned(),
            };
        };
        if let Some(current) = held.as_ref() {
            if let Some(reason) = crate::chain::held_conflict(
                current,
                &anchor.file_id,
                link,
                anchor.seq + 1,
                Some(
                    if anchor.file_id == current.file_id && anchor.seq == current.seq {
                        anchor.digest.as_str()
                    } else {
                        current.digest.as_str()
                    },
                ),
            ) {
                return AnchorOutcome::Refused { reason };
            }
        }
        *held = Some(anchor.clone());
        AnchorOutcome::Anchored {
            by: "strict holder".to_owned(),
            receipt: json!({}),
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        let anchor = self.0.lock().ok().and_then(|held| held.clone());
        Some(crate::HeldState {
            anchor,
            reset: None,
        })
    }
}

impl Anchorer for HeldAnchors {
    fn anchor(
        &self,
        anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        if let Ok(mut held) = self.0.lock() {
            held.push(anchor.clone());
        }
        AnchorOutcome::Anchored {
            by: "test holder".to_owned(),
            receipt: json!({"held": true}),
        }
    }
}

/// Without a holder every 32nd event gets a local marker that says it is
/// unanchored; with one, the marker records the holder's answer, and the
/// held anchors verify against the file.
#[test]
fn chain_anchors_every_interval_and_never_overclaims() -> TestResult {
    let dir = sandbox("anchors")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let mut due = Vec::new();
    for n in 0..ANCHOR_INTERVAL_EVENTS {
        let appended = writer.append(draft(n)).map_err(|e| e.to_string())?;
        if appended.anchor.is_some() {
            due.push(appended);
        }
    }
    assert_eq!(
        due.len(),
        1,
        "one anchor in the first {ANCHOR_INTERVAL_EVENTS} events"
    );
    assert_eq!(due[0].at.seq, ANCHOR_INTERVAL_EVENTS - 1);
    assert!(matches!(
        due[0].anchor,
        Some(Ok(AnchorOutcome::Unanchored { .. }))
    ));
    let marker = events(&path)?
        .into_iter()
        .find(|event| event.kind == AuditEventKind::Anchor)
        .ok_or("an anchor event")?;
    assert_eq!(marker.detail["status"], "unanchored");
    assert_eq!(marker.detail["note"], UNANCHORED_NOTE);
    assert_eq!(marker.detail["anchor"]["seq"], ANCHOR_INTERVAL_EVENTS - 1);
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!((report.anchors_local, report.anchors_claimed), (1, 0));
    assert!(report.tamper_evidence.starts_with(UNANCHORED_NOTE));

    let holder = Arc::new(HeldAnchors(std::sync::Mutex::new(Vec::new())));
    writer.set_anchorer(holder.clone());
    for n in 0..ANCHOR_INTERVAL_EVENTS {
        writer.append(draft(100 + n)).map_err(|e| e.to_string())?;
    }
    let held = holder.0.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].log, ORCELD_LOG);
    // Without the held copy, the anchor record is only a claim.
    let claimed = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!((claimed.anchors_claimed, claimed.anchors_verified), (1, 0));
    assert!(
        claimed.tamper_evidence.contains("claim test holder")
            && claimed.tamper_evidence.contains("unverified"),
        "{}",
        claimed.tamper_evidence
    );
    let report = verify_with_anchors(&path, &held).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    assert_eq!(report.anchors_verified, 1);
    assert_eq!(report.last_verified_anchor_seq, Some(held[0].seq));
    assert!(report
        .tamper_evidence
        .starts_with("verified against held anchors"));

    // An anchor record that names another digest breaks the chain even when
    // it is re-hashed to fit.
    let mut all = events(&path)?;
    let index = all
        .iter()
        .position(|event| event.kind == AuditEventKind::Anchor)
        .ok_or("anchor")?;
    all[index].detail["anchor"]["digest"] = Value::from("0".repeat(64));
    let mut previous = all[index - 1].digest.clone();
    for event in &mut all[index..] {
        event.prev_digest = previous;
        event.digest = crate::chain::digest_of(event)?;
        previous = event.digest.clone();
    }
    let text: Vec<String> = all
        .iter()
        .map(|event| serde_json::to_string(event).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    rewrite(&path, &text)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert!(report
        .broken
        .ok_or("a break")?
        .reason
        .contains("anchor record"));
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Threads with writers of their own and child processes append to one
/// chain at once; it stays one gapless, verifying chain.
#[test]
fn chain_concurrent_writers_across_processes_keep_one_chain() -> TestResult {
    const CHILDREN: u64 = 3;
    const THREADS: u64 = 3;
    const EACH: u64 = 40;
    let dir = sandbox("processes")?;
    let path = dir.join("audit-chain.jsonl");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let children: Vec<std::process::Child> = (0..CHILDREN)
        .map(|_| {
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "chain_tests::chain_child_writer",
                    "--test-threads=1",
                ])
                .env("ORCEL_AUDIT_CHAIN_CHILD", &path)
                .env("ORCEL_AUDIT_CHAIN_CHILD_EVENTS", EACH.to_string())
                .stdout(std::process::Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())
        })
        .collect::<Result<_, _>>()?;
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || write(&path, EACH).map(|_| ()))
        })
        .collect();
    for thread in threads {
        thread.join().map_err(|_| "a writer thread failed")??;
    }
    for mut child in children {
        let status = child.wait().map_err(|e| e.to_string())?;
        assert!(status.success(), "a child writer failed: {status}");
    }
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    let written = (CHILDREN + THREADS) * EACH;
    let requests = events(&path)?
        .iter()
        .filter(|event| event.kind == AuditEventKind::Request)
        .count() as u64;
    assert_eq!(requests, written);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The child half of the test above; does nothing in a normal run.
#[test]
fn chain_child_writer() -> TestResult {
    let Some(path) = std::env::var_os("ORCEL_AUDIT_CHAIN_CHILD") else {
        return Ok(());
    };
    let count = std::env::var("ORCEL_AUDIT_CHAIN_CHILD_EVENTS")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(1);
    write(Path::new(&path), count).map(|_| ())
}

fn request(target: &str) -> RequestEnvelope {
    RequestEnvelope {
        version: 1,
        request_id: "req-1".into(),
        client_session_id: "session-1".into(),
        workspace_id: "w".into(),
        capability: "browser.read".into(),
        operation: "open".into(),
        target: Some(target.into()),
        arguments: json!({"password": "ARGUMENT-SECRET", "query": "TOP-SECRET-VALUE"}),
    }
}

/// The logger writes the chain first with the plain record's fields; the
/// chain shows no argument, URL path, query or user info.
#[test]
fn chain_logger_records_keep_their_fields_and_no_secret() -> TestResult {
    let dir = sandbox("logger")?;
    let plain = dir.join("audit.jsonl");
    let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    assert_eq!(logger.chain().path(), dir.join("audit-chain.jsonl"));
    let target = "https://alice:PASSWORD-SECRET@example.test/private/path?token=QUERY-SECRET";
    logger
        .record(&request(target), "p1", "SUCCESS")
        .map_err(|e| e.to_string())?;
    let caller = crate::AuditCaller {
        pid: 77,
        start_generation: 5,
        generation_source: "test".into(),
        executable: Ok(r"C:\Users\alice-profile\tools\caller.exe".into()),
    };
    logger
        .record_with_caller(&request("src/lib.rs"), "p1", "DENIED", &caller)
        .map_err(|e| e.to_string())?;
    let chain_text = std::fs::read_to_string(logger.chain().path()).map_err(|e| e.to_string())?;
    for secret in [
        "ARGUMENT-SECRET",
        "TOP-SECRET-VALUE",
        "PASSWORD-SECRET",
        "QUERY-SECRET",
        "private/path",
        "alice",
    ] {
        assert!(!chain_text.contains(secret), "{secret} reached the chain");
    }
    let events = events(logger.chain().path())?;
    let success = &events[1];
    assert_eq!(success.kind, AuditEventKind::Request);
    assert_eq!(success.request_id.as_deref(), Some("req-1"));
    assert_eq!(success.capability.as_deref(), Some("browser.read"));
    assert_eq!(success.operation.as_deref(), Some("open"));
    assert_eq!(success.detail["client_session_id"], "session-1");
    assert_eq!(success.detail["workspace_id"], "w");
    assert_eq!(success.detail["policy_revision"], "p1");
    assert_eq!(success.detail["outcome"], "SUCCESS");
    assert_eq!(success.detail["phase"], "outcome");
    assert_eq!(success.detail["target"]["label"], "url");
    assert_eq!(
        success.detail["target"]["sha256"],
        crate::sha256_hex(target.as_bytes())
    );
    let denied = &events[2];
    assert_eq!(denied.kind, AuditEventKind::Decision);
    assert_eq!(denied.caller_pid, Some(77));
    assert_eq!(denied.caller_image.as_deref(), Some("caller.exe"));
    assert_eq!(denied.detail["caller"]["start_generation"], "5");
    assert_eq!(denied.detail["caller"]["executable_name"], "caller.exe");
    assert_eq!(denied.detail["target"]["label"], "path");
    assert!(!chain_text.contains("alice-profile"));
    assert!(!chain_text.contains("src/lib.rs"));
    // The plain log is unchanged in shape.
    let plain_text = std::fs::read_to_string(&plain).map_err(|e| e.to_string())?;
    assert_eq!(plain_text.lines().count(), 2);
    assert!(plain_text.contains("\"outcome\":\"SUCCESS\""));
    assert!(!plain_text.contains("ARGUMENT-SECRET"));
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A caller's start generation past canonical JSON's integer range (a
/// Windows process creation time, about 1.3e17, and the largest `u64`)
/// encodes as a decimal string: the dispatch and the outcome are appended,
/// the string gives back the exact value, and the chain verifies. The plain
/// log keeps the number.
#[test]
fn chain_a_windows_sized_caller_start_generation_encodes_and_verifies() -> TestResult {
    let dir = sandbox("caller-generation")?;
    let plain = dir.join("audit.jsonl");
    let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    let generations = [0x01dc_5a00_0000_0001_u64, u64::MAX];
    for generation in generations {
        assert!(generation > orcel_contracts::canonical::MAX_SAFE_INTEGER);
        let caller = crate::AuditCaller {
            pid: 4242,
            start_generation: generation,
            generation_source: "win32-creation-time".into(),
            executable: Ok(r"C:\Tools\caller.exe".into()),
        };
        logger
            .record_dispatch_with_caller(&request("src/lib.rs"), "p1", Some(&caller))
            .map_err(|e| e.to_string())?;
        logger
            .record_with_caller(&request("src/lib.rs"), "p1", "SUCCESS", &caller)
            .map_err(|e| e.to_string())?;
    }
    let events = events(logger.chain().path())?;
    // The opening record, then a dispatch and an outcome per generation.
    assert_eq!(events.len(), 1 + 2 * generations.len());
    for (pair, generation) in events[1..].chunks(2).zip(generations) {
        assert_eq!(pair[0].kind, AuditEventKind::Dispatch);
        assert_eq!(pair[0].detail["phase"], "before_dispatch");
        assert_eq!(pair[1].kind, AuditEventKind::Request);
        assert_eq!(pair[1].detail["outcome"], "SUCCESS");
        for event in pair {
            assert_eq!(event.caller_pid, Some(4242));
            let text = event.detail["caller"]["start_generation"]
                .as_str()
                .ok_or("the start generation is a string")?;
            assert_eq!(text.parse::<u64>().map_err(|e| e.to_string())?, generation);
            assert_eq!(text, generation.to_string());
        }
    }
    let report = verify_file(logger.chain().path()).map_err(|e| e.to_string())?;
    assert_eq!(
        (report.verdict, report.events),
        (Verdict::Intact, events.len() as u64),
        "{report:?}"
    );
    // The plain log is unchanged: the outcomes, the generation a number.
    let plain_text = std::fs::read_to_string(&plain).map_err(|e| e.to_string())?;
    let plain_records: Vec<Value> = plain_text
        .lines()
        .map(|line| serde_json::from_str(line).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    assert_eq!(plain_records.len(), generations.len());
    for (record, generation) in plain_records.iter().zip(generations) {
        assert_eq!(record["caller"]["start_generation"], generation);
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A chain written before the start generation became a string, whose
/// caller records hold it as a JSON number, still verifies, alone and with
/// records in the new form appended after it.
#[test]
fn chain_an_older_numeric_caller_start_generation_still_verifies() -> TestResult {
    let dir = sandbox("caller-generation-old")?;
    let plain = dir.join("audit.jsonl");
    let chain = crate::chain_path_for(&plain);
    {
        let writer = ChainWriter::open(&chain, ORCELD_LOG).map_err(|e| e.to_string())?;
        // The caller detail exactly as the earlier logger wrote it.
        writer
            .append(EventDraft {
                request_id: Some("old-1".into()),
                capability: Some("app_api".into()),
                operation: Some("task.stop".into()),
                caller_pid: Some(77),
                caller_image: Some("caller".into()),
                ..EventDraft::new(
                    AuditEventKind::Dispatch,
                    json!({
                        "source": ORCELD_LOG,
                        "phase": "before_dispatch",
                        "caller": {
                            "pid": 77,
                            "start_generation": 1_786_000_000_123_456_u64,
                            "generation_source": "macos-proc-pidinfo",
                            "executable_name": "caller",
                        },
                    }),
                )
            })
            .map_err(|e| e.to_string())?;
    }
    let report = verify_file(&chain).map_err(|e| e.to_string())?;
    assert_eq!((report.verdict, report.events), (Verdict::Intact, 2));

    let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    let caller = crate::AuditCaller {
        pid: 78,
        start_generation: 0x01dc_5a00_0000_0002,
        generation_source: "win32-creation-time".into(),
        executable: Err("access denied".into()),
    };
    logger
        .record_with_caller(&request("a"), "p1", "SUCCESS", &caller)
        .map_err(|e| e.to_string())?;
    let events = events(&chain)?;
    assert_eq!(events.len(), 3);
    assert!(events[1].detail["caller"]["start_generation"].is_u64());
    assert!(events[2].detail["caller"]["start_generation"].is_string());
    let report = verify_file(&chain).map_err(|e| e.to_string())?;
    assert_eq!((report.verdict, report.events), (Verdict::Intact, 3));
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A chain that does not verify makes the record fail (the plain line is
/// still written), so a caller that refuses on a failed record refuses.
#[test]
fn chain_a_broken_chain_fails_the_record() -> TestResult {
    let dir = sandbox("logger-broken")?;
    let plain = dir.join("audit.jsonl");
    let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    logger
        .record(&request("a"), "p1", "SUCCESS")
        .map_err(|e| e.to_string())?;
    let chain = logger.chain().path().to_path_buf();
    let mut all = lines(&chain)?;
    all[1] = all[1].replace("SUCCESS", "FAILURE");
    rewrite(&chain, &all)?;
    let fresh = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    let error = fresh
        .record(&request("b"), "p1", "SUCCESS")
        .err()
        .ok_or("the record should fail")?;
    assert!(error.to_string().contains("broken"), "{error}");
    assert_eq!(lines(&plain)?.len(), 2, "the plain line is still written");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The chain beside the default audit log is the registered store.
#[test]
fn chain_beside_the_default_log_is_the_registered_store() {
    use orcel_platform::stores::{AUDIT, AUDIT_CHAIN};
    let root = Path::new("root");
    assert_eq!(
        crate::chain_path_for(&AUDIT.path(root)),
        AUDIT_CHAIN.path(root)
    );
    assert_eq!(
        crate::chain_path_for(Path::new("/x/custom-audit.jsonl")),
        Path::new("/x/custom-audit-chain.jsonl")
    );
}

/// Spec 4.8 write before dispatch: the dispatch record reaches the chain
/// (and only the chain) before the outcome, and fails when the chain does.
#[test]
fn chain_dispatch_records_come_first_and_fail_with_the_chain() -> TestResult {
    let dir = sandbox("dispatch")?;
    let plain = dir.join("audit.jsonl");
    let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    logger
        .record_dispatch(&request("a"), "p1")
        .map_err(|e| e.to_string())?;
    logger
        .record(&request("a"), "p1", "SUCCESS")
        .map_err(|e| e.to_string())?;
    let events = events(logger.chain().path())?;
    assert_eq!(events[1].kind, AuditEventKind::Dispatch);
    assert_eq!(events[1].detail["phase"], "before_dispatch");
    assert!(events[1].detail["outcome"].is_null());
    assert_eq!(events[2].detail["phase"], "outcome");
    assert_eq!(lines(&plain)?.len(), 1, "the plain log keeps outcomes only");
    let chain = logger.chain().path().to_path_buf();
    let mut all = lines(&chain)?;
    all[1] = all[1].replace("before_dispatch", "after_dispatch");
    rewrite(&chain, &all)?;
    let fresh = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
    let error = fresh
        .record_dispatch(&request("b"), "p1")
        .err()
        .ok_or("the dispatch record should fail")?;
    assert!(error.to_string().contains("audit-move-aside"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Moving a broken chain aside keeps it and opens a new file linked to its
/// last verifiable record; a running writer follows the linked file; held
/// anchors of the old file check against the link; an unlinked replacement
/// is refused by writers and is a break for held anchors.
#[test]
fn chain_move_aside_links_the_new_file_and_an_unlinked_one_breaks() -> TestResult {
    let dir = sandbox("move-aside")?;
    let path = dir.join("audit-chain.jsonl");
    let running = write(&path, 5)?;
    let old = events(&path)?;
    let old_id = old[0].digest.clone();
    let held_old_head = AnchorRef {
        log: ORCELD_LOG.to_owned(),
        file_id: old_id.clone(),
        seq: 3,
        digest: old[3].digest.clone(),
    };
    let held_old_early = AnchorRef {
        seq: 1,
        digest: old[1].digest.clone(),
        ..held_old_head.clone()
    };
    // Break record 4, then move the file aside.
    let mut all = lines(&path)?;
    all[4] = all[4].replace("\"n\":3", "\"n\":8");
    rewrite(&path, &all)?;
    assert!(matches!(
        write(&path, 0)?.append(draft(50)),
        Err(ChainError::Broken { seq: 4, .. })
    ));
    let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    assert!(dir.join(&moved.moved_to).is_file(), "the old file is kept");
    assert!(moved.moved_to.contains(".quarantine-moved-"));
    let link = moved.link.clone().ok_or("a link")?;
    assert_eq!(
        link,
        ChainLink {
            previous_file_id: old_id.clone(),
            previous_head_seq: 3,
            previous_head_digest: old[3].digest.clone(),
        }
    );
    let fresh = events(&path)?;
    assert_eq!(
        fresh[0].prev_digest, old[3].digest,
        "continues the old head"
    );
    assert_eq!(fresh[0].detail["previous_file_id"], old_id.as_str());
    assert!(fresh[0].detail["moved_aside"]["stopped"]
        .as_str()
        .is_some_and(|stopped| stopped.contains("broken at seq 4")));
    // The writer that verified records past the new file's head (seq 4 and
    // 5) refuses to follow it; a new writer continues the linked file.
    assert!(matches!(
        running.append(draft(51)),
        Err(ChainError::Broken { .. })
    ));
    let appended = write(&path, 0)?
        .append(draft(51))
        .map_err(|e| e.to_string())?;
    assert_eq!(appended.at.file_id, moved.file_id);
    assert_eq!(appended.event.seq, 1);
    let report = verify_with_anchors(&path, &[held_old_head.clone(), held_old_early.clone()])
        .map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    assert_eq!(report.previous_file_id.as_deref(), Some(old_id.as_str()));
    // Both held anchors of the old file are checked in the moved-aside file
    // itself, which ends at the head the new file claims.
    assert_eq!(report.anchor_checks[0].result, "match");
    assert_eq!(report.anchor_checks[1].result, "match");
    assert_eq!(report.predecessors.len(), 1);
    assert_eq!(report.predecessors[0].file, moved.moved_to);
    assert!(report.tamper_evidence.contains("follows"));
    // An earlier record of the old file that does not match is caught.
    let wrong_early = AnchorRef {
        digest: "0".repeat(64),
        ..held_old_early.clone()
    };
    let report = verify_with_anchors(&path, &[wrong_early]).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert_eq!(report.anchor_checks[0].result, "conflict");
    // A held anchor past the linked head: the old file was cut first.
    let past = AnchorRef {
        seq: 4,
        ..held_old_head.clone()
    };
    let report = verify_with_anchors(&path, &[past]).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Truncated);
    assert_eq!(report.anchor_checks[0].result, "beyond_end");
    // The moved-aside file must exist and end at the claimed head.
    let aside = dir.join(&moved.moved_to);
    let kept = std::fs::read_to_string(&aside).map_err(|e| e.to_string())?;
    let kept_lines: Vec<String> = kept.lines().map(str::to_owned).collect();
    rewrite(&aside, &kept_lines[..3])?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken, "{report:?}");
    assert!(report
        .broken
        .as_ref()
        .is_some_and(|broken| broken.reason.contains("does not end at the head")));
    std::fs::remove_file(&aside).map_err(|e| e.to_string())?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken, "{report:?}");
    std::fs::write(&aside, kept).map_err(|e| e.to_string())?;
    assert_eq!(
        verify_file(&path).map_err(|e| e.to_string())?.verdict,
        Verdict::Intact
    );

    // An unlinked replacement (the file deleted and a new one opened).
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    write(&path, 1)?;
    let replaced = events(&path)?;
    assert_eq!(replaced[0].detail["previous_file_id"], "none");
    let refused = running.append(draft(52));
    assert!(
        matches!(&refused, Err(ChainError::Broken { reason, .. }) if reason.contains("does not link")),
        "{refused:?}"
    );
    let held_new = AnchorRef {
        file_id: moved.file_id.clone(),
        seq: 1,
        digest: appended.event.digest.clone(),
        ..held_old_head
    };
    let report = verify_with_anchors(&path, &[held_new]).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert_eq!(report.anchor_checks[0].result, "unlinked_file");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Review: a chain deleted and opened fresh still fails when a holder holds
/// anchors. A writer reading the new file from the start refuses to append
/// (fail closed), and the verifier with the held anchor reports Broken.
#[test]
fn chain_a_deleted_chain_is_refused_when_anchors_are_held() -> TestResult {
    let dir = sandbox("deleted-held")?;
    let path = dir.join("audit-chain.jsonl");
    let holder = Arc::new(StrictHolder(std::sync::Mutex::new(None)));
    let first = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    first.set_anchorer(holder.clone());
    for n in 0..ANCHOR_INTERVAL_EVENTS {
        first.append(draft(n)).map_err(|e| e.to_string())?;
    }
    let held = holder
        .held(ORCELD_LOG)
        .and_then(|state| state.anchor)
        .ok_or("an anchor is held")?;
    // A restart on the intact file appends.
    let again = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    again.set_anchorer(holder.clone());
    again.append(draft(100)).map_err(|e| e.to_string())?;
    // The file deleted; a restart opens a fresh one and refuses.
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    let restarted = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    restarted.set_anchorer(holder.clone());
    let refused = restarted.append(draft(101));
    assert!(
        matches!(&refused, Err(ChainError::Broken { reason, .. }) if reason.contains("does not continue")),
        "{refused:?}"
    );
    let report = verify_with_anchors(&path, &[held]).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    assert_eq!(report.anchor_checks[0].result, "unlinked_file");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Review: a holder's link refusal is recorded as `link_refused`, every
/// later record is refused, and the verifier marks the chain Broken.
#[test]
fn chain_a_link_refusal_fails_closed() -> TestResult {
    let dir = sandbox("link-refused")?;
    let path = dir.join("audit-chain.jsonl");
    let holder = Arc::new(StrictHolder(std::sync::Mutex::new(Some(AnchorRef {
        log: ORCELD_LOG.to_owned(),
        file_id: "f".repeat(64),
        seq: 31,
        digest: "d".repeat(64),
    }))));
    // A writer that never asked the holder at start (as before it was set).
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    writer.append(draft(0)).map_err(|e| e.to_string())?;
    writer.set_anchorer(holder);
    let mut outcome = None;
    for n in 1..ANCHOR_INTERVAL_EVENTS {
        let appended = writer.append(draft(n)).map_err(|e| e.to_string())?;
        if appended.anchor.is_some() {
            outcome = appended.anchor;
            break;
        }
    }
    assert!(
        matches!(outcome, Some(Ok(AnchorOutcome::Refused { .. }))),
        "{outcome:?}"
    );
    let marker = events(&path)?
        .into_iter()
        .find(|event| event.kind == AuditEventKind::Anchor)
        .ok_or("an anchor record")?;
    assert_eq!(marker.detail["status"], "link_refused");
    assert!(matches!(
        writer.append(draft(99)),
        Err(ChainError::Broken { .. })
    ));
    // Another writer reading the file refuses too.
    let other = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    assert!(matches!(
        other.append(draft(98)),
        Err(ChainError::Broken { .. })
    ));
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Review: a writer follows a linked replacement only when the link keeps
/// every record it verified.
#[test]
fn chain_a_linked_file_that_drops_verified_records_is_refused() -> TestResult {
    let dir = sandbox("link-head")?;
    let path = dir.join("audit-chain.jsonl");
    let running = write(&path, 6)?;
    let all = lines(&path)?;
    // Keep only the first records, then move aside: the new file links to
    // seq 3 while the running writer verified up to seq 6.
    rewrite(&path, &all[..4])?;
    move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let refused = running.append(draft(60));
    assert!(
        matches!(&refused, Err(ChainError::Broken { reason, .. }) if reason.contains("records were dropped")),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Review: control, separator and bidi characters in client fields never
/// reach the chain as such.
#[test]
fn chain_client_fields_lose_control_and_bidi_characters() -> TestResult {
    let dir = sandbox("fields")?;
    let logger = AuditLogger::new(dir.join("audit.jsonl")).map_err(|e| e.to_string())?;
    let mut sneaky = request("x");
    sneaky.request_id = "id\u{85}\u{2028}\u{202E}gpj.exe".into();
    sneaky.workspace_id = "w\u{7}\u{2066}".into();
    sneaky.capability = "fs.read\u{1b}[2J".into();
    logger
        .record(&sneaky, "p1", "SUCCESS")
        .map_err(|e| e.to_string())?;
    let events = events(logger.chain().path())?;
    let event = &events[1];
    for text in [
        event.request_id.clone().unwrap_or_default(),
        event.capability.clone().unwrap_or_default(),
        event.detail["workspace_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    ] {
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{202E}' | '\u{2066}')),
            "{text:?}"
        );
    }
    assert_eq!(
        event.request_id.as_deref(),
        Some("id\u{FFFD}\u{FFFD}\u{FFFD}gpj.exe")
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// An owner anchor reset: the current file is kept aside, a new first file
/// opens naming the reset, writers continue it, and the verifier reports it
/// as `reset_by_owner` rather than intact.
#[test]
fn chain_an_owner_reset_opens_a_visible_first_file() -> TestResult {
    let dir = sandbox("reset")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
    let opened =
        crate::open_after_reset(&path, ORCELD_LOG, reset.clone()).map_err(|e| e.to_string())?;
    let moved = opened.moved_to.clone().ok_or("the old file is kept")?;
    assert!(dir.join(&moved).is_file());
    assert!(moved.contains(".quarantine-reset-"));
    let events = events(&path)?;
    assert_eq!(events[0].digest, opened.file_id);
    assert_eq!(events[0].detail["previous_file_id"], "none");
    assert_eq!(events[0].detail["anchor_reset"], reset);
    write(&path, 2)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::ResetByOwner, "{report:?}");
    assert_eq!(report.reset_by_owner, Some(reset));
    assert!(report.tamper_evidence.contains("owner anchor reset"));
    // Without an existing file the reset just opens one.
    let fresh = dir.join("fresh-chain.jsonl");
    let opened = crate::open_after_reset(&fresh, ORCELD_LOG, json!({"event_digest": "d"}))
        .map_err(|e| e.to_string())?;
    assert_eq!(opened.moved_to, None);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The files kept beside the chain in `dir`, by name.
fn kept_files(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        let name = name.to_string_lossy().into_owned();
        if name.contains(".quarantine-") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// What each operation that keeps the chain aside is called with and returns.
type MoveAside = fn(&Path) -> Result<(String, String), ChainError>;

/// `move_aside` and `open_after_reset`: the kept name and the new file's id.
const MOVERS: [(&str, MoveAside); 2] = [
    ("moved", |path| {
        move_aside(path, ORCELD_LOG).map(|moved| (moved.moved_to, moved.file_id))
    }),
    ("reset", |path| {
        let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
        crate::open_after_reset(path, ORCELD_LOG, reset)
            .map(|opened| (opened.moved_to.unwrap_or_default(), opened.file_id))
    }),
];

fn aside(what: &str, ms: u64, token: &str) -> String {
    format!(
        "audit-chain.jsonl.quarantine-{what}{ms}-{}-{token}",
        std::process::id()
    )
}

/// Two files moved aside in one millisecond and process, the second first
/// trying the very name of the first: both are kept whole, under different
/// names, and the files opened after them have different ids.
#[test]
fn chain_a_colliding_aside_name_never_replaces_kept_evidence() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("aside-collision")?;
        let path = dir.join("audit-chain.jsonl");
        let same = Collisions::at(1_700_000_000_000);
        write(&path, 2)?;
        let first_bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        same.tokens(&["same"]);
        let (first, first_id) = run(&path).map_err(|e| e.to_string())?;
        let second_bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        same.tokens(&["same", "fresh"]);
        let (second, second_id) = run(&path).map_err(|e| e.to_string())?;
        assert_eq!(same.tokens_left(), 0, "{what}: the taken name was tried");
        let prefix = format!("{what}-");
        assert_eq!(first, aside(&prefix, 1_700_000_000_000, "same"));
        assert_eq!(second, aside(&prefix, 1_700_000_000_000, "fresh"));
        assert_eq!(
            std::fs::read(dir.join(&first)).map_err(|e| e.to_string())?,
            first_bytes,
            "{what}: the first kept file survives"
        );
        assert_eq!(
            std::fs::read(dir.join(&second)).map_err(|e| e.to_string())?,
            second_bytes
        );
        assert_eq!(kept_files(&dir)?.len(), 2);
        assert_ne!(first_id, second_id, "{what}");
        let opening = events(&path)?.remove(0);
        assert_eq!(opening.digest, second_id);
        assert_eq!(opening.detail["moved_aside"]["file"], second.as_str());
        let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
        let expected = match what {
            "reset" => Verdict::ResetByOwner,
            _ => Verdict::Intact,
        };
        assert_eq!(verdict, expected, "{what}");
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// Without forced tokens, names taken in one millisecond differ by
/// themselves.
#[test]
fn chain_aside_names_in_one_millisecond_differ() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("aside-names")?;
        let path = dir.join("audit-chain.jsonl");
        let _same = Collisions::at(1_700_000_000_000);
        write(&path, 1)?;
        let mut names = std::collections::BTreeSet::new();
        for _ in 0..8 {
            names.insert(run(&path).map_err(|e| e.to_string())?.0);
        }
        assert_eq!(names.len(), 8, "{what}: {names:?}");
        assert_eq!(kept_files(&dir)?, names.into_iter().collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// When every name tried is taken the operation fails, and the chain and
/// every kept file are as they were.
#[test]
fn chain_aside_fails_closed_when_every_name_is_taken() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("aside-taken")?;
        let path = dir.join("audit-chain.jsonl");
        let same = Collisions::at(1_700_000_000_000);
        write(&path, 2)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let taken = aside(&format!("{what}-"), 1_700_000_000_000, "same");
        std::fs::write(dir.join(&taken), b"kept").map_err(|e| e.to_string())?;
        // One more than may be tried, so an unbounded loop would go past them.
        same.tokens(&vec!["same"; ASIDE_ATTEMPTS + 1]);
        let error = run(&path).err().ok_or("every name is taken")?;
        assert!(
            matches!(&error, ChainError::Io(reason) if reason.contains("names tried are taken")),
            "{what}: {error}"
        );
        assert_eq!(same.tokens_left(), 1, "{what}: {ASIDE_ATTEMPTS} tried");
        assert_eq!(
            std::fs::read(dir.join(&taken)).map_err(|e| e.to_string())?,
            b"kept"
        );
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        assert_eq!(kept_files(&dir)?, vec![taken]);
        // The chain still works, and the next try succeeds.
        same.tokens(&[]);
        write(&path, 1)?;
        run(&path).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A symbolic link at the aside name, dangling or not, is neither replaced
/// nor followed.
#[cfg(unix)]
#[test]
fn chain_aside_never_replaces_or_follows_a_symlink() -> TestResult {
    for (what, run) in MOVERS {
        for exists in [true, false] {
            let dir = sandbox("aside-link")?;
            let path = dir.join("audit-chain.jsonl");
            let same = Collisions::at(1_700_000_000_000);
            write(&path, 2)?;
            let before = std::fs::read(&path).map_err(|e| e.to_string())?;
            let victim = dir.join("victim");
            if exists {
                std::fs::write(&victim, b"keep").map_err(|e| e.to_string())?;
            }
            let link = dir.join(aside(&format!("{what}-"), 1_700_000_000_000, "same"));
            std::os::unix::fs::symlink(&victim, &link).map_err(|e| e.to_string())?;
            same.tokens(&["same", "fresh"]);
            let (kept, _) = run(&path).map_err(|e| e.to_string())?;
            assert_eq!(
                kept,
                aside(&format!("{what}-"), 1_700_000_000_000, "fresh"),
                "{what}"
            );
            assert_eq!(
                std::fs::read(dir.join(&kept)).map_err(|e| e.to_string())?,
                before
            );
            assert_eq!(
                std::fs::read_link(&link).map_err(|e| e.to_string())?,
                victim
            );
            assert_eq!(victim.exists(), exists);
            if exists {
                assert_eq!(std::fs::read(&victim).map_err(|e| e.to_string())?, b"keep");
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// A torn tail whose first name is taken is kept under another; when every
/// name is taken nothing is cut and nothing appended.
#[test]
fn chain_a_torn_tail_is_kept_under_a_name_nothing_has() -> TestResult {
    let dir = sandbox("aside-tail")?;
    let path = dir.join("audit-chain.jsonl");
    let same = Collisions::at(1_700_000_000_000);
    write(&path, 2)?;
    let mut torn = std::fs::read(&path).map_err(|e| e.to_string())?;
    torn.extend_from_slice(b"{\"torn");
    std::fs::write(&path, &torn).map_err(|e| e.to_string())?;
    let taken = dir.join(aside("", 1_700_000_000_000, "same"));
    std::fs::write(&taken, b"kept").map_err(|e| e.to_string())?;
    same.tokens(&vec!["same"; ASIDE_ATTEMPTS + 1]);
    assert!(write(&path, 1).is_err());
    assert_eq!(same.tokens_left(), 1);
    assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, torn);
    same.tokens(&["same", "fresh"]);
    write(&path, 1)?;
    assert_eq!(std::fs::read(&taken).map_err(|e| e.to_string())?, b"kept");
    let kept = aside("", 1_700_000_000_000, "fresh");
    assert_eq!(
        std::fs::read(dir.join(&kept)).map_err(|e| e.to_string())?,
        b"{\"torn"
    );
    assert_eq!(events(&path)?[3].detail["quarantine_file"], kept.as_str());
    let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
    assert_eq!(verdict, Verdict::Recovered);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Files opened in the same millisecond, with everything else the same, have
/// different ids: no log's first file, and no file opened after one reset, is
/// taken for another.
#[test]
fn chain_files_opened_in_one_millisecond_have_different_ids() -> TestResult {
    let dir = sandbox("opening-ids")?;
    let _same = Collisions::at(1_700_000_000_000);
    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
    let mut ids = std::collections::BTreeSet::new();
    let mut openings = Vec::new();
    for n in 0..4 {
        let path = dir.join(format!("first-{n}.jsonl"));
        write(&path, 1)?;
        openings.push(events(&path)?.remove(0));
        let path = dir.join(format!("reset-{n}.jsonl"));
        crate::open_after_reset(&path, ORCELD_LOG, reset.clone()).map_err(|e| e.to_string())?;
        openings.push(events(&path)?.remove(0));
    }
    for opening in &openings {
        ids.insert(opening.digest.clone());
        assert!(opening.detail["nonce"]
            .as_str()
            .is_some_and(|nonce| nonce.len() == 32));
    }
    assert_eq!(ids.len(), openings.len());
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// An opening record as orceld wrote it before opening records had a nonce
/// (made by the code at commit ad5d6d7f).
const OPENING_WITHOUT_NONCE: &str = concat!(
    r#"{"contract":"orcel.audit-event/1","seq":0,"prev_digest":""#,
    "0000000000000000000000000000000000000000000000000000000000000000",
    r#"","at_ms":1795456832364,"kind":"rotation","request_id":null,"job_id":null,"#,
    r#""principal_id":null,"capability":null,"operation":null,"authority":null,"state":null,"#,
    r#""asserted_by_session":false,"caller_pid":null,"caller_image":null,"detail":{"#,
    r#""action":"open","anchor_interval_events":32,"anchor_reset":null,"#,
    r#""contract":"orcel.audit-event/1","log":"orceld","moved_aside":null,"#,
    r#""previous_file_id":"none","previous_head_digest":null,"previous_head_seq":null},"#,
    r#""digest":"f88152a5bafb6b0d05ae50f737bd93c0c81f26440602a773b100c3f665269bff"}"#,
    "
"
);

/// A chain written before opening records had a nonce: it verifies, is
/// continued and is moved aside as before.
#[test]
fn chain_a_file_opened_without_a_nonce_verifies_and_is_continued() -> TestResult {
    let dir = sandbox("no-nonce")?;
    let path = dir.join("audit-chain.jsonl");
    std::fs::write(&path, OPENING_WITHOUT_NONCE).map_err(|e| e.to_string())?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    let old_id = report.file_id.ok_or("a file id")?;
    assert!(events(&path)?[0].detail.get("nonce").is_none());
    write(&path, 2)?;
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!((report.verdict, report.events), (Verdict::Intact, 3));
    assert_eq!(report.file_id.as_deref(), Some(old_id.as_str()));
    let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    assert_eq!(moved.link.ok_or("a link")?.previous_file_id, old_id);
    let report = verify_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Intact, "{report:?}");
    assert_eq!(report.predecessors.len(), 1);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A holder in its reset state: it holds no anchor but the reset record the
/// next first file must name.
struct ResetHolder(String);

impl Anchorer for ResetHolder {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        reset: Option<&str>,
    ) -> AnchorOutcome {
        if reset == Some(self.0.as_str()) {
            AnchorOutcome::Anchored {
                by: "reset holder".to_owned(),
                receipt: json!({}),
            }
        } else {
            AnchorOutcome::Refused {
                reason: "not the reset file".to_owned(),
            }
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        Some(crate::HeldState {
            anchor: None,
            reset: Some(self.0.clone()),
        })
    }
}

/// Review: after the owner's Yes, only the file that reset opened is
/// continued. A dropped-in unlinked file (or one naming another reset) is
/// refused by writers and Broken for the verifier given the holder's reset.
#[test]
fn chain_after_a_reset_only_the_reset_file_is_accepted() -> TestResult {
    let dir = sandbox("after-reset")?;
    let digest = "e".repeat(64);
    // The file the reset opened: writers continue it and pass the digest
    // to the holder.
    let path = dir.join("audit-chain.jsonl");
    crate::open_after_reset(&path, ORCELD_LOG, json!({"event_digest": digest}))
        .map_err(|e| e.to_string())?;
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    writer.set_anchorer(Arc::new(ResetHolder(digest.clone())));
    let mut outcome = None;
    for n in 0..ANCHOR_INTERVAL_EVENTS {
        let appended = writer.append(draft(n)).map_err(|e| e.to_string())?;
        if appended.anchor.is_some() {
            outcome = appended.anchor;
        }
    }
    assert!(
        matches!(outcome, Some(Ok(AnchorOutcome::Anchored { .. }))),
        "{outcome:?}"
    );
    // The opening record was anchored before anything else was appended.
    let written = events(&path)?;
    assert_eq!(written[1].kind, AuditEventKind::Anchor);
    assert_eq!(written[1].detail["anchor"]["seq"], 0);
    assert_eq!(written[1].detail["status"], "anchored");
    let report = crate::verify_with_holder(&path, &[], Some(&digest)).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::ResetByOwner, "{report:?}");
    // A dropped-in unlinked file.
    let dropped = dir.join("dropped-chain.jsonl");
    write(&dropped, 1)?;
    let refused = ChainWriter::open(&dropped, ORCELD_LOG).map_err(|e| e.to_string())?;
    refused.set_anchorer(Arc::new(ResetHolder(digest.clone())));
    let attempt = refused.append(draft(1));
    assert!(
        matches!(&attempt, Err(ChainError::Broken { reason, .. }) if reason.contains("does not start from that reset")),
        "{attempt:?}"
    );
    let report =
        crate::verify_with_holder(&dropped, &[], Some(&digest)).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    // A file naming another reset.
    let other = dir.join("other-chain.jsonl");
    crate::open_after_reset(&other, ORCELD_LOG, json!({"event_digest": "f".repeat(64)}))
        .map_err(|e| e.to_string())?;
    let report =
        crate::verify_with_holder(&other, &[], Some(&digest)).map_err(|e| e.to_string())?;
    assert_eq!(report.verdict, Verdict::Broken);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A holder in its reset state that cannot be reached right now.
struct UnreachableResetHolder(String);

impl Anchorer for UnreachableResetHolder {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        AnchorOutcome::Unanchored {
            reason: "unreachable".to_owned(),
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        Some(crate::HeldState {
            anchor: None,
            reset: Some(self.0.clone()),
        })
    }
}

/// Re-review: the file a reset opened gets its opening anchored before any
/// other record; while the holder cannot hold it, nothing is appended.
#[test]
fn chain_the_reset_files_opening_is_anchored_before_anything_else() -> TestResult {
    let dir = sandbox("reset-opening")?;
    let digest = "e".repeat(64);
    let path = dir.join("audit-chain.jsonl");
    crate::open_after_reset(&path, ORCELD_LOG, json!({"event_digest": digest}))
        .map_err(|e| e.to_string())?;
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    writer.set_anchorer(Arc::new(UnreachableResetHolder(digest.clone())));
    assert!(matches!(writer.append(draft(1)), Err(ChainError::Io(_))));
    assert_eq!(events(&path)?.len(), 1, "only the opening record");
    writer.set_anchorer(Arc::new(ResetHolder(digest)));
    writer.append(draft(2)).map_err(|e| e.to_string())?;
    let written = events(&path)?;
    assert_eq!(written[1].detail["anchor"]["seq"], 0);
    assert_eq!(written[2].kind, AuditEventKind::Request);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A holder in its reset state that takes far longer than a writer waits.
struct SlowResetHolder(String);

impl Anchorer for SlowResetHolder {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        std::thread::sleep(std::time::Duration::from_secs(12));
        AnchorOutcome::Unanchored {
            reason: "slow".to_owned(),
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        Some(crate::HeldState {
            anchor: None,
            reset: Some(self.0.clone()),
        })
    }
}

/// Final review: the holder is asked for the reset file's opening without
/// the file lock held and for a bounded time, so a hung holder stalls
/// neither another writer nor this one beyond the wait.
#[test]
fn chain_a_slow_holder_never_holds_the_lock_or_stalls_the_writer() -> TestResult {
    let dir = sandbox("slow-holder")?;
    let path = dir.join("audit-chain.jsonl");
    crate::open_after_reset(&path, ORCELD_LOG, json!({"event_digest": "e".repeat(64)}))
        .map_err(|e| e.to_string())?;
    let slow_path = path.clone();
    let started = std::time::Instant::now();
    let slow = std::thread::spawn(move || -> Result<bool, String> {
        let writer = ChainWriter::open(&slow_path, ORCELD_LOG).map_err(|e| e.to_string())?;
        writer.set_anchorer(Arc::new(SlowResetHolder("e".repeat(64))));
        Ok(matches!(writer.append(draft(1)), Err(ChainError::Io(_))))
    });
    std::thread::sleep(std::time::Duration::from_millis(500));
    // Another writer (no holder) appends while the slow one waits.
    let other_started = std::time::Instant::now();
    write(&path, 1)?;
    assert!(
        other_started.elapsed() < std::time::Duration::from_secs(2),
        "the lock was held during the holder call: {:?}",
        other_started.elapsed()
    );
    let refused = slow.join().map_err(|_| "the slow writer panicked")??;
    assert!(refused, "no answer in time refuses the append");
    let waited = started.elapsed();
    assert!(
        waited < crate::chain::OPENING_ANCHOR_WAIT + std::time::Duration::from_secs(3),
        "the writer waited {waited:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Every chain error is told apart in a message that holds it, and nothing
/// else is taken for one, the word "audit" included.
#[test]
fn a_chain_error_is_read_back_from_a_message() {
    let broken = ChainError::Broken {
        seq: 3,
        reason: "digest".into(),
    };
    for (error, kind) in [
        (broken, ChainErrorText::Broken),
        (ChainError::Busy, ChainErrorText::Other),
        (ChainError::Io("denied".into()), ChainErrorText::Other),
        (ChainError::Encode("big".into()), ChainErrorText::Other),
    ] {
        let message = format!("orceld INTERNAL_ERROR: audit write failed: {error}");
        assert_eq!(chain_error_in(&message), Some(kind), "{message}");
    }
    for other in [
        "",
        "orceld POLICY_DENIED: no",
        "audit write failed: the disk is full",
        "initialize audit log: denied",
        "C:\\audit chain\\project is not a workspace",
    ] {
        assert_eq!(chain_error_in(other), None, "{other}");
    }
}

/// Answers `held` as told, and never anchors.
#[derive(Default)]
struct Holding(std::sync::Mutex<Option<crate::HeldState>>);

impl Holding {
    fn now(&self, held: Option<crate::HeldState>) {
        *self.0.lock().expect("held") = held;
    }
}

impl Anchorer for Holding {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        AnchorOutcome::Unanchored {
            reason: "the holder is busy".to_owned(),
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        self.0.lock().expect("held").clone()
    }
}

/// A holder whose anchor at seq 1 of `file_id` is another record's.
fn conflicting(file_id: &str) -> Option<crate::HeldState> {
    Some(crate::HeldState {
        anchor: Some(AnchorRef {
            log: ORCELD_LOG.to_owned(),
            file_id: file_id.to_owned(),
            seq: 1,
            digest: "0".repeat(64),
        }),
        reset: None,
    })
}

/// A holder in the reset state.
fn resetting(digest: &str) -> Option<crate::HeldState> {
    Some(crate::HeldState {
        anchor: None,
        reset: Some(digest.to_owned()),
    })
}

fn held_by(
    path: &Path,
    held: Option<crate::HeldState>,
) -> Result<(ChainWriter, Arc<Holding>), String> {
    let writer = ChainWriter::open(path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let holder = Arc::new(Holding::default());
    holder.now(held);
    writer.set_anchorer(Arc::clone(&holder) as Arc<dyn Anchorer>);
    Ok((writer, holder))
}

/// Ends the file in a torn line whose first copy cannot be kept: the first
/// sync reads every record and then fails.
fn tear_and_block_the_tail(path: &Path, forced: &Collisions) -> TestResult {
    let mut bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    bytes.extend_from_slice(b"{\"torn");
    std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    let taken = path.with_file_name(aside("", 1_700_000_000_000, "same"));
    std::fs::write(taken, b"kept").map_err(|e| e.to_string())?;
    forced.tokens(&vec!["same"; ASIDE_ATTEMPTS]);
    Ok(())
}

/// Adds a line that is no record to the file.
fn add_garbage(path: &Path) -> TestResult {
    let mut now = lines(path)?;
    now.push("garbage".to_owned());
    rewrite(path, &now)
}

/// `writer` refuses every append with an error that says `why`, and leaves
/// the file as it is.
fn refuses(writer: &ChainWriter, path: &Path, why: &str) -> TestResult {
    let before = std::fs::read(path).ok();
    for n in 0..3 {
        let attempt = writer.append(draft(n));
        if !matches!(&attempt, Err(error) if error.to_string().contains(why)) {
            return Err(format!("try {n}, {why}: {attempt:?}"));
        }
        assert_eq!(std::fs::read(path).ok(), before, "try {n}, {why}");
    }
    Ok(())
}

fn reset_file(path: &Path, digest: &str) -> Result<String, String> {
    crate::open_after_reset(path, ORCELD_LOG, json!({"event_digest": digest}))
        .map(|opened| opened.file_id)
        .map_err(|e| e.to_string())
}

/// A first sync that read the records and then failed has not checked the
/// file against the held anchor: the next append still does.
#[test]
fn chain_a_failed_first_sync_does_not_skip_the_held_anchor() -> TestResult {
    let dir = sandbox("held-recheck")?;
    let path = dir.join("audit-chain.jsonl");
    let forced = Collisions::at(1_700_000_000_000);
    write(&path, 3)?;
    let (writer, _) = held_by(&path, conflicting(&events(&path)?[0].digest))?;
    tear_and_block_the_tail(&path, &forced)?;
    assert!(matches!(writer.append(draft(50)), Err(ChainError::Io(_))));
    assert_eq!(forced.tokens_left(), 0, "the sync failed at the torn tail");
    for n in 51..53 {
        let error = writer.append(draft(n)).err().ok_or("a held conflict")?;
        assert!(
            matches!(&error, ChainError::Broken { reason, .. } if reason.contains("anchor holder")),
            "{error}"
        );
    }
    let kinds: Vec<_> = events(&path)?.into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds.len(), 5, "an opening, three, the recorded cut");
    assert_eq!(kinds[4], AuditEventKind::Rotation);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Nor does it skip the rule that a reset file's opening record is anchored
/// before anything else is appended.
#[test]
fn chain_a_failed_first_sync_does_not_skip_the_opening_anchor() -> TestResult {
    let dir = sandbox("opening-recheck")?;
    let path = dir.join("audit-chain.jsonl");
    let forced = Collisions::at(1_700_000_000_000);
    let digest = "e".repeat(64);
    reset_file(&path, &digest)?;
    let (writer, _) = held_by(&path, resetting(&digest))?;
    tear_and_block_the_tail(&path, &forced)?;
    assert!(writer.append(draft(50)).is_err());
    assert_eq!(forced.tokens_left(), 0, "the sync failed at the torn tail");
    refuses_after_cut(&writer, &path)?;
    assert_eq!(events(&path)?.len(), 2, "the opening and the recorded cut");
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

fn refuses_after_cut(writer: &ChainWriter, path: &Path) -> TestResult {
    let error = writer.append(draft(51)).err().ok_or("not anchored yet")?;
    assert!(
        error.to_string().contains("must be anchored first"),
        "{error}"
    );
    refuses(writer, path, "must be anchored first")
}

/// However many syncs fail, and at whichever record, and also when an opening
/// was anchored in the part that a failed sync read.
#[test]
fn chain_the_held_check_stays_owed_until_it_is_made() -> TestResult {
    let dir = sandbox("held-owed")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 5)?;
    let whole = lines(&path)?;
    let (writer, holder) = held_by(&path, conflicting(&events(&path)?[0].digest))?;
    for broken in [3, 4] {
        let mut now = whole.clone();
        now[broken] = "garbage".to_owned();
        rewrite(&path, &now)?;
        refuses(&writer, &path, "not an audit event")?;
    }
    rewrite(&path, &whole)?;
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    // The right record, which only a failed sync read, passes the check.
    let (writer, holder_2) = held_by(&path, None)?;
    let mut held = conflicting(&events(&path)?[0].digest);
    if let Some(anchor) = held.as_mut().and_then(|held| held.anchor.as_mut()) {
        anchor.digest.clone_from(&events(&path)?[1].digest);
    }
    holder_2.now(held);
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    rewrite(&path, &whole)?;
    writer.append(draft(9)).map_err(|e| e.to_string())?;
    // And is not made again.
    holder_2.now(conflicting(&events(&path)?[0].digest));
    writer.append(draft(10)).map_err(|e| e.to_string())?;
    drop(holder);
    let _ = std::fs::remove_dir_all(dir);

    let dir = sandbox("opening-owed")?;
    let path = dir.join("audit-chain.jsonl");
    let digest = "e".repeat(64);
    reset_file(&path, &digest)?;
    let first = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    first.set_anchorer(Arc::new(ResetHolder(digest.clone())));
    first.append(draft(1)).map_err(|e| e.to_string())?;
    let whole = lines(&path)?;
    let (writer, _) = held_by(&path, resetting(&digest))?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    rewrite(&path, &whole)?;
    writer.append(draft(2)).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A holder that answered is not done without, whatever happens before the
/// check is made; one that never answered is.
#[test]
fn chain_a_holder_that_answered_is_waited_for() -> TestResult {
    for how in ["again", "lost view", "followed"] {
        let dir = sandbox("held-waits")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let whole = lines(&path)?;
        let file_id = events(&path)?[0].digest.clone();
        let (writer, holder) = held_by(&path, conflicting(&file_id))?;
        add_garbage(&path)?;
        refuses(&writer, &path, "not an audit event")?;
        holder.now(None);
        match how {
            "followed" => {
                move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
            }
            _ => rewrite(&path, &whole)?,
        }
        if how == "lost view" {
            writer.lose_view();
        }
        refuses(&writer, &path, "answered before")?;
        holder.now(conflicting(&file_id));
        if how != "followed" {
            refuses(&writer, &path, "not the one the anchor holder holds")?;
        } else {
            // It links past the held record, which is all the holder can say.
            writer.append(draft(9)).map_err(|e| e.to_string())?;
        }
        // One that never answered: as without a holder.
        let (silent, _) = held_by(&path, None)?;
        add_garbage(&path)?;
        let now = lines(&path)?;
        refuses(&silent, &path, "not an audit event")?;
        rewrite(&path, &now[..now.len() - 1])?;
        silent.append(draft(9)).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// The check is made of the records the writer read, not of others put in
/// their place.
#[test]
fn chain_the_held_check_is_of_the_records_that_were_read() -> TestResult {
    let dir = sandbox("held-rewritten")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let whole = lines(&path)?;
    let (writer, _) = held_by(&path, Some(crate::HeldState::default()))?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    rewrite(&path, &whole[..1])?;
    let other = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    for n in 4..7 {
        other.append(draft(n)).map_err(|e| e.to_string())?;
    }
    let length = |lines: &[String]| lines.iter().map(String::len).sum::<usize>();
    assert_eq!(length(&lines(&path)?), length(&whole));
    refuses(&writer, &path, "not the ones this writer read")?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A failed sync forgets no record it read: they are neither cut nor
/// rewritten unseen.
#[test]
fn chain_records_a_failed_sync_read_are_not_cut_or_rewritten() -> TestResult {
    let dir = sandbox("read-cut")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = write(&path, 3)?;
    let verified = lines(&path)?;
    write(&path, 2)?;
    let read = lines(&path)?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    rewrite(&path, &verified)?;
    refuses(&writer, &path, "records were cut")?;
    write(&path, 4)?;
    refuses(&writer, &path, "broken at seq 6")?;
    rewrite(&path, &read)?;
    let appended = writer.append(draft(9)).map_err(|e| e.to_string())?;
    assert_eq!(appended.event.seq, 6);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Nor the linked file it followed: the file before it is not put back, also
/// when that is the reset file the holder holds. Moving the linked file
/// aside is followed.
#[test]
fn chain_a_file_a_failed_sync_followed_is_not_undone() -> TestResult {
    for reset in [false, true] {
        let dir = sandbox("followed-undone")?;
        let path = dir.join("audit-chain.jsonl");
        let digest = "e".repeat(64);
        if reset {
            reset_file(&path, &digest)?;
        }
        write(&path, 2)?;
        let first = lines(&path)?;
        let file_id = events(&path)?[0].digest.clone();
        let mut held = conflicting(&file_id);
        if let Some(anchor) = held.as_mut().and_then(|held| held.anchor.as_mut()) {
            anchor.seq = 0;
            anchor.digest.clone_from(&file_id);
        }
        let (writer, _) = held_by(&path, held.filter(|_| reset))?;
        writer.append(draft(1)).map_err(|e| e.to_string())?;
        let first_grown = lines(&path)?;
        move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        write(&path, 2)?;
        add_garbage(&path)?;
        let linked = lines(&path)?;
        refuses(&writer, &path, "not an audit event")?;
        for put_back in [&first, &first_grown] {
            rewrite(&path, put_back)?;
            refuses(&writer, &path, "does not link to it")?;
        }
        rewrite(&path, &linked)?;
        refuses(&writer, &path, "not an audit event")?;
        let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        if !reset {
            let appended = writer.append(draft(9)).map_err(|e| e.to_string())?;
            assert_eq!(appended.at.file_id, moved.file_id);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// Nor the reset file: another one that names the same reset record is not
/// taken for it.
#[test]
fn chain_a_reset_file_a_failed_sync_read_is_not_replaced() -> TestResult {
    let dir = sandbox("reset-forged")?;
    let path = dir.join("audit-chain.jsonl");
    let digest = "e".repeat(64);
    reset_file(&path, &digest)?;
    let (writer, _) = held_by(&path, resetting(&digest))?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    let forged = dir.join("forged.jsonl");
    reset_file(&forged, &digest)?;
    rewrite(&path, &lines(&forged)?)?;
    refuses(&writer, &path, "does not link to it")?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A writer that starts over keeps a refusal, and that an opening is not
/// anchored, for the same file, until the holder answers.
#[test]
fn chain_starting_over_keeps_what_the_holder_said() -> TestResult {
    let dir = sandbox("carried")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let whole = lines(&path)?;
    let (writer, holder) = held_by(&path, conflicting(&events(&path)?[0].digest))?;
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    holder.now(None);
    for _ in 0..2 {
        writer.lose_view();
        refuses(&writer, &path, "not the one the anchor holder holds")?;
        // Also when nothing of the file could be read in between.
        rewrite(&path, &["garbage".to_owned()])?;
        writer.lose_view();
        assert!(writer.append(draft(1)).is_err());
        writer.lose_view();
        rewrite(&path, &whole)?;
    }
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    holder.now(Some(crate::HeldState::default()));
    writer.append(draft(1)).map_err(|e| e.to_string())?;
    // Another file is not the one that was refused.
    holder.now(conflicting(&events(&path)?[0].digest));
    writer.lose_view();
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    holder.now(None);
    writer.lose_view();
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    writer.append(draft(1)).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(dir);

    let dir = sandbox("carried-opening")?;
    let path = dir.join("audit-chain.jsonl");
    let digest = "e".repeat(64);
    reset_file(&path, &digest)?;
    let (writer, holder) = held_by(&path, resetting(&digest))?;
    refuses(&writer, &path, "must be anchored first")?;
    holder.now(None);
    for _ in 0..2 {
        writer.lose_view();
        refuses(&writer, &path, "must be anchored first")?;
    }
    // Another writer had it anchored.
    let whole = lines(&path)?;
    let other = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    other.set_anchorer(Arc::new(ResetHolder(digest)));
    other.append(draft(1)).map_err(|e| e.to_string())?;
    writer.lose_view();
    writer.append(draft(2)).map_err(|e| e.to_string())?;
    // Another file has no opening to wait for, also when a failed sync read
    // part of it first.
    for fails in [false, true] {
        rewrite(&path, &whole)?;
        let (writer, holder) = held_by(&path, resetting(&"e".repeat(64)))?;
        refuses(&writer, &path, "must be anchored first")?;
        holder.now(None);
        writer.lose_view();
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        if fails {
            write(&path, 1)?;
            let other = lines(&path)?;
            add_garbage(&path)?;
            refuses(&writer, &path, "not an audit event")?;
            rewrite(&path, &other)?;
            writer.lose_view();
        }
        writer.append(draft(1)).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The new files prepared beside the chain in `dir`.
fn staged_files(dir: &Path) -> Result<usize, String> {
    let mut count = 0;
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        count += usize::from(name.to_string_lossy().contains(".recovering-"));
    }
    Ok(count)
}

/// Replacing a file that fails (a full disk, say) at any step before the
/// swap leaves everything as it was.
#[test]
fn chain_a_failed_replacement_changes_nothing() -> TestResult {
    for (what, run) in MOVERS {
        for step in ["kept", "staged"] {
            let dir = sandbox("replace-failed")?;
            let path = dir.join("audit-chain.jsonl");
            write(&path, 3)?;
            let before = std::fs::read(&path).map_err(|e| e.to_string())?;
            let fault = Fault::at(step, false);
            assert!(matches!(run(&path), Err(ChainError::Io(_))), "{what}");
            assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
            assert_eq!(kept_files(&dir)?, Vec::<String>::new(), "{what} {step}");
            assert_eq!(staged_files(&dir)?, 0, "{what} {step}");
            drop(fault);
            let (kept, _) = run(&path).map_err(|e| e.to_string())?;
            assert_eq!(
                std::fs::read(dir.join(kept)).map_err(|e| e.to_string())?,
                before
            );
            assert_eq!(staged_files(&dir)?, 0);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// A crash at any step before the swap leaves the old file at the chain's
/// path: a writer goes on with it, or still refuses it if it was broken,
/// instead of opening an unlinked first file, and a second run succeeds.
#[test]
fn chain_a_crash_while_replacing_never_leaves_no_chain() -> TestResult {
    for (what, run) in MOVERS {
        for step in ["kept", "staged"] {
            for broken in [false, true] {
                let case = format!("{what} {step} {broken}");
                let dir = sandbox("replace-crash")?;
                let path = dir.join("audit-chain.jsonl");
                write(&path, 3)?;
                let mut all = lines(&path)?;
                if broken {
                    all[2] = all[2].replace("\"n\":1", "\"n\":8");
                    rewrite(&path, &all)?;
                }
                let fault = Fault::at(step, true);
                let crashed = std::panic::catch_unwind(|| run(&path));
                assert!(crashed.is_err(), "{case}");
                drop(fault);
                assert_eq!(lines(&path)?, all, "{case}: the old file is in place");
                assert_eq!(write(&path, 1).is_err(), broken, "{case}");
                let now = lines(&path)?;
                assert_eq!(now[0], all[0], "{case}: the same file");
                let (kept, file_id) = run(&path).map_err(|e| e.to_string())?;
                assert_eq!(lines(&dir.join(&kept))?, now, "{case}: all of it is kept");
                let opening = events(&path)?.remove(0);
                assert_eq!(opening.digest, file_id);
                assert_eq!(opening.detail["moved_aside"]["file"], kept.as_str());
                let linked = opening.detail["previous_file_id"] != "none";
                assert_eq!(linked, what == "moved", "{case}");
                write(&path, 1)?;
                let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
                let expected = match what {
                    "reset" => Verdict::ResetByOwner,
                    _ => Verdict::Intact,
                };
                assert_eq!(verdict, expected, "{case}");
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    Ok(())
}

/// With no old file, a reset's new one appears whole or not at all.
#[test]
fn chain_a_reset_without_an_old_file_opens_one_whole_or_not_at_all() -> TestResult {
    let dir = sandbox("reset-fresh")?;
    let path = dir.join("audit-chain.jsonl");
    let reset = || {
        crate::open_after_reset(&path, ORCELD_LOG, json!({"event_digest": "d".repeat(64)}))
            .map_err(|e| e.to_string())
    };
    let fault = Fault::at("staged", false);
    assert!(reset().is_err());
    assert!(!path.exists());
    assert_eq!(staged_files(&dir)?, 0);
    drop(fault);
    let fault = Fault::at("staged", true);
    assert!(std::panic::catch_unwind(reset).is_err());
    assert!(!path.exists());
    drop(fault);
    let opened = reset()?;
    assert_eq!(opened.moved_to, None);
    assert_eq!(events(&path)?.remove(0).digest, opened.file_id);
    assert_eq!(kept_files(&dir)?, Vec::<String>::new());
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A file that appears where a reset found none is not replaced.
#[test]
fn chain_a_reset_without_an_old_file_replaces_none() -> TestResult {
    let dir = sandbox("reset-appeared")?;
    let path = dir.join("audit-chain.jsonl");
    let appears = path.clone();
    let fault = Fault::run("staged", move || std::fs::write(&appears, b"appeared"));
    let reset = json!({"event_digest": "d".repeat(64)});
    assert!(crate::open_after_reset(&path, ORCELD_LOG, reset).is_err());
    drop(fault);
    let now = std::fs::read(&path).map_err(|e| e.to_string())?;
    assert_eq!(now, b"appeared");
    assert_eq!(staged_files(&dir)?, 0);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The directory is synced after the swap, and an error there is reported
/// as what it is: the new file is in place.
#[test]
fn chain_the_swap_is_synced_once_it_is_done() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("swap-synced")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let fault = Fault::at("swapped", false);
        let error = run(&path).err().ok_or("a failed sync")?.to_string();
        drop(fault);
        assert!(
            error.contains("put in place, but not synced"),
            "{what}: {error}"
        );
        assert_eq!(staged_files(&dir)?, 0);
        let kept = kept_files(&dir)?;
        assert_eq!(kept.len(), 1);
        assert_eq!(
            std::fs::read(dir.join(&kept[0])).map_err(|e| e.to_string())?,
            before
        );
        assert_eq!(events(&path)?[0].detail["moved_aside"]["file"], kept[0]);
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A read-only file is refused with the reason and the remedy, and nothing
/// is moved or left behind.
#[cfg(windows)]
#[test]
fn chain_a_read_only_file_is_refused_with_its_remedy() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("replace-read-only")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let writable = std::fs::metadata(&path)
            .map_err(|e| e.to_string())?
            .permissions();
        let mut permissions = writable.clone();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).map_err(|e| e.to_string())?;
        let error = run(&path).err().ok_or("read-only")?.to_string();
        assert!(error.contains("read-only attribute"), "{what}: {error}");
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        assert_eq!(kept_files(&dir)?, Vec::<String>::new());
        assert_eq!(staged_files(&dir)?, 0);
        std::fs::set_permissions(&path, writable).map_err(|e| e.to_string())?;
        run(&path).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A junction at the chain's path is there, and refused, also when it leads
/// nowhere (one is made without the privilege a symbolic link takes).
#[cfg(windows)]
#[test]
fn chain_a_junction_is_not_replaced_or_taken_for_a_missing_file() -> TestResult {
    for (what, run) in MOVERS {
        for exists in [true, false] {
            let dir = sandbox("replace-junction")?;
            let path = dir.join("audit-chain.jsonl");
            let target = dir.join("elsewhere");
            if exists {
                std::fs::create_dir(&target).map_err(|e| e.to_string())?;
            }
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .args([&path, &target])
                .stdout(std::process::Stdio::null())
                .status()
                .map_err(|e| e.to_string())?;
            assert!(made.success());
            let error = run(&path).err().ok_or("a junction")?.to_string();
            assert!(error.contains("not a regular file"), "{what}: {error}");
            assert!(std::fs::symlink_metadata(&path).is_ok());
            assert_eq!(target.exists(), exists);
            assert_eq!(staged_files(&dir)?, 0);
            let _ = std::fs::remove_dir(&path);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// A reader of the old file does not stop it being replaced, and reads on.
#[test]
fn chain_a_reader_of_the_old_file_does_not_stop_its_replacement() -> TestResult {
    use std::io::Read as _;
    for (what, run) in MOVERS {
        let dir = sandbox("replace-read")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let mut reader = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        run(&path).map_err(|error| format!("{what}: {error}"))?;
        let mut read = Vec::new();
        reader.read_to_end(&mut read).map_err(|e| e.to_string())?;
        assert_eq!(read, before);
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// Only a missing file is no chain file. Anything else at the path that is
/// not a regular file is refused and left as it is.
#[test]
fn chain_only_a_regular_file_is_replaced() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("replace-folder")?;
        let path = dir.join("audit-chain.jsonl");
        std::fs::create_dir(&path).map_err(|e| e.to_string())?;
        let error = run(&path).err().ok_or("a directory is refused")?;
        assert!(
            error.to_string().contains("not a regular file"),
            "{what}: {error}"
        );
        assert!(path.is_dir());
        #[cfg(unix)]
        for exists in [true, false] {
            let dir = sandbox("replace-link")?;
            let path = dir.join("audit-chain.jsonl");
            let target = dir.join("elsewhere.jsonl");
            if exists {
                write(&target, 2)?;
            }
            let before = std::fs::read(&target).ok();
            std::os::unix::fs::symlink(&target, &path).map_err(|e| e.to_string())?;
            let error = run(&path).err().ok_or("a link is refused")?;
            assert!(
                error.to_string().contains("not a regular file"),
                "{what} {exists}: {error}"
            );
            assert_eq!(
                std::fs::read_link(&path).map_err(|e| e.to_string())?,
                target
            );
            assert_eq!(std::fs::read(&target).ok(), before);
            assert_eq!(kept_files(&dir)?, Vec::<String>::new());
            assert_eq!(staged_files(&dir)?, 0);
            let _ = std::fs::remove_dir_all(dir);
        }
        assert_eq!(kept_files(&dir)?, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// The directory itself is synced: one that cannot be opened for that is
/// found out, after the swap.
#[cfg(unix)]
#[test]
fn chain_a_directory_that_cannot_be_synced_is_reported() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = sandbox("swap-unsynced")?;
    let path = dir.join("audit-chain.jsonl");
    let at = dir.clone();
    let mode = move |mode| std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode));
    let close = mode.clone();
    let fault = Fault::run("staged", move || close(0o300));
    let opened =
        crate::open_after_reset(&path, ORCELD_LOG, json!({"event_digest": "d".repeat(64)}));
    drop(fault);
    let readable = std::fs::File::open(&dir).is_ok();
    mode(0o700).map_err(|e| e.to_string())?;
    // The superuser opens it all the same.
    if !readable {
        let error = opened.err().ok_or("a failed sync")?.to_string();
        assert!(error.contains("put in place, but not synced"), "{error}");
        assert_eq!(events(&path)?.len(), 1);
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Another file that takes the chain's path while it is being replaced is
/// not replaced, and the one that was there stays kept.
#[test]
fn chain_a_file_that_took_the_path_is_not_replaced() -> TestResult {
    for (what, run) in MOVERS {
        for step in ["kept", "staged"] {
            let dir = sandbox("path-taken")?;
            let path = dir.join("audit-chain.jsonl");
            write(&path, 3)?;
            let before = std::fs::read(&path).map_err(|e| e.to_string())?;
            let (at, away) = (path.clone(), dir.join("away"));
            let fault = Fault::run(step, move || {
                std::fs::rename(&at, &away)?;
                std::fs::write(&at, b"another")
            });
            let error = run(&path).err().ok_or("another file")?.to_string();
            drop(fault);
            assert!(error.contains("took the file's place"), "{what}: {error}");
            let now = std::fs::read(&path).map_err(|e| e.to_string())?;
            assert_eq!(now, b"another");
            let kept = kept_files(&dir)?;
            assert_eq!(kept.len(), 1, "{what} {step}");
            let kept = std::fs::read(dir.join(&kept[0])).map_err(|e| e.to_string())?;
            assert_eq!(kept, before);
            assert_eq!(staged_files(&dir)?, 0);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// A chain is not replaced through a junction on its path, which may lead
/// elsewhere the next moment.
#[cfg(windows)]
#[test]
fn chain_a_path_through_a_junction_is_refused() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("junction-path")?;
        let real = dir.join("real");
        std::fs::create_dir(&real).map_err(|e| e.to_string())?;
        write(&real.join("audit-chain.jsonl"), 2)?;
        let before = lines(&real.join("audit-chain.jsonl"))?;
        let link = dir.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &real])
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        assert!(made.success());
        let error = run(&link.join("audit-chain.jsonl"))
            .err()
            .ok_or("a junction")?;
        assert!(error.to_string().contains("a link"), "{what}: {error}");
        assert_eq!(lines(&real.join("audit-chain.jsonl"))?, before);
        assert_eq!(kept_files(&real)?, Vec::<String>::new());
        assert_eq!(staged_files(&real)?, 0);
        run(&real.join("audit-chain.jsonl")).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A folder at the chain's path, and the same for a link at its lock's.
fn unreplaceable(dir: &Path) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let made = |what: &str| {
        let at = dir.join(what);
        std::fs::create_dir(&at).map_err(|e| e.to_string())?;
        Ok::<_, String>(at.join("audit-chain.jsonl"))
    };
    let mut paths = Vec::new();
    let folder = made("folder")?;
    std::fs::create_dir(&folder).map_err(|e| e.to_string())?;
    paths.push(("a folder", folder));
    let linked = made("lock")?;
    write(&linked, 2)?;
    let lock = linked.with_file_name("audit-chain.jsonl.lock");
    std::fs::remove_file(&lock).map_err(|e| e.to_string())?;
    link(&dir.join("nowhere"), &lock)?;
    paths.push(("a link at the lock", linked));
    let at = made("link")?;
    link(&dir.join("nowhere"), &at)?;
    paths.push(("a link", at));
    #[cfg(windows)]
    {
        let real = made("real")?;
        write(&real, 2)?;
        let through = dir.join("through");
        link(&dir.join("real"), &through)?;
        paths.push(("a junction on the path", through.join("audit-chain.jsonl")));
        let read_only = made("read-only")?;
        write(&read_only, 2)?;
        let mut permissions = std::fs::metadata(&read_only)
            .map_err(|e| e.to_string())?
            .permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&read_only, permissions).map_err(|e| e.to_string())?;
        paths.push(("a read-only file", read_only));
        let stream = made("stream")?.with_file_name("audit-chain.jsonl:stream");
        paths.push(("a stream", stream));
    }
    Ok(paths)
}

/// A link (a junction on Windows, where everyone may make one) at `at`.
fn link(target: &Path, at: &Path) -> TestResult {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, at).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([at, target])
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        assert!(made.success());
    }
    Ok(())
}

/// Every file below `dir`, with its bytes.
fn all_files(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let found = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if found.is_dir() {
            files.extend(all_files(&path)?);
        } else if found.is_file() && path.extension().is_none_or(|it| it != "lock") {
            files.push((
                path.clone(),
                std::fs::read(&path).map_err(|e| e.to_string())?,
            ));
        }
    }
    files.sort();
    Ok(files)
}

/// What replacing a chain refuses, a reset made ready refuses, and neither
/// changes anything.
#[test]
fn chain_what_cannot_be_replaced_is_found_out_before() -> TestResult {
    let dir = sandbox("unreplaceable")?;
    let paths = unreplaceable(&dir)?;
    let before = all_files(&dir)?;
    for (what, path) in &paths {
        let check = crate::prepare_reset(path, ORCELD_LOG).map(drop);
        assert!(check.is_err(), "{what}");
        for (mover, run) in MOVERS {
            assert!(run(path).is_err(), "{what}, {mover}");
        }
        assert_eq!(all_files(&dir)?, before, "{what}");
        assert!(!dir.join("nowhere").exists(), "{what}");
    }
    #[cfg(windows)]
    for (what, path) in paths.iter().filter(|(what, _)| what.contains("read-only")) {
        let mut permissions = std::fs::metadata(path)
            .map_err(|e| e.to_string())?
            .permissions();
        permissions.set_readonly(what.is_empty());
        std::fs::set_permissions(path, permissions).map_err(|e| e.to_string())?;
    }
    // A reset made ready and dropped leaves what can be replaced as it is;
    // so is nothing.
    let path = dir.join("audit-chain.jsonl");
    assert_eq!(crate::prepare_reset(&path, ORCELD_LOG).map(drop), Ok(()));
    assert!(!path.exists());
    write(&path, 2)?;
    let whole = std::fs::read(&path).map_err(|e| e.to_string())?;
    assert_eq!(crate::prepare_reset(&path, ORCELD_LOG).map(drop), Ok(()));
    assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, whole);
    assert_eq!(kept_files(&dir)?, Vec::<String>::new());
    assert_eq!(staged_files(&dir)?, 0);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A writer does not lock what a link at its lock's path leads to.
#[test]
fn chain_a_link_at_the_locks_path_is_refused() -> TestResult {
    let dir = sandbox("lock-link")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = write(&path, 2)?;
    let whole = lines(&path)?;
    let lock = dir.join("audit-chain.jsonl.lock");
    std::fs::remove_file(&lock).map_err(|e| e.to_string())?;
    let target = dir.join("elsewhere");
    link(&target, &lock)?;
    let attempt = writer.append(draft(1));
    assert!(matches!(attempt, Err(ChainError::Io(_))), "{attempt:?}");
    assert!(!target.exists());
    assert_eq!(lines(&path)?, whole);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A linked file that continues from the same seq, but from another record
/// there, is refused, by a writer that verified the record and by one whose
/// holder holds it.
#[test]
fn chain_a_link_to_another_record_at_the_same_seq_is_refused() -> TestResult {
    let dir = sandbox("same-seq")?;
    let path = dir.join("audit-chain.jsonl");
    let verified = write(&path, 3)?;
    let whole = events(&path)?;
    let held = AnchorRef {
        log: ORCELD_LOG.to_owned(),
        file_id: whole[0].digest.clone(),
        seq: 3,
        digest: whole[3].digest.clone(),
    };
    let mut now = lines(&path)?;
    now.truncate(3);
    rewrite(&path, &now)?;
    let other = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    other.append(draft(7)).map_err(|e| e.to_string())?;
    let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let link = moved.link.ok_or("a link")?;
    assert_eq!(
        (link.previous_head_seq, link.previous_file_id),
        (3, held.file_id.clone())
    );
    assert_ne!(link.previous_head_digest, held.digest);
    refuses(&verified, &path, "records were dropped")?;
    let (writer, _) = held_by(
        &path,
        Some(crate::HeldState {
            anchor: Some(held),
            reset: None,
        }),
    )?;
    refuses(&writer, &path, "other than, the anchored record")?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Without a conflict after all, nothing is kept of what was refused; nor of
/// an opening to wait for, when the holder holds an anchor and no reset.
#[test]
fn chain_the_holders_answer_ends_what_was_kept() -> TestResult {
    let dir = sandbox("carried-ends")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let (writer, holder) = held_by(&path, conflicting(&events(&path)?[0].digest))?;
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    writer.lose_view();
    holder.now(None);
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    holder.now(Some(crate::HeldState::default()));
    writer.append(draft(1)).map_err(|e| e.to_string())?;
    writer.lose_view();
    holder.now(None);
    writer.append(draft(2)).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(dir);

    let dir = sandbox("opening-ends")?;
    let path = dir.join("audit-chain.jsonl");
    let digest = "e".repeat(64);
    let file_id = reset_file(&path, &digest)?;
    let (writer, holder) = held_by(&path, resetting(&digest))?;
    refuses(&writer, &path, "must be anchored first")?;
    writer.lose_view();
    holder.now(Some(crate::HeldState {
        anchor: Some(AnchorRef {
            log: ORCELD_LOG.to_owned(),
            digest: file_id.clone(),
            file_id,
            seq: 0,
        }),
        reset: None,
    }));
    writer.append(draft(1)).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Answers as told, and counts how often it is asked. While it hangs, an
/// answer comes only once the hang ends; while it is slow, a long time passes
/// on the asking thread's clock first.
#[derive(Default)]
struct Hanging {
    held: std::sync::Mutex<Option<crate::HeldState>>,
    hangs: std::sync::Mutex<bool>,
    over: std::sync::Condvar,
    slow: std::sync::atomic::AtomicBool,
    asked: AtomicU64,
    asked_by: std::sync::Mutex<Option<std::thread::ThreadId>>,
}

impl Hanging {
    fn set(&self, held: Option<crate::HeldState>, hangs: bool) {
        *self.held.lock().expect("held") = held;
        *self.hangs.lock().expect("hangs") = hangs;
        self.over.notify_all();
    }

    fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }

    /// Waits until it was asked `times` times: an ask may still be on its way
    /// when its time is up.
    fn is_asked(&self, times: u64) -> bool {
        wait_until(|| self.asked() >= times) && self.asked() == times
    }

    /// Ends the hang, so that the late answer is `held` and `then` what it
    /// answers when it is asked again.
    fn late(
        &self,
        writer: &ChainWriter,
        held: Option<crate::HeldState>,
        then: Option<crate::HeldState>,
    ) -> TestResult {
        self.set(held, false);
        if !wait_until(|| !writer.asking()) {
            return Err("the late answer did not come".to_owned());
        }
        self.set(then, false);
        Ok(())
    }

    /// Whether the writer itself asked last: it waits without a bound.
    fn asked_by_this_thread(&self) -> bool {
        *self.asked_by.lock().expect("asked by") == Some(std::thread::current().id())
    }
}

impl Anchorer for Hanging {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        AnchorOutcome::Unanchored {
            reason: "the holder is busy".to_owned(),
        }
    }

    fn held(&self, _log: &str) -> Option<crate::HeldState> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        *self.asked_by.lock().expect("asked by") = Some(std::thread::current().id());
        if self.slow.load(Ordering::SeqCst) {
            forced::pass(2 * forced::PATIENT);
        }
        let mut hangs = self.hangs.lock().expect("hangs");
        while *hangs {
            hangs = self.over.wait(hangs).expect("hangs");
        }
        self.held.lock().expect("held").clone()
    }
}

/// Whether `done` is in a minute; without a fixed wait.
fn wait_until(done: impl Fn() -> bool) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !done() {
        if std::time::Instant::now() > end {
            return false;
        }
        std::thread::yield_now();
    }
    true
}

fn hanging(path: &Path) -> Result<(ChainWriter, Arc<Hanging>), String> {
    let writer = ChainWriter::open(path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let holder = Arc::new(Hanging::default());
    writer.set_anchorer(Arc::clone(&holder) as Arc<dyn Anchorer>);
    Ok((writer, holder))
}

/// The bounds that let other writers have the lock.
#[test]
fn chain_a_holder_asked_again_is_waited_for_less_than_the_lock() {
    assert!(crate::chain::HELD_WAIT * 3 <= std::time::Duration::from_secs(10));
    assert!(crate::chain::HELD_BACK_OFF >= crate::chain::HELD_WAIT * 3);
}

/// A holder that answered and then hangs is waited for shortly, and then not
/// asked for a while: every append is refused, none is made unchecked, and
/// another writer has the lock.
#[test]
fn chain_a_hung_holder_is_waited_for_shortly_and_not_asked_again_at_once() -> TestResult {
    let second = std::time::Duration::from_secs(1);
    for how in ["again", "lost view", "followed"] {
        let dir = sandbox("held-hangs")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let whole = lines(&path)?;
        let (writer, holder) = hanging(&path)?;
        let file_id = events(&path)?[0].digest.clone();
        holder.set(conflicting(&file_id), false);
        add_garbage(&path)?;
        refuses(&writer, &path, "not an audit event")?;
        assert_eq!(holder.asked(), 3, "each time the check is owed");
        if how == "followed" {
            move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        } else {
            rewrite(&path, &whole)?;
        }
        if how == "lost view" {
            writer.lose_view();
        }
        holder.set(None, true);
        let impatient = forced::Impatient::new();
        let started = std::time::Instant::now();
        refuses(&writer, &path, "start the authority service")?;
        assert!(started.elapsed() < forced::PATIENT / 2, "it waits shortly");
        assert!(holder.is_asked(4), "{how}: once, and then not again");
        // Also starting over does not ask sooner.
        writer.lose_view();
        refuses(&writer, &path, "restart orceld")?;
        assert_eq!(holder.asked(), 4, "{how}");
        // Nor does it ask again while the earlier ask goes on.
        forced::pass(crate::chain::HELD_BACK_OFF);
        refuses(&writer, &path, "asked again soon")?;
        assert_eq!(holder.asked(), 4, "{how}");
        drop(impatient);
        // An answer that came late is not taken for one of now.
        holder.late(
            &writer,
            Some(crate::HeldState::default()),
            conflicting(&file_id),
        )?;
        writer.lose_view();
        forced::pass(second);
        if how == "followed" {
            writer.append(draft(9)).map_err(|e| e.to_string())?;
        } else {
            refuses(&writer, &path, "not the one the anchor holder holds")?;
        }
        assert_eq!(holder.asked(), 5, "{how}");
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// One that never answered and then hangs is not gone without either, not
/// even when it gives no answer after that; each back-off begins anew. The
/// first time it is asked, however long it takes, no answer is no holder, as
/// it always was.
#[test]
fn chain_a_holder_that_hangs_when_asked_again_is_no_missing_holder() -> TestResult {
    let dir = sandbox("held-never")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let whole = lines(&path)?;
    let (writer, holder) = hanging(&path)?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    assert_eq!(holder.asked(), 3, "a quick no answer costs nothing");
    rewrite(&path, &whole)?;
    for asked in [4, 5] {
        holder.set(None, true);
        let impatient = forced::Impatient::new();
        refuses(&writer, &path, "start the authority service")?;
        assert!(holder.is_asked(asked));
        drop(impatient);
        holder.late(&writer, None, None)?;
        refuses(&writer, &path, "asked again soon")?;
        forced::pass(crate::chain::HELD_BACK_OFF);
    }
    refuses(&writer, &path, "took too long to, and does not now")?;
    assert_eq!(holder.asked(), 8, "a quick no answer has no back-off");
    holder.set(Some(crate::HeldState::default()), false);
    writer.append(draft(9)).map_err(|e| e.to_string())?;
    assert_eq!(holder.asked(), 9);
    assert!(!holder.asked_by_this_thread());
    // The check is made: the next one is asked for without a bound again,
    // and at once also after a slow one.
    holder.set(None, false);
    holder.slow.store(true, Ordering::SeqCst);
    for asked in [10, 11] {
        writer.lose_view();
        writer.append(draft(asked)).map_err(|e| e.to_string())?;
        assert_eq!(holder.asked(), asked);
        assert!(holder.asked_by_this_thread());
    }
    // A slow one is not asked again at once by syncs that fail.
    let whole = lines(&path)?;
    let (writer, holder) = hanging(&path)?;
    holder.slow.store(true, Ordering::SeqCst);
    add_garbage(&path)?;
    let attempt = writer.append(draft(1));
    assert!(attempt.is_err());
    rewrite(&path, &whole)?;
    forced::pass(crate::chain::HELD_BACK_OFF);
    holder.slow.store(false, Ordering::SeqCst);
    writer.append(draft(11)).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// What a holder that was not given the time to answer, or not asked, would
/// have answered is not known: that it gives no answer later does not let an
/// append go unchecked. Nothing was read before in any of these.
#[test]
fn chain_an_answer_that_was_not_waited_for_is_not_gone_without() -> TestResult {
    for reset in [false, true] {
        for late in [false, true] {
            let dir = sandbox("held-missed")?;
            let path = dir.join("audit-chain.jsonl");
            write(&path, 3)?;
            let whole = lines(&path)?;
            let held = || match reset {
                true => resetting(&"e".repeat(64)),
                false => conflicting(&"f".repeat(64)),
            };
            let why = match reset {
                true => "does not start from that reset",
                false => "does not continue the file",
            };
            let (writer, holder) = hanging(&path)?;
            // Asked once, without an answer: promptly, or after a long time.
            holder.slow.store(!late, Ordering::SeqCst);
            rewrite(&path, &["garbage".to_owned()])?;
            assert!(writer.append(draft(1)).is_err());
            assert_eq!(holder.asked(), 1);
            holder.slow.store(false, Ordering::SeqCst);
            rewrite(&path, &whole)?;
            if late {
                holder.set(None, true);
                let _impatient = forced::Impatient::new();
                let error = writer.append(draft(1)).err().ok_or("no answer")?;
                assert!(error.to_string().contains("did not answer"), "{error}");
                assert!(holder.is_asked(2));
                holder.late(&writer, held(), None)?;
            } else {
                // It would answer now, and is not asked.
                holder.set(held(), false);
                refuses(&writer, &path, "asked again soon")?;
                assert_eq!(holder.asked(), 1);
                holder.set(None, false);
            }
            forced::pass(crate::chain::HELD_BACK_OFF);
            refuses(&writer, &path, "start the authority service")?;
            writer.lose_view();
            refuses(&writer, &path, "start the authority service")?;
            holder.set(held(), false);
            refuses(&writer, &path, why)?;
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// A holder that panics is not one that took too long.
#[test]
fn chain_a_panicking_holder_is_reported_as_what_it_is() -> TestResult {
    struct Panics(AtomicU64);
    impl Anchorer for Panics {
        fn anchor(
            &self,
            _anchor: &AnchorRef,
            _link: Option<&ChainLink>,
            _reset: Option<&str>,
        ) -> AnchorOutcome {
            std::panic::panic_any("holder")
        }

        fn held(&self, _log: &str) -> Option<crate::HeldState> {
            match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => None,
                1 => std::panic::panic_any("holder"),
                _ => resetting(&"e".repeat(64)),
            }
        }
    }
    let dir = sandbox("held-panics")?;
    let path = dir.join("audit-chain.jsonl");
    reset_file(&path, &"e".repeat(64))?;
    let whole = lines(&path)?;
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    writer.set_anchorer(Arc::new(Panics(AtomicU64::new(0))));
    add_garbage(&path)?;
    assert!(writer.append(draft(1)).is_err());
    rewrite(&path, &whole)?;
    let error = writer.append(draft(1)).err().ok_or("no answer")?;
    assert!(error.to_string().contains("panicked"), "{error}");
    // So it is when it panics asked to hold an opening.
    let error = writer.append(draft(1)).err().ok_or("not anchored")?;
    assert!(error.to_string().contains("panicked"), "{error}");
    assert_eq!(lines(&path)?, whole);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The holder's refusal of a due anchor stops the chain also when it could
/// not be recorded: the file cannot be read to its end, or not written.
#[test]
fn chain_a_refusal_that_cannot_be_recorded_stops_the_chain() -> TestResult {
    struct Spoils(PathBuf, bool);
    impl Anchorer for Spoils {
        fn anchor(
            &self,
            _anchor: &AnchorRef,
            _link: Option<&ChainLink>,
            _reset: Option<&str>,
        ) -> AnchorOutcome {
            if self.1 {
                read_only(&self.0, true).expect("read-only");
            } else {
                add_garbage(&self.0).expect("garbage");
            }
            AnchorOutcome::Refused {
                reason: "not this one".to_owned(),
            }
        }
    }
    fn read_only(path: &Path, on: bool) -> Result<(), String> {
        let mut permissions = std::fs::metadata(path)
            .map_err(|e| e.to_string())?
            .permissions();
        permissions.set_readonly(on);
        std::fs::set_permissions(path, permissions).map_err(|e| e.to_string())
    }
    for unwritable in [false, true] {
        let dir = sandbox("refusal-lost")?;
        let path = dir.join("audit-chain.jsonl");
        let writer = write(&path, ANCHOR_INTERVAL_EVENTS - 2)?;
        writer.set_anchorer(Arc::new(Spoils(path.clone(), unwritable)));
        let appended = writer.append(draft(90)).map_err(|e| e.to_string())?;
        if unwritable {
            read_only(&path, false)?;
            // The superuser writes to it all the same.
            if events(&path)?.len() as u64 > ANCHOR_INTERVAL_EVENTS {
                continue;
            }
        } else {
            let mut now = lines(&path)?;
            now.pop();
            rewrite(&path, &now)?;
        }
        assert!(matches!(appended.anchor, Some(Err(_))), "{appended:?}");
        refuses(&writer, &path, "refused this file: not this one")?;
        writer.lose_view();
        refuses(&writer, &path, "refused this file: not this one")?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// It does so too when the writer lost its view while the holder was asked:
/// after a check that passed, or when nothing of the file can be read.
#[test]
fn chain_a_refusal_stops_a_writer_that_lost_its_view() -> TestResult {
    struct Loses {
        writer: std::sync::OnceLock<std::sync::Weak<ChainWriter>>,
        garbage: bool,
    }
    impl Anchorer for Loses {
        fn anchor(
            &self,
            _anchor: &AnchorRef,
            _link: Option<&ChainLink>,
            _reset: Option<&str>,
        ) -> AnchorOutcome {
            let writer = self.writer.get().and_then(std::sync::Weak::upgrade);
            let writer = writer.expect("writer");
            writer.lose_view();
            if self.garbage {
                std::fs::write(writer.path(), b"garbage\n").expect("garbage");
                assert!(writer.append(draft(1)).is_err());
            }
            AnchorOutcome::Refused {
                reason: "not this one".to_owned(),
            }
        }

        fn held(&self, _log: &str) -> Option<crate::HeldState> {
            (!self.garbage).then(crate::HeldState::default)
        }
    }
    for garbage in [false, true] {
        let dir = sandbox("refusal-view")?;
        let path = dir.join("audit-chain.jsonl");
        let writer = Arc::new(write(&path, ANCHOR_INTERVAL_EVENTS - 3)?);
        let holder = Arc::new(Loses {
            writer: std::sync::OnceLock::new(),
            garbage,
        });
        let _ = holder.writer.set(Arc::downgrade(&writer));
        writer.set_anchorer(holder);
        writer.append(draft(89)).map_err(|e| e.to_string())?;
        let mut whole = lines(&path)?;
        let appended = writer.append(draft(90)).map_err(|e| e.to_string())?;
        assert_eq!(appended.event.seq + 1, ANCHOR_INTERVAL_EVENTS);
        assert_eq!(matches!(appended.anchor, Some(Ok(_))), !garbage);
        if garbage {
            let last = serde_json::to_string(&appended.event).map_err(|e| e.to_string())?;
            whole.push(last);
            rewrite(&path, &whole)?;
        }
        refuses(&writer, &path, "refused this file: not this one")?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// Answers every anchor as told; what `meanwhile` does to the writer and its file
/// happens while it is asked, outside the writer's locks. Asked what it holds,
/// it answers on the test's own thread at once, and while it hangs on any
/// other only after the hang.
struct Refuses {
    writer: std::sync::OnceLock<std::sync::Weak<ChainWriter>>,
    outcome: AnchorOutcome,
    meanwhile: Meanwhile,
    held: Holding,
    hangs: std::sync::Mutex<bool>,
    over: std::sync::Condvar,
    owner: std::thread::ThreadId,
}

type Meanwhile = Box<dyn Fn(&ChainWriter, &Refuses) + Send + Sync>;

impl Refuses {
    fn hang(&self, on: bool) {
        *self.hangs.lock().expect("hangs") = on;
        self.over.notify_all();
    }
}

impl Anchorer for Refuses {
    fn anchor(
        &self,
        _anchor: &AnchorRef,
        _link: Option<&ChainLink>,
        _reset: Option<&str>,
    ) -> AnchorOutcome {
        let writer = self.writer.get().and_then(std::sync::Weak::upgrade);
        (self.meanwhile)(&writer.expect("writer"), self);
        self.outcome.clone()
    }

    fn held(&self, log: &str) -> Option<crate::HeldState> {
        if std::thread::current().id() != self.owner {
            let mut hangs = self.hangs.lock().expect("hangs");
            while *hangs {
                hangs = self.over.wait(hangs).expect("hangs");
            }
        }
        self.held.held(log)
    }
}

fn refuses_anchors(
    writer: ChainWriter,
    held: Option<crate::HeldState>,
    meanwhile: impl Fn(&ChainWriter, &Refuses) + Send + Sync + 'static,
) -> (Arc<ChainWriter>, Arc<Refuses>) {
    let refused = AnchorOutcome::Refused {
        reason: "not this one".to_owned(),
    };
    answers_anchors(writer, refused, held, meanwhile)
}

fn answers_anchors(
    writer: ChainWriter,
    outcome: AnchorOutcome,
    held: Option<crate::HeldState>,
    meanwhile: impl Fn(&ChainWriter, &Refuses) + Send + Sync + 'static,
) -> (Arc<ChainWriter>, Arc<Refuses>) {
    let writer = Arc::new(writer);
    let holder = Arc::new(Refuses {
        writer: std::sync::OnceLock::new(),
        outcome,
        meanwhile: Box::new(meanwhile),
        held: Holding::default(),
        hangs: std::sync::Mutex::default(),
        over: std::sync::Condvar::new(),
        owner: std::thread::current().id(),
    });
    holder.held.now(held);
    let _ = holder.writer.set(Arc::downgrade(&writer));
    writer.set_anchorer(Arc::clone(&holder) as Arc<dyn Anchorer>);
    (writer, holder)
}

/// The refusal is in the file: a writer opened after a restart, without a
/// holder, refuses it too.
fn refusal_is_recorded(path: &Path) -> TestResult {
    let last = events(path)?.pop().ok_or("records")?;
    assert_eq!(last.detail["status"], crate::chain::LINK_REFUSED);
    let restarted = ChainWriter::open(path, ORCELD_LOG).map_err(|e| e.to_string())?;
    refuses(&restarted, path, "refused this file: not this one")?;
    let silent = held_by(path, None)?.0;
    refuses(&silent, path, "refused this file: not this one")
}

/// Has the writer start over with nothing read, and what it holds asked for
/// once, so that asking again is bounded.
fn lose_view_and_fail(writer: &ChainWriter) {
    let path = writer.path();
    let whole = std::fs::read(path).expect("read");
    writer.lose_view();
    std::fs::write(path, b"garbage\n").expect("garbage");
    assert!(writer.append(draft(1)).is_err());
    std::fs::write(path, whole).expect("put back");
}

/// A refusal of a due anchor is recorded also when the writer lost its view
/// while the holder was asked and the holder then gives no answer, or hangs.
#[test]
fn chain_a_refusal_is_recorded_though_the_check_cannot_be_made() -> TestResult {
    for hangs in [false, true] {
        let dir = sandbox("refusal-recorded")?;
        let path = dir.join("audit-chain.jsonl");
        let writer = write(&path, ANCHOR_INTERVAL_EVENTS - 2)?;
        let (writer, holder) = refuses_anchors(writer, None, move |writer, holder| {
            if hangs {
                lose_view_and_fail(writer);
                holder.hang(true);
            } else {
                writer.lose_view();
            }
        });
        let impatient = forced::Impatient::new();
        let appended = writer.append(draft(90)).map_err(|e| e.to_string())?;
        assert!(matches!(appended.anchor, Some(Ok(_))), "{appended:?}");
        refuses(&writer, &path, "")?;
        drop(impatient);
        holder.hang(false);
        refusal_is_recorded(&path)?;
        // Nor does a check that passes now end it.
        assert!(wait_until(|| !writer.asking()));
        forced::pass(crate::chain::HELD_BACK_OFF);
        holder.held.now(Some(crate::HeldState::default()));
        refuses(&writer, &path, "refused this file: not this one")?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// So is the refusal of a reset file's opening.
#[test]
fn chain_a_refused_opening_is_recorded_though_the_check_cannot_be_made() -> TestResult {
    let dir = sandbox("opening-recorded")?;
    let path = dir.join("audit-chain.jsonl");
    let digest = "e".repeat(64);
    reset_file(&path, &digest)?;
    let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let (writer, holder) = refuses_anchors(writer, resetting(&digest), |writer, holder| {
        lose_view_and_fail(writer);
        holder.hang(true);
    });
    forced::be_patient_with_openings(true);
    let impatient = forced::Impatient::new();
    let refused = writer.append(draft(1));
    drop(impatient);
    forced::be_patient_with_openings(false);
    holder.hang(false);
    assert!(refused.is_err());
    assert_eq!(events(&path)?.len(), 2, "{refused:?}");
    refusal_is_recorded(&path)?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Nothing else is: not that the holder anchored a record, or did not.
#[test]
fn chain_only_a_refusal_is_recorded_unchecked() -> TestResult {
    let anchored = AnchorOutcome::Anchored {
        by: "holder".to_owned(),
        receipt: json!({}),
    };
    let unanchored = AnchorOutcome::Unanchored {
        reason: "busy".to_owned(),
    };
    for (opening, outcome) in [(true, &anchored), (false, &anchored), (false, &unanchored)] {
        let dir = sandbox("only-refusals")?;
        let path = dir.join("audit-chain.jsonl");
        let digest = "e".repeat(64);
        if opening {
            reset_file(&path, &digest)?;
        }
        let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        if !opening {
            for n in 0..ANCHOR_INTERVAL_EVENTS - 2 {
                writer.append(draft(n)).map_err(|e| e.to_string())?;
            }
        }
        let held = resetting(&digest).filter(|_| opening);
        let meanwhile = |writer: &ChainWriter, holder: &Refuses| {
            lose_view_and_fail(writer);
            holder.hang(true);
        };
        let (writer, holder) = answers_anchors(writer, outcome.clone(), held, meanwhile);
        forced::be_patient_with_openings(true);
        let impatient = forced::Impatient::new();
        let appended = writer.append(draft(90));
        drop(impatient);
        forced::be_patient_with_openings(false);
        holder.hang(false);
        if opening {
            assert!(appended.is_err());
            assert_eq!(events(&path)?.len(), 1);
        } else {
            let appended = appended.map_err(|e| e.to_string())?;
            assert!(matches!(appended.anchor, Some(Err(_))), "{appended:?}");
            assert_eq!(events(&path)?.pop(), Some(appended.event));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// But not in a file that is not all of the one that was refused: one that
/// was rewritten, cut, or lost a record this writer read after the anchor,
/// however it came to have nothing of it in view.
#[test]
fn chain_a_refusal_is_not_recorded_in_a_changed_file_unchecked() -> TestResult {
    let ways = [
        ("whole", true),
        ("whole, forgotten", true),
        ("rewritten", false),
        ("rewritten, forgotten", false),
        ("rewritten after the anchor", false),
        ("cut", false),
        ("cut to the anchor", false),
        ("cut to the anchor, read in part", false),
        ("another", false),
    ];
    for (how, whole) in ways {
        let dir = sandbox("refusal-changed")?;
        let path = dir.join("audit-chain.jsonl");
        let other = dir.join("other.jsonl");
        write(&other, 40)?;
        let others = lines(&other)?;
        let writer = write(&path, ANCHOR_INTERVAL_EVENTS - 2)?;
        let held = Some(crate::HeldState::default());
        let (writer, holder) = refuses_anchors(writer, held, move |writer, holder| {
            let path = writer.path();
            let anchored = lines(path).expect("lines");
            writer.append(draft(8)).expect("a record after the anchor");
            let whole = lines(path).expect("lines");
            let fails_on = |lines: &[String]| {
                rewrite(path, lines).expect("rewrite");
                add_garbage(path).expect("garbage");
                assert!(writer.append(draft(1)).is_err());
            };
            let rewritten = |from: usize| {
                rewrite(path, &whole[..from]).expect("cut");
                write(path, (whole.len() - from - 1) as u64).expect("other records");
                assert_eq!(lines(path).expect("lines").len(), whole.len());
            };
            if how == "rewritten after the anchor" {
                // Read further than when the view was lost, and not again.
                writer.lose_view();
                write(path, 2).expect("other records");
                let now = lines(path).expect("lines");
                fails_on(&now);
                rewrite(path, &whole).expect("cut");
                let other = ChainWriter::open(path, ORCELD_LOG).expect("writer");
                for n in [7, 8] {
                    other.append(draft(n)).expect("append");
                }
                holder.held.now(None);
                return;
            }
            if how.contains("forgotten") {
                writer.lose_view();
                fails_on(&others[..2]);
            }
            if how.contains("in part") {
                writer.lose_view();
                fails_on(&whole[..20]);
            }
            rewrite(path, &whole).expect("put back");
            lose_view_and_fail(writer);
            match how {
                "rewritten" | "rewritten, forgotten" => rewritten(20),
                "cut" => rewrite(path, &whole[..20]).expect("cut"),
                "another" => rewrite(path, &others).expect("another"),
                how if how.starts_with("cut to") => rewrite(path, &anchored).expect("cut"),
                _ => {}
            }
            holder.held.now(None);
        });
        let appended = writer.append(draft(90)).map_err(|e| e.to_string())?;
        assert_eq!(appended.event.seq + 1, ANCHOR_INTERVAL_EVENTS);
        let recorded = matches!(appended.anchor, Some(Ok(_)));
        let last = events(&path)?.pop().ok_or("records")?;
        let marked = last.detail["status"] == crate::chain::LINK_REFUSED;
        assert_eq!((recorded, marked), (whole, whole), "{how}");
        refuses(&writer, &path, "")?;
        drop(holder);
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A file that continues a refused one is judged by itself.
#[test]
fn chain_a_followed_file_is_not_refused_for_the_one_before() -> TestResult {
    let dir = sandbox("followed-refused")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let (writer, _) = held_by(&path, conflicting(&events(&path)?[0].digest))?;
    refuses(&writer, &path, "not the one the anchor holder holds")?;
    // It links past the held record, which is all the holder can say.
    let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let appended = writer.append(draft(1)).map_err(|e| e.to_string())?;
    assert_eq!(appended.at.file_id, moved.file_id);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Syncs that fail read what earlier ones read again only once they got to
/// the end, and before anything is cut from the file.
#[test]
fn chain_records_read_before_are_compared_before_a_tail_is_cut() -> TestResult {
    let dir = sandbox("compare-cut")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let whole = lines(&path)?;
    let (writer, _) = held_by(&path, Some(crate::HeldState::default()))?;
    add_garbage(&path)?;
    refuses(&writer, &path, "not an audit event")?;
    rewrite(&path, &whole[..1])?;
    let other = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    for n in 4..7 {
        other.append(draft(n)).map_err(|e| e.to_string())?;
    }
    let mut bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    bytes.extend_from_slice(b"{\"torn");
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    refuses(&writer, &path, "not the ones this writer read")?;
    assert_eq!(kept_files(&dir)?, Vec::<String>::new());
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The chain at `path` is byte for byte `before`, verifies intact, and has
/// nothing beside it.
fn untouched(dir: &Path, path: &Path, before: &[u8], case: &str) -> TestResult {
    assert_eq!(
        std::fs::read(path).map_err(|e| e.to_string())?,
        before,
        "{case}: bytes"
    );
    let verdict = verify_file(path).map_err(|e| e.to_string())?.verdict;
    assert_eq!(verdict, Verdict::Intact, "{case}: verdict");
    assert_eq!(kept_files(dir)?, Vec::<String>::new(), "{case}: kept");
    assert_eq!(staged_files(dir)?, 0, "{case}: staged");
    Ok(())
}

/// Opens the chain at `path` without sharing it for deletion, as another
/// program may.
#[cfg(windows)]
fn open_without_sharing_deletion(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const READ_AND_WRITE: u32 = 0x1 | 0x2;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(READ_AND_WRITE)
        .open(path)
        .map_err(|e| e.to_string())
}

/// A chain that another program has open without sharing it for deletion
/// is neither moved aside nor reset, and stays as it was; once that program
/// closes it, both work.
#[cfg(windows)]
#[test]
fn chain_open_without_sharing_deletion_is_left_intact() -> TestResult {
    for (what, run) in MOVERS {
        let dir = sandbox("no-share-delete")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let holder = open_without_sharing_deletion(&path)?;
        assert!(run(&path).is_err(), "{what}");
        untouched(&dir, &path, &before, what)?;
        drop(holder);
        run(&path).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

/// A reset made ready and dropped leaves the chain as it was; opened, it
/// puts the new file in place. A step that fails while it is made ready
/// leaves nothing either.
#[test]
fn chain_a_reset_made_ready_is_taken_back_or_opened() -> TestResult {
    let dir = sandbox("reset-ready")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    assert_eq!(kept_files(&dir)?.len(), 1);
    assert_eq!(staged_files(&dir)?, 1);
    drop(ready);
    untouched(&dir, &path, &before, "dropped")?;
    let fault = Fault::at("kept", false);
    assert!(crate::prepare_reset(&path, ORCELD_LOG).is_err());
    drop(fault);
    untouched(&dir, &path, &before, "failed")?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
    let opened = ready.open(reset).map_err(|e| e.to_string())?;
    let kept = opened.moved_to.ok_or("the old file is kept")?;
    assert_eq!(
        std::fs::read(dir.join(kept)).map_err(|e| e.to_string())?,
        before
    );
    assert_eq!(staged_files(&dir)?, 0);
    let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
    assert_eq!(verdict, Verdict::ResetByOwner);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A reset is refused while it is made ready, and the chain stays as it
/// was, when the replacement could not be made: the file is open elsewhere
/// without sharing deletion, the chain's name is too long for the kept and
/// new names, or the folder takes no new names (an access rule on the
/// test's own folder only).
#[test]
fn chain_a_reset_that_could_not_be_completed_is_refused_while_made_ready() -> TestResult {
    let long = sandbox("ready-long-name")?;
    let path = long.join(format!("{}.jsonl", "a".repeat(190)));
    write(&path, 2)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    assert!(
        crate::prepare_reset(&path, ORCELD_LOG).is_err(),
        "long name"
    );
    untouched(&long, &path, &before, "long name")?;
    let _ = std::fs::remove_dir_all(&long);
    #[cfg(windows)]
    {
        let shared = sandbox("ready-no-share-delete")?;
        let path = shared.join("audit-chain.jsonl");
        write(&path, 2)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let holder = open_without_sharing_deletion(&path)?;
        let ready = crate::prepare_reset(&path, ORCELD_LOG);
        drop(holder);
        assert!(ready.is_err(), "open without sharing deletion");
        untouched(&shared, &path, &before, "no share delete")?;
        let _ = std::fs::remove_dir_all(&shared);

        let closed = sandbox("ready-no-new-names")?;
        let path = closed.join("audit-chain.jsonl");
        write(&path, 2)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let no_new_names = NoNewNames::on(&closed)?;
        let ready = crate::prepare_reset(&path, ORCELD_LOG);
        drop(no_new_names);
        assert!(ready.is_err(), "no new names");
        untouched(&closed, &path, &before, "no new names")?;
        let _ = std::fs::remove_dir_all(&closed);
    }
    Ok(())
}

/// A read-only lock file, and a chain open elsewhere without sharing it for
/// writing, are refused while a reset is made ready.
#[cfg(windows)]
#[test]
fn chain_a_read_only_lock_or_an_unshared_chain_refuses_a_reset() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt as _;
    const READ: u32 = 0x1;
    let dir = sandbox("ready-refuses")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let lock = dir.join("audit-chain.jsonl.lock");
    let writable = std::fs::metadata(&lock)
        .map_err(|e| e.to_string())?
        .permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    std::fs::set_permissions(&lock, read_only).map_err(|e| e.to_string())?;
    let read_only_lock = crate::prepare_reset(&path, ORCELD_LOG).map(drop);
    std::fs::set_permissions(&lock, writable).map_err(|e| e.to_string())?;
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(READ)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let unshared = crate::prepare_reset(&path, ORCELD_LOG).map(drop);
    drop(holder);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(read_only_lock.is_err(), "a read-only lock");
    assert!(unshared.is_err(), "a chain open without sharing writing");
    Ok(())
}

/// Resets of one chain under different spellings of its path, at once,
/// run one after the other and lose nothing.
#[test]
fn chain_resets_under_several_spellings_run_one_after_another() -> TestResult {
    let dir = sandbox("spellings")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let dotted = dir.join(".").join("audit-chain.jsonl");
    // Another letter case is the same name only where names ignore it.
    #[cfg(windows)]
    let spellings = [
        path.clone(),
        dotted,
        PathBuf::from(path.to_string_lossy().to_uppercase()),
    ];
    #[cfg(not(windows))]
    let spellings = [path.clone(), dotted];
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = spellings
            .iter()
            .map(|spelling| {
                scope.spawn(move || {
                    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
                    crate::open_after_reset(spelling, ORCELD_LOG, reset)
                })
            })
            .collect();
        handles.into_iter().map(|it| it.join()).collect()
    });
    for result in &results {
        let result = result.as_ref().map_err(|_| "a reset panicked")?;
        result.as_ref().map_err(|e| e.to_string())?;
    }
    let kept = kept_files(&dir)?;
    assert_eq!(kept.len(), spellings.len());
    // The original bytes are kept under exactly one name.
    let mut originals = 0;
    for name in &kept {
        if std::fs::read(dir.join(name)).map_err(|e| e.to_string())? == before {
            originals += 1;
        }
    }
    assert_eq!(originals, 1);
    assert_eq!(staged_files(&dir)?, 0);
    let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
    assert_eq!(verdict, Verdict::ResetByOwner);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The 8.3 spelling of `path` (as cmd's `%~s` gives it), or `path` itself.
#[cfg(windows)]
fn short_path(path: &Path) -> PathBuf {
    use std::os::windows::process::CommandExt as _;
    let out = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/C for %I in (\"{}\") do @echo %~sI",
            path.display()
        ))
        .output();
    let text = out
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default();
    if text.is_empty() {
        path.to_path_buf()
    } else {
        PathBuf::from(text)
    }
}

/// A chain given by its short (8.3) name, whose lock would be another file
/// than the writers', is neither reset nor moved aside, and no lock is made
/// for that name.
#[cfg(windows)]
#[test]
fn chain_a_short_name_is_refused() -> TestResult {
    let dir = sandbox("short-name")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let short = short_path(&path);
    if short.file_name() == path.file_name() {
        // This volume makes no short names.
        let _ = std::fs::remove_dir_all(dir);
        return Ok(());
    }
    for (what, run) in MOVERS {
        assert!(run(&short).is_err(), "{what}");
    }
    untouched(&dir, &path, &before, "short name")?;
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["audit-chain.jsonl", "audit-chain.jsonl.lock"]);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// A hard link at the lock's path to a file in another folder: that file is
/// left as it was.
#[cfg(windows)]
#[test]
fn chain_a_hard_linked_lock_leaves_the_other_file_unchanged() -> TestResult {
    let dir = sandbox("lock-hard-link")?;
    let other = sandbox("lock-hard-link-other")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let lock = dir.join("audit-chain.jsonl.lock");
    std::fs::remove_file(&lock).map_err(|e| e.to_string())?;
    std::fs::write(other.join("elsewhere"), b"").map_err(|e| e.to_string())?;
    std::fs::hard_link(other.join("elsewhere"), &lock).map_err(|e| e.to_string())?;
    let _ = crate::prepare_reset(&path, ORCELD_LOG).map(drop);
    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
    let _ = crate::open_after_reset(&path, ORCELD_LOG, reset);
    assert_eq!(
        std::fs::read(other.join("elsewhere")).map_err(|e| e.to_string())?,
        b""
    );
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
    Ok(())
}

/// A symbolic link at the lock's path refuses a reset, where this account
/// may make one.
#[cfg(windows)]
#[test]
fn chain_a_symbolic_link_at_the_lock_refuses_a_reset() -> TestResult {
    let dir = sandbox("lock-symlink")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let lock = dir.join("audit-chain.jsonl.lock");
    std::fs::remove_file(&lock).map_err(|e| e.to_string())?;
    let target = dir.join("target");
    std::fs::write(&target, b"").map_err(|e| e.to_string())?;
    if std::os::windows::fs::symlink_file(&target, &lock).is_err() {
        // Making one needs a privilege this account lacks.
        let _ = std::fs::remove_dir_all(dir);
        return Ok(());
    }
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map(drop);
    let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
    let opened = crate::open_after_reset(&path, ORCELD_LOG, reset);
    let _ = std::fs::remove_dir_all(dir);
    assert!(ready.is_err(), "made ready");
    assert!(opened.is_err(), "opened");
    Ok(())
}

/// A chain with a torn last record is left byte for byte by a replacement
/// that fails at any step, and a later one keeps all of it.
#[test]
fn chain_a_torn_tail_survives_a_failed_replacement() -> TestResult {
    for (what, run) in MOVERS {
        for step in ["kept", "staged"] {
            let dir = sandbox("torn-kept")?;
            let path = dir.join("audit-chain.jsonl");
            write(&path, 3)?;
            {
                use std::io::Write as _;
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .map_err(|e| e.to_string())?;
                file.write_all(b"{\"contract\":\"torn")
                    .map_err(|e| e.to_string())?;
            }
            let before = std::fs::read(&path).map_err(|e| e.to_string())?;
            let fault = Fault::at(step, false);
            assert!(run(&path).is_err(), "{what} {step}");
            drop(fault);
            assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
            assert_eq!(kept_files(&dir)?, Vec::<String>::new());
            assert_eq!(staged_files(&dir)?, 0);
            let (kept, _) = run(&path).map_err(|e| e.to_string())?;
            assert_eq!(
                std::fs::read(dir.join(kept)).map_err(|e| e.to_string())?,
                before
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// While a replacement runs, the chain's folder and the one above it can
/// be neither renamed nor deleted.
#[cfg(windows)]
#[test]
fn chain_its_folder_stays_during_a_replacement() -> TestResult {
    let top = sandbox("folder-stays")?;
    let dir = top.join("audit");
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let moved = Arc::new(std::sync::Mutex::new(Vec::new()));
    for step in ["kept", "staged"] {
        let (record, dir, top) = (moved.clone(), dir.clone(), top.clone());
        let fault = Fault::run(step, move || {
            for (what, from) in [("audit", &dir), ("top", &top)] {
                if std::fs::rename(from, from.with_extension("moved")).is_ok() {
                    let _ = std::fs::rename(from.with_extension("moved"), from);
                    record
                        .lock()
                        .map_err(|_| std::io::Error::other("poisoned"))?
                        .push(what);
                }
                if std::fs::remove_dir(from).is_ok() {
                    record
                        .lock()
                        .map_err(|_| std::io::Error::other("poisoned"))?
                        .push(what);
                }
            }
            Ok(())
        });
        for (_, run) in MOVERS {
            run(&path).map_err(|e| e.to_string())?;
        }
        drop(fault);
    }
    let moved = moved.lock().map_err(|_| "poisoned")?.clone();
    let _ = std::fs::remove_dir_all(&top);
    assert_eq!(moved, Vec::<&str>::new());
    Ok(())
}

/// A reset record for these tests (no authority service is called).
#[cfg(windows)]
fn reset_record() -> Value {
    json!({"event_digest": "d".repeat(64), "authority_seq": 7})
}

/// What differs, after a reset that failed or was given up, from a chain
/// left as it was: byte for byte `before`, verifying, nothing kept or staged.
fn left_over(dir: &Path, path: &Path, before: &[u8]) -> Vec<String> {
    let mut wrong = Vec::new();
    match std::fs::read(path) {
        Ok(bytes) if bytes == before => {}
        Ok(_) => wrong.push("the chain's bytes changed".to_owned()),
        Err(error) => wrong.push(format!("the chain cannot be read: {error}")),
    }
    match verify_file(path) {
        Ok(report) if report.verdict == Verdict::Intact => {}
        Ok(report) => wrong.push(format!("the chain verifies as {:?}", report.verdict)),
        Err(error) => wrong.push(format!("the chain does not verify: {error}")),
    }
    match kept_files(dir) {
        Ok(kept) if kept.is_empty() => {}
        Ok(kept) => wrong.push(format!("kept names left behind: {kept:?}")),
        Err(error) => wrong.push(error),
    }
    match staged_files(dir) {
        Ok(0) => {}
        Ok(n) => wrong.push(format!("{n} staged files left behind")),
        Err(error) => wrong.push(error),
    }
    wrong
}

/// Denies everyone adding files to `dir` (the test's own folder) until
/// dropped, also when an assertion fails meanwhile.
#[cfg(windows)]
struct NoNewNames<'a>(&'a Path);

#[cfg(windows)]
impl<'a> NoNewNames<'a> {
    fn on(dir: &'a Path) -> Result<Self, String> {
        let guard = Self(dir);
        if guard.icacls(&["/deny", "*S-1-1-0:(WD)"]) {
            Ok(guard)
        } else {
            Err("could not deny new names".to_owned())
        }
    }

    fn icacls(&self, args: &[&str]) -> bool {
        std::process::Command::new("icacls")
            .arg(self.0)
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
}

#[cfg(windows)]
impl Drop for NoNewNames<'_> {
    fn drop(&mut self) {
        let _ = self.icacls(&["/remove:d", "*S-1-1-0"]);
    }
}

/// Another process that maps the file at `file` into memory for reading
/// (opened sharing reading, writing and deletion) until stopped.
#[cfg(windows)]
struct Mapper {
    child: std::process::Child,
    stop: PathBuf,
    control: PathBuf,
}

#[cfg(windows)]
impl Mapper {
    fn start(file: &Path) -> Result<Self, String> {
        let control = sandbox("mapper-control")?;
        let ready = control.join("ready");
        let stop = control.join("stop");
        let script = "$ErrorActionPreference='Stop'; \
            $fs=[System.IO.File]::Open($env:MAP_FILE,'Open','Read','ReadWrite, Delete'); \
            $m=[System.IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($fs,[NullString]::Value,0,'Read',$null,'None',$false); \
            $v=$m.CreateViewAccessor(0,0,'Read'); \
            [void]$v.ReadByte(0); \
            [System.IO.File]::WriteAllText($env:MAP_READY,'x'); \
            while (-not [System.IO.File]::Exists($env:MAP_STOP)) { Start-Sleep -Milliseconds 50 }; \
            $v.Dispose(); $m.Dispose()";
        let child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("MAP_FILE", file)
            .env("MAP_READY", &ready)
            .env("MAP_STOP", &stop)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut mapper = Self {
            child,
            stop,
            control,
        };
        // PowerShell can take long to start on a busy machine.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !ready.exists() {
            if let Ok(Some(status)) = mapper.child.try_wait() {
                return Err(format!("the mapper ended: {status}"));
            }
            if std::time::Instant::now() > deadline {
                mapper.stop();
                return Err("the mapper did not map the file".to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Ok(mapper)
    }

    fn stop(&mut self) {
        let _ = std::fs::write(&self.stop, b"x");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.control);
    }
}

/// A chain that another program has mapped into memory is replaced by a
/// reset made ready meanwhile, or refused before the reset is asked for.
#[cfg(windows)]
#[test]
fn chain_a_mapped_chain_is_replaced_or_refused_beforehand() -> TestResult {
    let dir = sandbox("mapped-before")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let mut mapper = Mapper::start(&path)?;
    let mut wrong = Vec::new();
    match crate::prepare_reset(&path, ORCELD_LOG) {
        Err(_) => wrong.extend(left_over(&dir, &path, &before)),
        Ok(ready) => {
            if let Err(error) = ready.open(reset_record()) {
                wrong.push(format!("made ready, then failed: {error}"));
                wrong.extend(left_over(&dir, &path, &before));
            }
        }
    }
    mapper.stop();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// A chain that another program maps while the reset waits for its answer
/// is replaced all the same.
#[cfg(windows)]
#[test]
fn chain_a_chain_mapped_while_the_reset_waits_is_still_replaced() -> TestResult {
    let dir = sandbox("mapped-during")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let mut mapper = Mapper::start(&path)?;
    let opened = ready.open(reset_record());
    mapper.stop();
    let verdict = verify_file(&path).map(|report| report.verdict);
    let _ = std::fs::remove_dir_all(&dir);
    opened.map_err(|e| e.to_string())?;
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::ResetByOwner);
    Ok(())
}

/// A reset given up while another program maps the chain takes away what
/// it made ready.
#[cfg(windows)]
#[test]
fn chain_a_reset_given_up_while_the_chain_is_mapped_leaves_nothing() -> TestResult {
    let dir = sandbox("mapped-given-up")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let mut mapper = Mapper::start(&path)?;
    let abandoned = ready.abandon();
    let wrong = left_over(&dir, &path, &before);
    mapper.stop();
    let _ = std::fs::remove_dir_all(&dir);
    abandoned.map_err(|e| e.to_string())?;
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// Sets or clears the read-only attribute of `path`.
#[cfg(windows)]
fn set_read_only(path: &Path, on: bool) -> TestResult {
    let mut permissions = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(on);
    std::fs::set_permissions(path, permissions).map_err(|e| e.to_string())
}

/// Clears the read-only attribute of everything in `dir`.
#[cfg(windows)]
fn writable_again(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let _ = set_read_only(&entry.path(), false);
        }
    }
}

/// A chain made read-only while the reset waits for its answer is replaced
/// all the same.
#[cfg(windows)]
#[test]
fn chain_a_chain_made_read_only_while_the_reset_waits_is_still_replaced() -> TestResult {
    let dir = sandbox("read-only-during")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    set_read_only(&path, true)?;
    let opened = ready.open(reset_record());
    writable_again(&dir);
    let verdict = verify_file(&path).map(|report| report.verdict);
    let _ = std::fs::remove_dir_all(&dir);
    opened.map_err(|e| e.to_string())?;
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::ResetByOwner);
    Ok(())
}

/// A reset given up after the chain was made read-only takes away what it
/// made ready.
#[cfg(windows)]
#[test]
fn chain_a_reset_given_up_after_the_chain_was_made_read_only_leaves_nothing() -> TestResult {
    let dir = sandbox("read-only-given-up")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    set_read_only(&path, true)?;
    let abandoned = ready.abandon();
    writable_again(&dir);
    let wrong = left_over(&dir, &path, &before);
    let _ = std::fs::remove_dir_all(&dir);
    abandoned.map_err(|e| e.to_string())?;
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// A reset whose last step fails after it was asked for (the folder stops
/// taking new names meanwhile) leaves the chain as it was, and the same
/// reset, run again once the cause is gone, opens the new file.
#[cfg(windows)]
#[test]
fn chain_a_reset_that_fails_after_it_was_asked_for_can_be_run_again() -> TestResult {
    let dir = sandbox("fails-after-ask")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let closed = NoNewNames::on(&dir)?;
    let opened = ready.open(reset_record());
    drop(closed);
    if opened.is_err() {
        let wrong = left_over(&dir, &path, &before);
        assert!(wrong.is_empty(), "{wrong:#?}");
        let again = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        again.open(reset_record()).map_err(|e| e.to_string())?;
    }
    let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(verdict, Verdict::ResetByOwner);
    Ok(())
}

/// A writer waits a bounded time (about [`LOCK_WAIT`]) while a reset holds
/// the chain's lock, then refuses with `Busy`, and nothing changes.
#[test]
fn chain_a_writer_in_this_process_waits_a_bounded_time_for_a_reset() -> TestResult {
    writer_while_a_reset_waits("writer-same", false)
}

/// The same for a writer under another spelling of the path (as another
/// process would be).
#[cfg(windows)]
#[test]
fn chain_a_writer_under_another_spelling_waits_a_bounded_time_for_a_reset() -> TestResult {
    writer_while_a_reset_waits("writer-other", true)
}

fn writer_while_a_reset_waits(label: &str, other_spelling: bool) -> TestResult {
    let dir = sandbox(label)?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let writer_path = if other_spelling {
        PathBuf::from(path.to_string_lossy().to_uppercase())
    } else {
        path.clone()
    };
    let writer = ChainWriter::open(&writer_path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let (sender, receiver) = std::sync::mpsc::channel();
    let started = std::time::Instant::now();
    let thread = std::thread::spawn(move || {
        let result = writer.append(draft(99));
        let _ = sender.send((started.elapsed(), result));
    });
    let answer = receiver.recv_timeout(std::time::Duration::from_secs(16));
    drop(ready);
    let _ = thread.join();
    let wrong = left_over(&dir, &path, &before);
    let _ = std::fs::remove_dir_all(&dir);
    let (took, result) = answer.map_err(|_| "the writer was still waiting after 16 s")?;
    assert!(matches!(result, Err(ChainError::Busy)), "{result:?}");
    assert!(took >= std::time::Duration::from_secs(9), "{took:?}");
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// While a reset holds the chain's lock, the lock file's name cannot be
/// removed, so no writer can lock another file in its place.
#[cfg(windows)]
#[test]
fn chain_the_held_lock_file_cannot_be_removed() -> TestResult {
    let dir = sandbox("lock-held")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let lock = dir.join("audit-chain.jsonl.lock");
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let removed = std::fs::remove_file(&lock);
    let renamed = std::fs::rename(&lock, dir.join("moved.lock"));
    drop(ready);
    let after = std::fs::remove_file(&lock);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(removed.is_err(), "removed while held");
    assert!(renamed.is_err(), "renamed while held");
    after.map_err(|e| format!("not removable once let go: {e}"))?;
    Ok(())
}

/// Stream spellings of a folder on the path, a volume GUID spelling, a
/// `GLOBALROOT\??` spelling and verbatim paths with `.` are refused, and
/// nothing changes.
#[cfg(windows)]
#[test]
fn chain_other_spellings_of_its_folder_are_refused() -> TestResult {
    let dir = sandbox("folder-spellings")?;
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).map_err(|e| e.to_string())?;
    let path = sub.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let text = path.to_string_lossy().into_owned();
    let dir_text = dir.to_string_lossy().into_owned();
    let mut spellings = vec![
        PathBuf::from(format!(
            "{dir_text}\\sub::$INDEX_ALLOCATION\\audit-chain.jsonl"
        )),
        PathBuf::from(format!(
            "{dir_text}\\sub:$I30:$INDEX_ALLOCATION\\audit-chain.jsonl"
        )),
        PathBuf::from(format!("\\\\?\\GLOBALROOT\\??\\{text}")),
        PathBuf::from(format!("\\\\.\\{text}")),
        PathBuf::from(format!("\\\\?\\{dir_text}\\sub\\.\\audit-chain.jsonl")),
        PathBuf::from(format!("\\\\?\\{dir_text}\\.\\sub\\audit-chain.jsonl")),
    ];
    // The volume's GUID name, as mountvol gives it.
    let drive = &text[..3];
    if let Ok(out) = std::process::Command::new("mountvol")
        .args([drive, "/L"])
        .output()
    {
        let guid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if guid.starts_with("\\\\?\\Volume{") {
            spellings.push(PathBuf::from(format!("{guid}{}", &text[3..])));
        }
    }
    let mut wrong = Vec::new();
    for spelling in &spellings {
        if let Ok(ready) = crate::prepare_reset(spelling, ORCELD_LOG) {
            wrong.push(format!("made ready at {}", spelling.display()));
            drop(ready);
        }
        for problem in left_over(&sub, &path, &before) {
            wrong.push(format!("{}: {problem}", spelling.display()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// Device-like names are either refused, or what a reset makes there is an
/// ordinary file in the folder.
#[cfg(windows)]
#[test]
fn chain_device_like_names_are_refused_or_plain_files() -> TestResult {
    let mut wrong = Vec::new();
    for name in [
        "COM\u{b9}",
        "LPT\u{b2}",
        "CONIN$",
        "CONOUT$",
        "COM\u{b9}.jsonl",
        "nul.jsonl",
    ] {
        let dir = sandbox("device-names")?;
        let path = dir.join(name);
        let made =
            crate::prepare_reset(&path, ORCELD_LOG).and_then(|ready| ready.open(reset_record()));
        if made.is_ok() {
            let listed: Vec<String> = std::fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            let regular = std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file());
            if !regular || !listed.iter().any(|it| it.eq_ignore_ascii_case(name)) {
                wrong.push(format!(
                    "{name}: opened, but no plain file in the folder: {listed:?}"
                ));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// The `.recovering-*` (staged) names in `dir`.
#[cfg(windows)]
fn staged_names(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_name().to_string_lossy().contains(".recovering-") {
            names.push(entry.path());
        }
    }
    Ok(names)
}

/// While a reset waits, its new file can be neither moved elsewhere nor
/// written by another program; the reset then opens it in place and a
/// file of the chain's name in another folder stays as it was.
#[cfg(windows)]
#[test]
fn chain_the_new_file_is_closed_to_others_while_the_reset_waits() -> TestResult {
    let dir = sandbox("new-file-closed")?;
    let other = sandbox("new-file-closed-other")?;
    let path = dir.join("audit-chain.jsonl");
    let elsewhere = other.join("audit-chain.jsonl");
    write(&path, 3)?;
    write(&elsewhere, 2)?;
    let elsewhere_before = std::fs::read(&elsewhere).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let staged = staged_names(&dir)?;
    let [staged] = staged.as_slice() else {
        return Err(format!("staged: {staged:?}"));
    };
    let moved = std::fs::rename(staged, other.join("moved"));
    let written = std::fs::OpenOptions::new().write(true).open(staged);
    let opened = ready.open(reset_record());
    let elsewhere_after = std::fs::read(&elsewhere).map_err(|e| e.to_string())?;
    let verdict = verify_file(&path).map(|report| report.verdict);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
    assert!(moved.is_err(), "moved");
    assert!(written.is_err(), "opened for writing");
    opened.map_err(|e| e.to_string())?;
    assert_eq!(elsewhere_after, elsewhere_before);
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::ResetByOwner);
    Ok(())
}

/// The child half of the test below; does nothing in a normal run.
#[test]
fn chain_child_appender() -> TestResult {
    let (Some(path), Some(out)) = (
        std::env::var_os("ORCEL_TEST_CHILD_CHAIN"),
        std::env::var_os("ORCEL_TEST_CHILD_OUT"),
    ) else {
        return Ok(());
    };
    let started = std::time::Instant::now();
    let writer = ChainWriter::open(Path::new(&path), ORCELD_LOG).map_err(|e| e.to_string())?;
    let result = writer.append(draft(77));
    let kind = match &result {
        Ok(_) => "ok".to_owned(),
        Err(ChainError::Busy) => "busy".to_owned(),
        Err(other) => format!("error {other}"),
    };
    std::fs::write(
        Path::new(&out),
        format!("{} {kind}", started.elapsed().as_millis()),
    )
    .map_err(|e| e.to_string())
}

/// A writer in another process, while a reset holds the lock, gives up as
/// `Busy` after about [`LOCK_WAIT`] and changes nothing.
#[test]
fn chain_a_writer_in_another_process_gives_up_busy() -> TestResult {
    let dir = sandbox("child-busy")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let out_dir = sandbox("child-busy-out")?;
    let out = out_dir.join("out");
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(&exe)
        .args([
            "--exact",
            "chain_tests::chain_child_appender",
            "--test-threads=1",
        ])
        .env("ORCEL_TEST_CHILD_CHAIN", &path)
        .env("ORCEL_TEST_CHILD_OUT", &out)
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    drop(ready);
    let wrong = left_over(&dir, &path, &before);
    let said = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&out_dir);
    let status = status.ok_or("the child was still waiting after 40 s")?;
    assert!(status.success(), "{status}");
    let (ms, kind) = said.split_once(' ').ok_or("no answer from the child")?;
    let ms: u64 = ms.parse().map_err(|_| "elapsed")?;
    assert_eq!(kind, "busy");
    assert!((8_000..=14_000).contains(&ms), "{ms} ms");
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// A second reset under another spelling, waiting while the first is given
/// up, goes on once the lock is free and keeps the original exactly once.
#[test]
fn chain_a_waiting_reset_goes_on_once_the_first_is_given_up() -> TestResult {
    let dir = sandbox("second-waits")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let first = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let dotted = dir.join(".").join("audit-chain.jsonl");
    let second = std::thread::spawn(move || {
        let reset = json!({"event_digest": "d".repeat(64), "authority_seq": 7});
        crate::open_after_reset(&dotted, ORCELD_LOG, reset)
            .map(|opened| opened.moved_to)
            .map_err(|e| e.to_string())
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    let abandoned = first.abandon().map_err(|e| e.to_string());
    let second = second.join().map_err(|_| "the second reset panicked")?;
    let kept = kept_files(&dir)?;
    let staged = staged_files(&dir)?;
    let verdict = verify_file(&path).map(|report| report.verdict);
    let mut originals = 0;
    for name in &kept {
        if std::fs::read(dir.join(name)).map_err(|e| e.to_string())? == before {
            originals += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    abandoned?;
    second?;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(originals, 1);
    assert_eq!(staged, 0);
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::ResetByOwner);
    Ok(())
}

/// A panic while a reset waits (in the service call, say) unwinds through
/// the reset made ready: nothing is left and the lock is free at once.
#[test]
fn chain_a_panic_while_a_reset_waits_leaves_nothing() -> TestResult {
    let dir = sandbox("panic")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = write(&path, 3)?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ready = crate::prepare_reset(&path, ORCELD_LOG);
        std::panic::panic_any("the service call panicked");
    }));
    assert!(caught.is_err());
    let wrong = left_over(&dir, &path, &before);
    let started = std::time::Instant::now();
    let appended = writer.append(draft(50)).map(|_| ());
    let took = started.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
    appended.map_err(|e| e.to_string())?;
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    Ok(())
}

/// When the chain is no longer at its path when a reset is given up or
/// opened, its kept name stays (it may be the file's only name) and the
/// error names it; no new file is left.
#[cfg(windows)]
#[test]
fn chain_a_kept_name_that_stays_is_named() -> TestResult {
    let mut wrong = Vec::new();
    for open in [false, true] {
        let dir = sandbox("kept-stays")?;
        let other = sandbox("kept-stays-other")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        std::fs::rename(&path, other.join("moved")).map_err(|e| e.to_string())?;
        let result = if open {
            ready.open(reset_record()).map(|_| ())
        } else {
            ready.abandon()
        };
        let kept = kept_files(&dir)?;
        let text = result.map_err(|e| e.to_string());
        if kept.len() != 1 {
            wrong.push(format!("open={open}: kept {kept:?}"));
        }
        for name in &kept {
            if !text
                .as_ref()
                .err()
                .is_some_and(|error| error.contains(name.as_str()))
            {
                wrong.push(format!("open={open}: {name} not named ({text:?})"));
            }
        }
        if staged_files(&dir)? != 0 {
            wrong.push(format!("open={open}: a new file is left"));
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// While another thread keeps moving the chain to another folder and back,
/// resets made ready and given up make no name in the other folder, and a
/// reset given up without an error leaves no kept name.
#[cfg(windows)]
#[test]
fn chain_a_chain_moved_back_and_forth_leaves_no_name_unreported() -> TestResult {
    use std::sync::atomic::AtomicBool;
    let dir = sandbox("moved-back-and-forth")?;
    let other = sandbox("moved-back-and-forth-other")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let stop = Arc::new(AtomicBool::new(false));
    let mover = {
        let (stop, path, away) = (stop.clone(), path.clone(), other.join("away"));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if std::fs::rename(&path, &away).is_ok() {
                    while std::fs::rename(&away, &path).is_err() {
                        std::thread::yield_now();
                    }
                }
            }
        })
    };
    let back = |path: &Path| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !path.exists() && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
    };
    let mut silent = Vec::new();
    for _ in 0..300 {
        let given_up = crate::prepare_reset(&path, ORCELD_LOG).map(|ready| ready.abandon());
        back(&path);
        let kept = kept_files(&dir)?;
        if matches!(given_up, Ok(Ok(()))) {
            silent.extend(kept.iter().cloned());
        }
        // Names that were reported are cleared for the next round.
        for name in kept {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }
    stop.store(true, Ordering::Relaxed);
    mover.join().map_err(|_| "mover")?;
    let other_names: Vec<String> = std::fs::read_dir(&other)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "away")
        .collect();
    let verdict = verify_file(&path).map(|report| report.verdict);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
    assert!(
        other_names.is_empty(),
        "names in the other folder: {other_names:?}"
    );
    assert!(silent.is_empty(), "kept names left after an Ok: {silent:?}");
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::Intact);
    Ok(())
}

/// Threads sharing one `ChainWriter` while a reset holds the lock all give
/// up with `Busy` after about [`LOCK_WAIT`], not one after another.
#[test]
fn chain_threads_sharing_a_writer_give_up_busy_after_about_10_s() -> TestResult {
    let dir = sandbox("shared-writer")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = Arc::new(write(&path, 3)?);
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let started = std::time::Instant::now();
    let threads: Vec<_> = (0..3_u64)
        .map(|n| {
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || {
                let result = writer.append(draft(100 + n));
                (started.elapsed(), matches!(result, Err(ChainError::Busy)))
            })
        })
        .collect();
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap_or_default())
        .collect();
    drop(ready);
    let wrong = left_over(&dir, &path, &before);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(results.iter().all(|(_, busy)| *busy), "{results:?}");
    let slowest = results
        .iter()
        .map(|(took, _)| *took)
        .max()
        .unwrap_or_default();
    assert!(
        slowest < std::time::Duration::from_secs(15),
        "a writer waited {slowest:?}: {results:?}"
    );
    Ok(())
}

/// When the rename landed but the step after it failed (a sync, here a
/// test fault), the error names the old chain's kept name, and a rerun
/// finishes.
#[test]
fn chain_a_rename_that_landed_before_a_failure_names_the_kept_chain() -> TestResult {
    let dir = sandbox("landed-then-failed")?;
    let path = dir.join("audit-chain.jsonl");
    drop(write(&path, 3)?);
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let reset = json!({"event_digest": "e".repeat(64), "authority_seq": 3});
    let failed = {
        let _fault = Fault::at("swapped", false);
        crate::open_after_reset(&path, ORCELD_LOG, reset.clone())
    };
    let message = failed.err().map(|e| e.to_string()).unwrap_or_default();
    let kept: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("quarantine-reset-"))
        .collect();
    let kept_bytes = kept
        .first()
        .and_then(|name| std::fs::read(dir.join(name)).ok());
    let again = crate::open_after_reset(&path, ORCELD_LOG, reset).map_err(|e| e.to_string());
    let verdict = verify_file(&path).map(|r| r.verdict);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(kept_bytes.as_deref(), Some(before.as_slice()));
    again?;
    assert_eq!(verdict.map_err(|e| e.to_string())?, Verdict::ResetByOwner);
    assert!(
        kept.iter().any(|name| message.contains(name.as_str())),
        "the error does not name the old chain's kept name: {message}"
    );
    Ok(())
}

/// A writer refuses a chain file that has a name in another folder (whose
/// lock would be another file) and appends nothing, also through that other
/// name, until that name is gone. A second name beside the chain, which a
/// crash in the middle of a replacement leaves, does not stop it.
#[test]
fn chain_a_writer_refuses_a_chain_named_in_another_folder() -> TestResult {
    let dir = sandbox("named-elsewhere")?;
    let other = sandbox("named-elsewhere-other")?;
    let path = dir.join("audit-chain.jsonl");
    let writer = write(&path, 2)?;
    let beside = dir.join("audit-chain.jsonl.quarantine-reset-1-2-left");
    std::fs::hard_link(&path, &beside).map_err(|e| e.to_string())?;
    writer.append(draft(2)).map_err(|e| e.to_string())?;
    let elsewhere = other.join("audit-chain.jsonl");
    std::fs::hard_link(&path, &elsewhere).map_err(|e| e.to_string())?;
    let before = std::fs::read(&path).map_err(|e| e.to_string())?;
    let refused = writer.append(draft(3));
    assert!(
        matches!(&refused, Err(ChainError::Io(reason)) if reason.contains("another folder")),
        "{refused:?}"
    );
    for given in [&path, &elsewhere] {
        let fresh = ChainWriter::open(given, ORCELD_LOG).map_err(|e| e.to_string())?;
        assert!(fresh.append(draft(3)).is_err(), "{}", given.display());
    }
    assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
    std::fs::remove_file(&elsewhere).map_err(|e| e.to_string())?;
    writer.append(draft(3)).map_err(|e| e.to_string())?;
    let verdict = verify_file(&path).map_err(|e| e.to_string())?.verdict;
    assert_eq!(verdict, Verdict::Intact);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
    Ok(())
}

/// A writer that waits for the chain's lock while a replacement holds it,
/// with the old file under its kept name too, is not refused for that name:
/// it appends once the replacement is done, to the new file (so it got the
/// lock only after the replacement).
#[test]
fn chain_a_writer_waiting_on_a_replacement_is_not_refused_for_its_kept_name() -> TestResult {
    type Waiting = std::thread::JoinHandle<Result<crate::Appended, String>>;
    let dir = sandbox("waits-on-replacement")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 2)?;
    let waiting: Arc<std::sync::Mutex<Option<Waiting>>> = Arc::default();
    let (given, slot) = (path.clone(), Arc::clone(&waiting));
    let fault = Fault::run("kept", move || {
        // The old file has its kept name too, and the lock is held.
        let given = given.clone();
        let writer = std::thread::spawn(move || {
            let writer = ChainWriter::open(&given, ORCELD_LOG).map_err(|e| e.to_string())?;
            writer.append(draft(9)).map_err(|e| e.to_string())
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(writer);
        Ok(())
    });
    let moved = move_aside(&path, ORCELD_LOG).map_err(|e| e.to_string());
    drop(fault);
    let writer = waiting
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .ok_or("no writer waited")?;
    let appended = writer.join().map_err(|_| "the writer panicked")?;
    let (moved, appended) = (moved?, appended?);
    assert_eq!(appended.at.file_id, moved.file_id);
    assert_eq!(kept_files(&dir)?.len(), 1);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// A writer given the short (8.3) name of a chain, whose lock would be
/// another file than other writers', is refused when it is made, and makes
/// no lock.
#[cfg(windows)]
#[test]
fn chain_a_writer_given_a_short_name_is_refused() -> TestResult {
    let dir = sandbox("writer-short-name")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 1)?;
    let short = short_path(&path);
    if short.file_name() == path.file_name() {
        // This volume makes no short names.
        let _ = std::fs::remove_dir_all(dir);
        return Ok(());
    }
    let refused = ChainWriter::open(&short, ORCELD_LOG).map(drop);
    assert!(refused.is_err(), "{refused:?}");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["audit-chain.jsonl", "audit-chain.jsonl.lock"]);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// Waits up to 20 s until `ready` holds.
fn until(what: &str, ready: impl Fn() -> bool) -> TestResult {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !ready() {
        if std::time::Instant::now() > deadline {
            return Err(format!("still not {what} after 20 s"));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Ok(())
}

/// Threads waiting for one turn are served in the order they came, also
/// when each asks again the moment it lets go (it goes behind everyone
/// waiting), and none gives up while every holder lets go promptly. Each
/// holder lets go only once every other thread with turns left is in line,
/// so the order does not depend on how the threads are scheduled.
#[test]
fn chain_a_turn_serves_its_waiters_in_order() -> TestResult {
    const THREADS: usize = 4;
    const TURNS: u64 = 3;
    let turn = Arc::new(FairTurn::new());
    let later = || std::time::Instant::now() + std::time::Duration::from_secs(10);
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let left: Arc<Vec<AtomicU64>> = Arc::new((0..THREADS).map(|_| AtomicU64::new(TURNS)).collect());
    let first = turn.take(later()).map_err(|e| e.to_string())?;
    let mut threads = Vec::new();
    for n in 0..THREADS {
        let (its_turn, order, left) = (Arc::clone(&turn), Arc::clone(&order), Arc::clone(&left));
        threads.push(std::thread::spawn(move || -> TestResult {
            for _ in 0..TURNS {
                let had = its_turn.take(later()).map_err(|e| format!("{n}: {e}"))?;
                left[n].fetch_sub(1, Ordering::SeqCst);
                order
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(n);
                let others = (0..THREADS)
                    .filter(|other| *other != n && left[*other].load(Ordering::SeqCst) > 0)
                    .count();
                until("all in line", || its_turn.waiting() == others)?;
                drop(had);
            }
            Ok(())
        }));
        until("in line", || turn.waiting() == n + 1)?;
    }
    drop(first);
    for thread in threads {
        thread.join().map_err(|_| "a waiter panicked")??;
    }
    let order = order
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(order, [0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3]);
    Ok(())
}

/// A waiter whose deadline passes gives up with `Busy` then, not before,
/// and leaves the line: the one behind it is served next. The first
/// waiter's deadline is long enough (5 s) that the second is in line behind
/// it well before it gives up, even on a busy machine.
#[test]
fn chain_a_turn_waiter_that_gives_up_leaves_the_line() -> TestResult {
    const IMPATIENCE: std::time::Duration = std::time::Duration::from_secs(5);
    let turn = Arc::new(FairTurn::new());
    let now = std::time::Instant::now;
    let held = turn
        .take(now() + std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let impatient = {
        let turn = Arc::clone(&turn);
        std::thread::spawn(move || {
            let started = now();
            let result = turn.take(started + IMPATIENCE);
            (started.elapsed(), matches!(result, Err(ChainError::Busy)))
        })
    };
    until("in line", || turn.waiting() == 1)?;
    let patient = {
        let turn = Arc::clone(&turn);
        std::thread::spawn(move || {
            turn.take(now() + std::time::Duration::from_secs(60))
                .map(drop)
                .map_err(|e| e.to_string())
        })
    };
    until("both in line", || turn.waiting() == 2)?;
    let (took, busy) = impatient.join().map_err(|_| "the impatient one panicked")?;
    assert!(busy, "it got the turn while it was held");
    assert!(took >= IMPATIENCE, "{took:?}");
    assert_eq!(turn.waiting(), 1);
    drop(held);
    patient.join().map_err(|_| "the patient one panicked")??;
    assert_eq!(turn.waiting(), 0);
    Ok(())
}

/// Writers of one chain in this process, all queued behind a holder of its
/// lock (here a reset made ready), all append once it lets go, and none
/// gets `Busy`. (Each takes the lock twice per append, and when it asks the
/// second time depends on how the threads are scheduled, so the order of
/// the records is not checked here; the order of the turn is checked above.)
#[test]
fn chain_writers_queued_in_this_process_all_append() -> TestResult {
    let dir = sandbox("fair-order")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let lock_path = dir.join("audit-chain.jsonl.lock");
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let mut threads = Vec::new();
    for n in 0..6_u64 {
        let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        threads.push(std::thread::spawn(move || {
            writer
                .append(draft(100 + n))
                .map(drop)
                .map_err(|e| format!("{n}: {e}"))
        }));
        let queued = usize::try_from(n + 1).map_err(|e| e.to_string())?;
        until("in line", || waiting_for_turn(&lock_path) == queued)?;
    }
    drop(ready);
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap_or(Err("panicked".to_owned())))
        .collect();
    let appended = events(&path);
    let verdict = verify_file(&path).map_err(|e| e.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let mut ids: Vec<_> = appended?
        .into_iter()
        .filter_map(|event| event.request_id)
        .filter(|id| id.starts_with("r-10"))
        .collect();
    ids.sort();
    assert_eq!(ids, ["r-100", "r-101", "r-102", "r-103", "r-104", "r-105"]);
    assert_eq!(verdict?.verdict, Verdict::Intact);
    Ok(())
}

/// A given-up step becomes `Busy` only when it left nothing behind: one
/// whose error names a file that stays keeps that text.
#[test]
fn chain_a_given_up_step_that_left_a_file_names_it() {
    use orcel_platform::deadline::given_up;
    use orcel_platform::swap::{found_changed, left_error};
    use std::io;
    let busy = crate::chain::io_error("open the new chain file", given_up(io::Error::other("why")));
    assert_eq!(busy, ChainError::Busy);
    let left = given_up(left_error(
        io::ErrorKind::Other,
        "the copy x.quarantine-1 stays: it could not be deleted".to_owned(),
    ));
    assert!(!found_changed(&left));
    match crate::chain::io_error("open the new chain file", left) {
        ChainError::Io(text) => {
            assert!(text.starts_with("open the new chain file: "), "{text}");
            assert!(text.contains("x.quarantine-1 stays"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    let failed = crate::chain::io_error("open the new chain file", io::Error::other("why"));
    assert_eq!(
        failed,
        ChainError::Io("open the new chain file: why".to_owned())
    );
}

/// Tests where another program holds an opportunistic lock on the chain or
/// its lock file and never lets it go (on Windows; `cargo test -p
/// orcel-audit chain_oplock`). Each operation gives up with `Busy` about
/// [`LOCK_WAIT`](crate::chain) after it started, and the chain stays as it
/// was.
#[cfg(windows)]
mod oplocked {
    use super::*;
    use orcel_platform::deadline::oplock_holder::Oplocked;
    use std::time::{Duration, Instant};

    /// The chain's own wait, and how much later than it giving up may come
    /// on a busy machine.
    const WAIT: Duration = Duration::from_secs(10);
    const LATE: Duration = Duration::from_secs(10);

    /// Runs `operation` while `held` is never let go: it must fail with
    /// `Busy` about [`WAIT`] after it started, having asked for the lock.
    fn busy_while<T: std::fmt::Debug>(
        held: Oplocked,
        operation: impl FnOnce() -> Result<T, ChainError>,
    ) -> TestResult {
        assert!(!held.broken());
        let started = Instant::now();
        let result = operation();
        let took = started.elapsed();
        assert!(matches!(result, Err(ChainError::Busy)), "{result:?}");
        assert!(held.broken(), "the operation did not ask for the lock");
        assert!(took >= WAIT - Duration::from_millis(50), "{took:?}");
        assert!(took < WAIT + LATE, "{took:?}");
        Ok(())
    }

    fn lock_of(path: &Path) -> PathBuf {
        path.with_file_name("audit-chain.jsonl.lock")
    }

    #[test]
    fn chain_oplock_on_the_lock_file_makes_a_writer_busy() -> TestResult {
        let dir = sandbox("oplock-writer-lock")?;
        let path = dir.join("audit-chain.jsonl");
        let writer = write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let held = Oplocked::hold(&lock_of(&path)).map_err(|e| e.to_string())?;
        busy_while(held, || writer.append(draft(3)))?;
        untouched(&dir, &path, &before, "busy")?;
        writer.append(draft(3)).map_err(|e| e.to_string())?;
        assert_eq!(
            verify_file(&path).map_err(|e| e.to_string())?.verdict,
            Verdict::Intact
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn chain_oplock_on_the_chain_file_makes_a_writer_busy() -> TestResult {
        let dir = sandbox("oplock-writer-chain")?;
        let path = dir.join("audit-chain.jsonl");
        let writer = write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        // A writer that has read the file (it looks at its opening first),
        // and a new one (it opens the file to read it from its start).
        let fresh = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        for (case, writer) in [("read", &writer), ("new", &fresh)] {
            let held = Oplocked::hold(&path).map_err(|e| e.to_string())?;
            busy_while(held, || writer.append(draft(3)))?;
            untouched(&dir, &path, &before, case)?;
        }
        writer.append(draft(3)).map_err(|e| e.to_string())?;
        fresh.append(draft(4)).map_err(|e| e.to_string())?;
        assert_eq!(
            verify_file(&path).map_err(|e| e.to_string())?.verdict,
            Verdict::Intact
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn chain_oplock_on_the_lock_file_makes_a_reset_busy() -> TestResult {
        let dir = sandbox("oplock-reset-lock")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let held = Oplocked::hold(&lock_of(&path)).map_err(|e| e.to_string())?;
        busy_while(held, || crate::prepare_reset(&path, ORCELD_LOG))?;
        untouched(&dir, &path, &before, "busy")?;
        crate::prepare_reset(&path, ORCELD_LOG)
            .map_err(|e| e.to_string())?
            .abandon()
            .map_err(|e| e.to_string())?;
        untouched(&dir, &path, &before, "abandoned")?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn chain_oplock_on_the_chain_file_makes_a_reset_busy() -> TestResult {
        let dir = sandbox("oplock-reset-chain")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let held = Oplocked::hold(&path).map_err(|e| e.to_string())?;
        busy_while(held, || crate::prepare_reset(&path, ORCELD_LOG))?;
        untouched(&dir, &path, &before, "busy")?;
        let held = Oplocked::hold(&path).map_err(|e| e.to_string())?;
        busy_while(held, || move_aside(&path, ORCELD_LOG))?;
        untouched(&dir, &path, &before, "moved aside")?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A lock taken on the chain file once a reset was made ready (one its
    /// open handle shares) holds up the rename that ends it, and the delete
    /// of the kept name after that: both are given up, and the old chain
    /// stays at its path, whole, its kept name beside it.
    #[test]
    fn chain_oplock_on_the_chain_file_gives_up_a_reset_rename() -> TestResult {
        let dir = sandbox("oplock-reset-rename")?;
        let path = dir.join("audit-chain.jsonl");
        write(&path, 3)?;
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        let held = Oplocked::hold_handle(&path).map_err(|e| e.to_string())?;
        let started = Instant::now();
        let reset = json!({"event_digest": "c".repeat(64), "authority_seq": 9});
        let opened = ready.open(reset);
        let took = started.elapsed();
        assert!(held.broken());
        drop(held);
        let error = opened.expect_err("given up");
        assert!(
            matches!(&error, ChainError::Io(message) if message.starts_with(
                "audit chain busy: "
            ) && message.contains("stays")),
            "{error}"
        );
        assert!(took >= WAIT - Duration::from_millis(50), "{took:?}");
        assert!(took < WAIT + LATE, "{took:?}");
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        assert_eq!(
            verify_file(&path).map_err(|e| e.to_string())?.verdict,
            Verdict::Intact
        );
        let kept = kept_files(&dir)?;
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(
            std::fs::read(dir.join(&kept[0])).map_err(|e| e.to_string())?,
            before
        );
        assert_eq!(staged_files(&dir)?, 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A writer whose open waits on a lock that is never let go keeps this
    /// process's turn until it gives up, by its own deadline. A writer that
    /// queued behind it meanwhile keeps its own whole wait: it appends when
    /// the lock is let go before that wait is over, and otherwise gives up
    /// with `Busy` about [`WAIT`] after it began, not before. Giving up is
    /// not letting go of the chain's lock, so it gets no more than that:
    /// were it a release, the queued writer would wait [`WAIT`] from then,
    /// about `2 * WAIT - QUEUED_AFTER` (18 s) in all.
    #[test]
    fn chain_oplock_stalling_a_writer_leaves_a_queued_writer_its_wait() -> TestResult {
        const QUEUED_AFTER: Duration = Duration::from_secs(2);
        /// Well short of what a given-up writer taken for a release would
        /// give the queued one, with room for a busy machine.
        const NOT_EXTENDED: Duration = Duration::from_secs(15);
        for let_go in [true, false] {
            let dir = sandbox("oplock-queued")?;
            let path = dir.join("audit-chain.jsonl");
            let first = write(&path, 3)?;
            let held = Oplocked::hold(&path).map_err(|e| e.to_string())?;
            let queued = {
                let path = path.clone();
                std::thread::spawn(
                    move || -> Result<(Duration, Result<(), ChainError>), String> {
                        std::thread::sleep(QUEUED_AFTER);
                        let writer =
                            ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
                        let started = Instant::now();
                        let appended = writer.append(draft(10)).map(drop);
                        Ok((started.elapsed(), appended))
                    },
                )
            };
            let started = Instant::now();
            let stalled = first.append(draft(3)).map(drop);
            let took = started.elapsed();
            assert_eq!(stalled, Err(ChainError::Busy), "let go: {let_go}");
            assert!(took >= WAIT - Duration::from_millis(50), "{took:?}");
            assert!(took < WAIT + LATE, "{took:?}");
            assert!(held.broken());
            // It queued after the stalled writer began, and still waits.
            assert!(!queued.is_finished(), "let go: {let_go}");
            let held = if let_go {
                drop(held);
                None
            } else {
                Some(held)
            };
            let (waited, appended) = queued.join().map_err(|_| "the queued writer panicked")??;
            drop(held);
            if let_go {
                assert_eq!(appended, Ok(()), "{waited:?}");
                assert!(waited < WAIT, "{waited:?}");
            } else {
                assert_eq!(appended, Err(ChainError::Busy));
                assert!(waited >= WAIT - Duration::from_millis(50), "{waited:?}");
                assert!(
                    waited < NOT_EXTENDED,
                    "{waited:?}: the give-up was a release"
                );
            }
            let report = verify_file(&path).map_err(|e| e.to_string())?;
            assert_eq!(report.verdict, Verdict::Intact);
            let requests = events(&path)?
                .iter()
                .filter(|event| event.kind == AuditEventKind::Request)
                .count();
            assert_eq!(requests, if let_go { 4 } else { 3 });
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }
}

/// A writer waiting for the chain's lock gives up `LOCK_WAIT` after it began
/// or after a writer in this process last let go of the lock, whichever is
/// later, and never after more than its longest wait: `LOCK_WAIT_MOST` for an
/// ordinary append, `LOCK_WAIT` from when it began for one that takes
/// authority away. A line that keeps moving is waited for, a holder that does
/// not let go is not.
#[test]
fn chain_a_writer_waits_while_the_line_moves_but_not_past_the_most() {
    let started = std::time::Instant::now();
    let second = std::time::Duration::from_secs(1);
    let most = LOCK_WAIT_MOST;
    // Nobody let go since it began: the holder may be stuck.
    assert_eq!(patience_ends(started, None, most), started + LOCK_WAIT);
    assert_eq!(
        patience_ends(started, started.checked_sub(second), most),
        started + LOCK_WAIT
    );
    // The line moved: it waits again from then.
    assert_eq!(
        patience_ends(started, Some(started + 7 * second), most),
        started + 7 * second + LOCK_WAIT
    );
    // But never longer than the most.
    let late = started + LOCK_WAIT_MOST - second;
    assert_eq!(
        patience_ends(started, Some(late), most),
        started + LOCK_WAIT_MOST
    );
    // A record that takes authority away waits LOCK_WAIT from when it began,
    // however the line moves.
    assert_eq!(
        patience_ends(started, Some(started + 7 * second), LOCK_WAIT),
        started + LOCK_WAIT
    );
    // Its dispatch record waits about a second at most.
    assert_eq!(
        patience_ends(started, Some(started + second / 2), BRIEF_WAIT),
        started + BRIEF_WAIT
    );
    assert!(BRIEF_WAIT <= second);
}

/// Many writers of one chain in this process, lined up for its lock on a
/// slow disk (each line takes a second to write here, an injected delay),
/// all append and none gets `Busy`, although the last waits behind the others
/// for longer than `LOCK_WAIT`: the line keeps moving. A record that takes
/// authority away (a revoke), lined up last, does not wait for the line: it
/// gives up with `Busy` about `LOCK_WAIT` after it began, so the revoke that
/// runs whether or not it is recorded runs then. (A holder that stops
/// letting go still makes ordinary writers `Busy`, see
/// `chain_threads_sharing_a_writer_give_up_busy_after_about_10_s` and
/// `chain_a_writer_in_another_process_gives_up_busy`.)
#[test]
fn chain_a_line_of_writers_on_a_slow_disk_never_gets_busy() -> TestResult {
    const WRITERS: u64 = 12;
    const SLOW: std::time::Duration = std::time::Duration::from_secs(1);
    let dir = sandbox("slow-line")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let lock_path = dir.join("audit-chain.jsonl.lock");
    // All line up behind a holder first, so the order of the line is known:
    // each takes the lock once to see whether an opening is due (quick), and
    // all of those come before any slow write.
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let mut threads = Vec::new();
    for n in 0..=WRITERS {
        // The last one in line is the revoke.
        let wait = if n == WRITERS {
            LockWait::Prompt
        } else {
            LockWait::Patient
        };
        let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        threads.push(std::thread::spawn(move || {
            let _slow = Fault::run("writing", || {
                std::thread::sleep(SLOW);
                Ok(())
            });
            let result = writer.append_waiting(draft(100 + n), wait);
            (std::time::Instant::now(), result.map(drop))
        }));
        let queued = usize::try_from(n + 1).map_err(|e| e.to_string())?;
        until("in line", || waiting_for_turn(&lock_path) == queued)?;
    }
    let started = std::time::Instant::now();
    drop(ready);
    let mut results: Vec<_> = threads
        .into_iter()
        .map(|thread| {
            thread
                .join()
                .map(|(done, result)| (done.duration_since(started), result))
                .map_err(|_| "panicked".to_owned())
        })
        .collect::<Result<_, _>>()?;
    let appended = events(&path);
    let verdict = verify_file(&path).map_err(|e| e.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    let (revoke_took, revoke) = results.pop().ok_or("no revoke")?;
    assert!(
        results.iter().all(|(_, result)| result.is_ok()),
        "{results:?}"
    );
    // The last ordinary writer waited behind WRITERS - 1 slow writes, longer
    // than LOCK_WAIT, so a deadline from when it began would have made it
    // Busy.
    let behind = SLOW * u32::try_from(WRITERS - 1).map_err(|e| e.to_string())?;
    assert!(behind > LOCK_WAIT);
    let slowest = results
        .iter()
        .map(|(took, _)| *took)
        .max()
        .unwrap_or_default();
    assert!(slowest >= behind, "{slowest:?}");
    // The revoke waited behind all WRITERS slow writes, so it could not
    // have had the lock within LOCK_WAIT: it gave up then, long before the
    // line was done.
    assert!(matches!(revoke, Err(ChainError::Busy)), "{revoke:?}");
    assert!(
        revoke_took < LOCK_WAIT + std::time::Duration::from_secs(5),
        "the revoke waited {revoke_took:?}"
    );
    let ids = appended?
        .into_iter()
        .filter_map(|event| event.request_id)
        .filter(|id| id.len() == 5 && id.starts_with("r-1"))
        .count();
    assert_eq!(ids, usize::try_from(WRITERS).map_err(|e| e.to_string())?);
    assert_eq!(verdict?.verdict, Verdict::Intact);
    Ok(())
}

/// A record that takes authority away waits `LOCK_WAIT` for the chain's lock
/// over all its attempts together, not once per attempt. Its first attempt
/// (the opening check) waits 5 s behind a held reset; its second waits behind
/// another holder that keeps the lock 7 s. Each wait alone is under
/// `LOCK_WAIT`, but the record gives up with `Busy` about `LOCK_WAIT` after it
/// began, before that holder lets go.
#[test]
fn chain_a_prompt_record_waits_lock_wait_over_all_its_attempts() -> TestResult {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(5);
    const SECOND: std::time::Duration = std::time::Duration::from_secs(7);
    let dir = sandbox("prompt-record")?;
    let path = dir.join("audit-chain.jsonl");
    write(&path, 3)?;
    let lock_path = dir.join("audit-chain.jsonl.lock");
    let ready = crate::prepare_reset(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
    let revoke = {
        let writer = ChainWriter::open(&path, ORCELD_LOG).map_err(|e| e.to_string())?;
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = writer.append_waiting(draft(100), LockWait::Prompt);
            (started.elapsed(), result.map(drop))
        })
    };
    until("in line", || waiting_for_turn(&lock_path) == 1)?;
    let holder = {
        let given = path.clone();
        std::thread::spawn(move || -> TestResult {
            let ready = crate::prepare_reset(&given, ORCELD_LOG).map_err(|e| e.to_string())?;
            std::thread::sleep(SECOND);
            drop(ready);
            Ok(())
        })
    };
    until("both in line", || waiting_for_turn(&lock_path) == 2)?;
    std::thread::sleep(FIRST);
    drop(ready);
    let (took, result) = revoke.join().map_err(|_| "the revoke panicked")?;
    let held = holder.join().map_err(|_| "the holder panicked")?;
    let _ = std::fs::remove_dir_all(&dir);
    held?;
    assert!(matches!(result, Err(ChainError::Busy)), "{result:?}");
    assert!(took >= LOCK_WAIT, "{took:?}");
    assert!(took < FIRST + SECOND, "it waited {took:?}, per attempt");
    Ok(())
}
