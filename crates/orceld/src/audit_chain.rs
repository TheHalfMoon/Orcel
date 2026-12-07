//! WP1-03: orceld's hash-chained audit log.
//!
//! Every `AuditLogger` record is written first to the chain beside the
//! plain log (`orcel_audit::chain`), with no flag: it is an append-only log
//! and the plain log keeps its lines. This module gives the chain its
//! anchor holder, shares it with the browser broker's intents and receipts
//! (SG-000135 OB-05), and serves `orceld audit-verify`, which with
//! `--receipts` also verifies every browser receipt, its intent and its
//! evidence files (`browser_receipts.rs`), and in every run reports the
//! plain log's `DISPATCHED_UNRECORDED` lines (`audit_unrecorded.rs`).
//!
//! Anchors: every 32 events the chain asks [`ServiceAnchorer`], which asks
//! the installed authority service (SG-000132) to hold `(log, file id, seq,
//! digest)`; the service records it in its own chain and writes Event Log
//! event 4100 under its registered source. Where the service is absent or
//! refuses, the chain records a local marker that says `unanchored`; orceld
//! never calls its chain tamper-proof without the service.

use orcel_audit::{AnchorOutcome, Anchorer, ChainLink, ChainWriter, HeldState};
use orcel_authority::client::AuthorityClient;
use orcel_contracts::event::AnchorRef;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// What the receipts of the browser broker are chained to (set once at
/// start; `None` in tests and before start).
static CHAIN: OnceLock<Arc<ChainWriter>> = OnceLock::new();

/// orceld's chain, once [`install`] ran. Its one caller is the live browser
/// broker, which only the Windows development build compiles, so other builds
/// leave it unused (the release sweep keeps that feature's name to its listed files).
#[allow(dead_code)]
pub(crate) fn shared() -> Option<Arc<ChainWriter>> {
    CHAIN.get().cloned()
}

/// Gives `chain` its anchor holder and shares it for the browser broker.
pub(crate) fn install(chain: &Arc<ChainWriter>) {
    chain.set_anchorer(Arc::new(ServiceAnchorer));
    let _ = CHAIN.set(Arc::clone(chain));
}

/// The installed authority service, asked per anchor (it may be installed,
/// started or stopped while orceld runs).
pub(crate) struct ServiceAnchorer;

/// Who holds an anchor the service accepted, as the chain records it.
pub(crate) const SERVICE_HOLDER: &str =
    "Orcel authority service (its audit chain and Event Log event 4100)";

impl Anchorer for ServiceAnchorer {
    fn anchor(
        &self,
        anchor: &AnchorRef,
        link: Option<&ChainLink>,
        reset: Option<&str>,
    ) -> AnchorOutcome {
        let link = link.map(|link| orcel_authority::protocol::ChainLink {
            previous_file_id: link.previous_file_id.clone(),
            previous_head_seq: link.previous_head_seq,
            previous_head_digest: link.previous_head_digest.clone(),
        });
        let answer = AuthorityClient::installed()
            .and_then(|client| client.anchor(anchor, link, reset.map(str::to_owned)));
        outcome(answer)
    }

    /// What the installed service holds of this account's chain; `None`
    /// when the service is absent or does not answer (the chain is then
    /// unanchored and says so).
    fn held(&self, log: &str) -> Option<HeldState> {
        let answer = AuthorityClient::installed()
            .and_then(|client| client.anchor_status(log))
            .ok()?;
        Some(held_state_of(&answer))
    }
}

/// The held anchor in an `AnchorStatus` answer.
fn held_of(answer: &serde_json::Value) -> Option<AnchorRef> {
    serde_json::from_value(answer.get("held")?.clone()).ok()
}

/// The held anchor, or the owner reset record digest the next first file
/// must name, in an `AnchorStatus` answer.
fn held_state_of(answer: &serde_json::Value) -> HeldState {
    HeldState {
        anchor: held_of(answer),
        reset: answer["reset"]["event_digest"].as_str().map(str::to_owned),
    }
}

fn outcome(answer: Result<serde_json::Value, orcel_authority::AuthorityError>) -> AnchorOutcome {
    match answer {
        Ok(receipt) if receipt["anchored"] == true => AnchorOutcome::Anchored {
            by: SERVICE_HOLDER.to_owned(),
            receipt,
        },
        Ok(other) => AnchorOutcome::Unanchored {
            reason: format!("the authority service did not confirm the anchor: {other}"),
        },
        // A rule refusal (an unlinked file, a rewrite, a file the log left)
        // fails the chain closed; anything else leaves it unanchored.
        Err(error)
            if error
                .message
                .starts_with(orcel_authority::core::chain_anchor::REFUSED_PREFIX) =>
        {
            AnchorOutcome::Refused {
                reason: error.message,
            }
        }
        Err(error) => AnchorOutcome::Unanchored {
            reason: format!("authority service: {error}"),
        },
    }
}

/// The chain `orceld audit-verify` reads by default, and the plain audit
/// log it sits beside.
fn default_logs() -> Result<(PathBuf, PathBuf), String> {
    orcel_audit::default_audit_path()
        .map(|plain| (orcel_audit::chain_path_for(&plain), plain))
        .map_err(|error| format!("resolve the audit log: {error}"))
}

/// Exit codes of `orceld audit-verify`.
pub(crate) const EXIT_INTACT: i32 = 0;
pub(crate) const EXIT_USAGE: i32 = 2;
pub(crate) const EXIT_TORN_TAIL: i32 = 3;
pub(crate) const EXIT_BROKEN: i32 = 4;
pub(crate) const EXIT_MISSING: i32 = 5;
pub(crate) const EXIT_RECOVERED: i32 = 6;
pub(crate) const EXIT_TRUNCATED: i32 = 7;
pub(crate) const EXIT_RESET_BY_OWNER: i32 = 8;
// 9 and 10 are the receipt verifier's (`browser_receipts.rs`); 11, for
// `DISPATCHED_UNRECORDED` lines in the plain log, is `audit_unrecorded.rs`'s.

/// What `orceld audit-verify` was asked to check besides the chain.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReceiptOptions {
    /// `--log <path>`: the plain audit log whose `DISPATCHED_UNRECORDED`
    /// lines are reported (default: orceld's own with the default chain,
    /// else the one beside `--chain`).
    pub log: Option<PathBuf>,
    /// `--receipts`: every browser intent, receipt and evidence file.
    pub receipts: bool,
    /// `--receipt <sha256>`: also whether this receipt is in the chain.
    pub receipt: Option<String>,
    /// `--evidence <dir>`: the evidence folder (default: orceld's own).
    pub evidence: Option<PathBuf>,
}

/// The arguments after the command: `--chain <path>`, and for
/// `audit-verify` `--log <path>` and the receipt options. `None` for
/// anything else.
fn parse_args(command: &str, rest: &[String]) -> Option<(Option<PathBuf>, ReceiptOptions)> {
    let mut chain = None;
    let mut options = ReceiptOptions::default();
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--chain" if chain.is_none() => chain = Some(PathBuf::from(rest.next()?)),
            "--log" if command == "audit-verify" && options.log.is_none() => {
                options.log = Some(PathBuf::from(rest.next()?));
            }
            "--receipts" if command == "audit-verify" && !options.receipts => {
                options.receipts = true;
            }
            "--receipt" if command == "audit-verify" && options.receipt.is_none() => {
                let digest = rest.next()?;
                if !crate::browser_receipts::is_sha256(digest) {
                    return None;
                }
                options.receipts = true;
                options.receipt = Some(digest.clone());
            }
            "--evidence" if command == "audit-verify" && options.evidence.is_none() => {
                options.evidence = Some(PathBuf::from(rest.next()?));
                options.receipts = true;
            }
            _ => return None,
        }
    }
    Some((chain, options))
}

/// orceld's own evidence folder, beside the browser broker's sessions, if
/// it exists (read only: the verifier never creates it).
fn default_evidence() -> Option<PathBuf> {
    let dir = orcel_provider_browser::default_profile_root()
        .ok()?
        .join("live")
        .join("broker")
        .join("evidence");
    dir.is_dir().then_some(dir)
}

/// `orceld audit-verify [--chain <path>] [--log <path>] [--receipts]
/// [--receipt <sha256>] [--evidence <dir>]` verifies the chain (and, asked,
/// every browser receipt, its intent and its evidence files), reports the
/// plain log's `DISPATCHED_UNRECORDED` lines under `plain_log`, and prints
/// the report as JSON (with a one-line notice on stderr when there are
/// such lines); `orceld audit-move-aside [--chain <path>]` keeps a chain that does
/// not verify and opens a new file linked to its last verifiable record
/// (the operator's recovery when every dispatch is refused). `None` when
/// `args` is neither command.
pub(crate) fn run_cli(args: &[String]) -> Option<i32> {
    let command = args.first().map(String::as_str)?;
    if command != "audit-verify" && command != "audit-move-aside" {
        return None;
    }
    let usage = if command == "audit-verify" {
        "usage: orceld audit-verify [--chain <path>] [--log <path>] [--receipts] [--receipt <sha256>] [--evidence <dir>]"
    } else {
        "usage: orceld audit-move-aside [--chain <path>]"
    };
    let parsed = parse_args(command, args.get(1..).unwrap_or_default())
        .ok_or_else(|| usage.to_owned())
        .and_then(|(chain, mut options)| {
            let path = match chain {
                Some(chain) => {
                    if options.log.is_none() {
                        options.log = crate::audit_unrecorded::plain_beside(&chain);
                    }
                    chain
                }
                None => {
                    let (chain, plain) = default_logs()?;
                    if options.log.is_none() {
                        options.log = Some(plain);
                    }
                    chain
                }
            };
            Ok((path, options))
        });
    let (path, options) = match parsed {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("orceld {command}: {message}");
            return Some(EXIT_USAGE);
        }
    };
    let result = if command == "audit-verify" {
        verify_with_held(&path, ServiceAnchorer.held(orcel_audit::ORCELD_LOG))
            .and_then(|(text, code)| {
                if !options.receipts {
                    return Ok((text, code));
                }
                let evidence = options.evidence.clone().or_else(default_evidence);
                with_receipts(&path, text, code, evidence, options.receipt.as_deref())
            })
            .and_then(|(text, code)| with_plain_log(text, code, options.log.as_deref()))
    } else {
        move_aside(&path).map(|(text, code)| (text, code, None))
    };
    Some(match result {
        Ok((text, code, notice)) => {
            println!("{text}");
            if let Some(notice) = notice {
                eprintln!("orceld {command}: {notice}");
            }
            code
        }
        Err(message) => {
            eprintln!("orceld {command}: {message}");
            EXIT_USAGE
        }
    })
}

/// The chain report `text` with the receipt report under `receipts`, and
/// the exit code:
///
/// - the chain's own when it is broken or missing (4 or 5: nothing in it can
///   be trusted);
/// - else [`crate::browser_receipts::EXIT_RECEIPTS_BROKEN`] (9) when a
///   receipt, intent or evidence file does not verify, also over a chain
///   whose verdict is a torn tail, recovered, truncated or reset (3, 6, 7, 8);
/// - else the chain's own when it is not intact;
/// - else [`crate::browser_receipts::EXIT_RECEIPTS_UNRECORDED`] (10) when an
///   intent has no receipt.
///
/// `--receipt` reports whether the receipt lies at or below the last event
/// the authority service's held anchor covers (`last_verified_anchor_seq`).
pub(crate) fn with_receipts(
    path: &std::path::Path,
    text: String,
    code: i32,
    evidence: Option<PathBuf>,
    only: Option<&str>,
) -> Result<(String, i32), String> {
    let store = evidence.map(crate::browser_receipts::EvidenceStore::at);
    let mut value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("decode the report: {error}"))?;
    let anchored_through = value["last_verified_anchor_seq"].as_u64();
    let report =
        crate::browser_receipts::verify_receipts(path, store.as_ref(), only, anchored_through)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
    if let serde_json::Value::Object(map) = &mut value {
        map.insert("receipts".into(), report.value);
    }
    let code = match code {
        EXIT_BROKEN | EXIT_MISSING => code,
        _ if report.broken => crate::browser_receipts::EXIT_RECEIPTS_BROKEN,
        EXIT_INTACT if report.unrecorded => crate::browser_receipts::EXIT_RECEIPTS_UNRECORDED,
        other => other,
    };
    let text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("encode the report: {error}"))?;
    Ok((text, code))
}

/// The report `text` with the plain log's `DISPATCHED_UNRECORDED` lines
/// under `plain_log` (`audit_unrecorded.rs`), the exit code, and a notice
/// for stderr when there are such lines. They are their own finding, never a
/// break in the chain: the code becomes
/// [`crate::audit_unrecorded::EXIT_DISPATCHED_UNRECORDED`] (11) only when it
/// was [`EXIT_INTACT`]; every other code (3 to 10) wins, as it says more.
/// A plain log that is missing, not named or unreadable is reported under
/// `plain_log.status` and leaves the code as it was.
pub(crate) fn with_plain_log(
    text: String,
    code: i32,
    plain: Option<&std::path::Path>,
) -> Result<(String, i32, Option<String>), String> {
    let report = crate::audit_unrecorded::scan(plain);
    let mut value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("decode the report: {error}"))?;
    let notice = crate::audit_unrecorded::notice(&report);
    let code = match code {
        EXIT_INTACT if report.unrecorded > 0 => crate::audit_unrecorded::EXIT_DISPATCHED_UNRECORDED,
        other => other,
    };
    if let serde_json::Value::Object(map) = &mut value {
        map.insert("plain_log".into(), report.value);
    }
    let text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("encode the report: {error}"))?;
    Ok((text, code, notice))
}

/// Moves the chain at `path` aside and opens the linked file.
pub(crate) fn move_aside(path: &std::path::Path) -> Result<(String, i32), String> {
    let moved = orcel_audit::move_aside(path, orcel_audit::ORCELD_LOG)
        .map_err(|error| error.to_string())?;
    let text = serde_json::to_string_pretty(&serde_json::json!({
        "moved_to": moved.moved_to,
        "new_file_id": moved.file_id,
        "previous_file_id": moved.link.as_ref().map(|link| link.previous_file_id.clone()),
        "previous_head_seq": moved.link.as_ref().map(|link| link.previous_head_seq),
        "note": "the old file is kept beside the chain; the new file continues it from its \
                 last verifiable record (not a clean slate)",
    }))
    .map_err(|error| format!("encode the result: {error}"))?;
    Ok((text, EXIT_INTACT))
}

/// The report as JSON text and the exit code it earns, checked against
/// `held`, what the authority service holds (when it is present): its
/// anchor, so a chain replaced by a fresh file is Broken, not Intact; or,
/// after an owner reset, the reset record the file must start from.
pub(crate) fn verify_with_held(
    path: &std::path::Path,
    held: Option<HeldState>,
) -> Result<(String, i32), String> {
    let anchors: Vec<AnchorRef> = held
        .as_ref()
        .and_then(|held| held.anchor.clone())
        .into_iter()
        .collect();
    let reset = held.as_ref().and_then(|held| held.reset.as_deref());
    let report = orcel_audit::verify_with_holder(path, &anchors, reset)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    let code = match report.verdict {
        orcel_audit::Verdict::Intact => EXIT_INTACT,
        orcel_audit::Verdict::TornTail => EXIT_TORN_TAIL,
        orcel_audit::Verdict::Broken => EXIT_BROKEN,
        orcel_audit::Verdict::Missing => EXIT_MISSING,
        orcel_audit::Verdict::Recovered => EXIT_RECOVERED,
        orcel_audit::Verdict::Truncated => EXIT_TRUNCATED,
        orcel_audit::Verdict::ResetByOwner => EXIT_RESET_BY_OWNER,
    };
    let mut value =
        serde_json::to_value(&report).map_err(|error| format!("encode the report: {error}"))?;
    if let serde_json::Value::Object(map) = &mut value {
        map.insert(
            "held_anchor_source".into(),
            serde_json::Value::from(if !anchors.is_empty() || reset.is_some() {
                SERVICE_HOLDER
            } else {
                "none: the authority service is absent or holds no anchor of this chain; \
                 anchor records in the file are claims only"
            }),
        );
    }
    let text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("encode the report: {error}"))?;
    Ok((text, code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcel_audit::AuditLogger;
    use orcel_contracts::RequestEnvelope;
    use serde_json::{json, Value};

    fn verify(path: &std::path::Path) -> Result<(String, i32), String> {
        verify_with_held(path, None)
    }

    /// A holder that holds one anchor and answers it, as the service does.
    struct Holds(AnchorRef);

    impl Anchorer for Holds {
        fn anchor(
            &self,
            _anchor: &AnchorRef,
            _link: Option<&ChainLink>,
            _reset: Option<&str>,
        ) -> AnchorOutcome {
            AnchorOutcome::Unanchored {
                reason: "test".to_owned(),
            }
        }
        fn held(&self, _log: &str) -> Option<HeldState> {
            Some(HeldState {
                anchor: Some(self.0.clone()),
                reset: None,
            })
        }
    }

    /// Re-review: with the service holding an anchor, a chain deleted and
    /// reopened fresh verifies Broken, and after a restart every dispatch
    /// is refused (fail closed).
    #[test]
    fn audit_chain_a_deleted_chain_is_broken_and_refuses_dispatch_when_anchors_are_held(
    ) -> Result<(), String> {
        let dir = sandbox("deleted")?;
        let plain = dir.join("audit.jsonl");
        let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        let mut last = None;
        for n in 0..3 {
            last = Some(
                logger
                    .chain()
                    .append(orcel_audit::EventDraft::new(
                        orcel_contracts::event::AuditEventKind::Request,
                        json!({"n": n}),
                    ))
                    .map_err(|e| e.to_string())?,
            );
        }
        let held = last.ok_or("records")?.at;
        let chain = logger.chain().path().to_path_buf();
        let state = |anchor: AnchorRef| HeldState {
            anchor: Some(anchor),
            reset: None,
        };
        assert_eq!(
            verify_with_held(&chain, Some(state(held.clone())))?.1,
            EXIT_INTACT
        );
        std::fs::remove_file(&chain).map_err(|e| e.to_string())?;
        // A restarted orceld: a new logger whose anchor holder holds the
        // old file's anchor.
        let restarted = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        restarted
            .chain()
            .set_anchorer(std::sync::Arc::new(Holds(held.clone())));
        let refused = crate::audit_before_dispatch(&restarted, &request(7), "p1")
            .err()
            .ok_or("the dispatch should be refused")?;
        let error = refused.error.ok_or("an error")?;
        assert!(
            error.message.contains("does not continue"),
            "{}",
            error.message
        );
        let (text, code) = verify_with_held(&chain, Some(state(held)))?;
        // After an owner reset, a file that does not start from the reset
        // record is Broken too.
        let after_reset = HeldState {
            anchor: None,
            reset: Some("e".repeat(64)),
        };
        assert_eq!(verify_with_held(&chain, Some(after_reset))?.1, EXIT_BROKEN);
        assert_eq!(
            held_state_of(&json!({"held": null, "reset": {"event_digest": "abc"}})).reset,
            Some("abc".to_owned())
        );
        assert_eq!(code, EXIT_BROKEN, "{text}");
        assert!(text.contains("unlinked_file"));
        assert!(text.contains(SERVICE_HOLDER));
        // Without a held anchor the same file only verifies as claims.
        let (text, code) = verify(&chain)?;
        assert_eq!(code, EXIT_INTACT, "{text}");
        assert!(text.contains("claims only"));
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    fn sandbox(label: &str) -> Result<PathBuf, String> {
        let dir = std::env::temp_dir().join(format!(
            "orceld-audit-chain-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn request(n: u64) -> RequestEnvelope {
        RequestEnvelope {
            version: 1,
            request_id: format!("r-{n}"),
            client_session_id: "s".into(),
            workspace_id: "w".into(),
            capability: "fs.search".into(),
            operation: "search".into(),
            target: Some(".".into()),
            arguments: json!({"query": "SECRET-ARGUMENT"}),
        }
    }

    /// The verify command reports an intact chain, a torn tail, a broken
    /// chain and a missing one with their own exit codes.
    #[test]
    fn audit_chain_verify_cli_reports_each_verdict() -> Result<(), String> {
        let dir = sandbox("cli")?;
        let logger = AuditLogger::new(dir.join("audit.jsonl")).map_err(|e| e.to_string())?;
        for n in 0..3 {
            logger
                .record(&request(n), "p1", "SUCCESS")
                .map_err(|e| e.to_string())?;
        }
        let chain = logger.chain().path().to_path_buf();
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let (text, code) = verify(&chain)?;
        assert_eq!(code, EXIT_INTACT, "{text}");
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["verdict"], "intact");
        assert_eq!(report["events"], 4);
        assert!(report["tamper_evidence"]
            .as_str()
            .is_some_and(|text| text.starts_with("local marker only")));
        assert!(!text.contains("SECRET-ARGUMENT"));

        let original = std::fs::read_to_string(&chain).map_err(|e| e.to_string())?;
        std::fs::write(&chain, format!("{original}{{\"torn")).map_err(|e| e.to_string())?;
        assert_eq!(verify(&chain)?.1, EXIT_TORN_TAIL);
        std::fs::write(&chain, original.replacen("r-1", "r-9", 1)).map_err(|e| e.to_string())?;
        let (text, code) = verify(&chain)?;
        assert_eq!(code, EXIT_BROKEN, "{text}");
        assert_eq!(verify(&dir.join("absent.jsonl"))?.1, EXIT_MISSING);
        // The operator's recovery: the broken file is kept and a linked file
        // opens; the chain then verifies and accepts records again.
        let chain_arg = chain.display().to_string();
        assert_eq!(
            run_cli(&args(&["audit-move-aside", "--chain", &chain_arg])),
            Some(EXIT_INTACT)
        );
        let (text, code) = verify(&chain)?;
        assert_eq!(code, EXIT_INTACT, "{text}");
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["previous_head_seq"], 1, "the last verifiable record");
        // A new orceld continues the linked file (the logger above verified
        // records the new file does not keep, so it refuses).
        AuditLogger::new(dir.join("audit.jsonl"))
            .map_err(|e| e.to_string())?
            .record(&request(9), "p1", "SUCCESS")
            .map_err(|e| e.to_string())?;
        std::fs::write(&chain, original.replacen("r-1", "r-9", 1)).map_err(|e| e.to_string())?;

        assert_eq!(run_cli(&args(&["authority-status"])), None);
        assert_eq!(
            run_cli(&args(&["audit-verify", "--chain"])),
            Some(EXIT_USAGE)
        );
        assert_eq!(
            run_cli(&args(&["audit-verify", "--chain", &chain_arg])),
            Some(EXIT_BROKEN)
        );
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    /// Without the service the anchor is a local marker that says so; the
    /// service's answer is recorded only when it confirms.
    #[test]
    fn audit_chain_anchor_outcome_never_overclaims() {
        let absent = outcome(Err(orcel_authority::AuthorityError::unavailable(
            "the Orcel authority service is not installed",
        )));
        assert!(
            matches!(&absent, AnchorOutcome::Unanchored { reason } if reason.contains("not installed")),
            "{absent:?}"
        );
        let refused = outcome(Err(orcel_authority::AuthorityError::denied(format!(
            "{}the chain file does not link",
            orcel_authority::core::chain_anchor::REFUSED_PREFIX
        ))));
        assert!(
            matches!(refused, AnchorOutcome::Refused { .. }),
            "{refused:?}"
        );
        let rate = outcome(Err(orcel_authority::AuthorityError::denied(
            "more than 120 anchors of this log in a minute",
        )));
        assert!(matches!(rate, AnchorOutcome::Unanchored { .. }));
        assert_eq!(held_of(&json!({"held": null})), None);
        assert_eq!(
            held_of(&json!({"held": {"log": "orceld", "file_id": "a", "seq": 3, "digest": "b"}}))
                .map(|held| held.seq),
            Some(3)
        );
        let unconfirmed = outcome(Ok(json!({"anchored": false})));
        assert!(matches!(unconfirmed, AnchorOutcome::Unanchored { .. }));
        let held = outcome(Ok(
            json!({"anchored": true, "event_id": 4100, "authority_seq": 9}),
        ));
        assert!(
            matches!(&held, AnchorOutcome::Anchored { by, receipt } if by == SERVICE_HOLDER && receipt["authority_seq"] == 9),
            "{held:?}"
        );
    }

    /// The anchorer orceld installs reaches the installed service only; on
    /// a machine without it (every test runner) the 32nd event's anchor is
    /// recorded as unanchored, and the chain still verifies.
    #[test]
    fn audit_chain_anchor_without_the_service_is_a_local_marker() -> Result<(), String> {
        let dir = sandbox("anchor")?;
        let chain = Arc::new(
            ChainWriter::open(dir.join("audit-chain.jsonl"), orcel_audit::ORCELD_LOG)
                .map_err(|e| e.to_string())?,
        );
        chain.set_anchorer(Arc::new(ServiceAnchorer));
        let mut anchored = None;
        for n in 0..orcel_contracts::event::ANCHOR_INTERVAL_EVENTS {
            let appended = chain
                .append(orcel_audit::EventDraft::new(
                    orcel_contracts::event::AuditEventKind::Request,
                    json!({"n": n}),
                ))
                .map_err(|e| e.to_string())?;
            if appended.anchor.is_some() {
                anchored = appended.anchor;
            }
        }
        match anchored {
            Some(Ok(AnchorOutcome::Unanchored { .. })) => {}
            // A runner with the service installed and orceld trusted.
            Some(Ok(AnchorOutcome::Anchored { by, .. })) => assert_eq!(by, SERVICE_HOLDER),
            other => return Err(format!("no anchor outcome: {other:?}")),
        }
        let report = orcel_audit::verify_file(chain.path()).map_err(|e| e.to_string())?;
        assert_eq!(report.verdict, orcel_audit::Verdict::Intact);
        assert_eq!(report.anchors_local + report.anchors_claimed, 1);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    /// The policy protects the chain beside an audit override by the same
    /// naming rule the chain writer uses.
    #[test]
    fn wp103_policy_protects_the_chain_beside_an_audit_override() {
        for plain in ["/a/audit.jsonl", "/a/custom.log", "/a/x"] {
            let plain = std::path::Path::new(plain);
            assert_eq!(
                orcel_policy::protected_state::audit_chain_beside(plain),
                orcel_audit::chain_path_for(plain)
            );
        }
    }
    /// Spec 4.8 write before dispatch: the guard writes the dispatch record
    /// first, and a chain that cannot be written refuses the request with
    /// nothing dispatched (the refusal is still in the plain log).
    #[test]
    fn audit_chain_dispatch_is_refused_when_the_record_fails() -> Result<(), String> {
        let dir = sandbox("before-dispatch")?;
        let plain = dir.join("audit.jsonl");
        let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        crate::audit_before_dispatch(&logger, &request(1), "p1")
            .map_err(|refused| format!("{:?}", refused.error))?;
        let chain = logger.chain().path().to_path_buf();
        let text = std::fs::read_to_string(&chain).map_err(|e| e.to_string())?;
        assert!(text.contains("\"kind\":\"dispatch\""), "{text}");
        assert!(text.contains("before_dispatch"));
        std::fs::write(&chain, text.replacen("r-1", "r-7", 1)).map_err(|e| e.to_string())?;
        let fresh = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        let refused = crate::audit_before_dispatch(&fresh, &request(2), "p1")
            .err()
            .ok_or("the dispatch should be refused")?;
        let error = refused.error.ok_or("an error")?;
        assert_eq!(error.code, orcel_contracts::FailureCode::InternalError);
        assert!(
            error.message.contains("nothing was dispatched"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("audit-move-aside"),
            "{}",
            error.message
        );
        let plain_text = std::fs::read_to_string(&plain).map_err(|e| e.to_string())?;
        assert!(plain_text.contains("AUDIT_REFUSED"), "{plain_text}");
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    /// Review: a revoke that ran although its dispatch record could not be
    /// written reports its real result and is `DISPATCHED_UNRECORDED` in the
    /// plain log, never an internal error.
    #[test]
    fn audit_chain_an_unrecorded_revoke_reports_its_real_result() -> Result<(), String> {
        let dir = sandbox("unrecorded")?;
        let plain = dir.join("audit.jsonl");
        let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        logger
            .record(&request(1), "p1", "SUCCESS")
            .map_err(|e| e.to_string())?;
        let chain = logger.chain().path().to_path_buf();
        let text = std::fs::read_to_string(&chain).map_err(|e| e.to_string())?;
        std::fs::write(&chain, text.replacen("r-1", "r-8", 1)).map_err(|e| e.to_string())?;
        let broken = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        let revoke = RequestEnvelope {
            capability: "browser.lease.revoke".into(),
            operation: "revoke".into(),
            ..request(2)
        };
        assert!(broken.record_dispatch(&revoke, "p1").is_err());
        let response =
            crate::finish_unrecorded(&broken, revoke, "p1", Ok(json!({"revoked": ["bl-1"]})));
        assert!(response.error.is_none(), "{:?}", response.error);
        let plain_text = std::fs::read_to_string(&plain).map_err(|e| e.to_string())?;
        assert!(plain_text.contains("DISPATCHED_UNRECORDED"), "{plain_text}");
        // `audit-verify` lists it beside the chain's verdict; a broken
        // chain keeps its own exit code.
        let (text, code) = verify(&chain)?;
        let (text, code, notice) = with_plain_log(text, code, Some(&plain))?;
        assert_eq!(code, EXIT_BROKEN, "{text}");
        assert!(notice.is_some());
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["verdict"], "broken");
        assert_eq!(report["plain_log"]["dispatched_unrecorded"], 1);
        assert_eq!(report["plain_log"]["entries"][0]["request_id"], "r-2");
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    /// Follow-up of the take-away review: `audit-verify` reports the plain
    /// log's `DISPATCHED_UNRECORDED` lines as their own finding. With the
    /// chain intact the exit code is 11, not 0, and the verdict stays
    /// `intact`; with none, or no plain log, it is 0.
    #[test]
    fn audit_chain_verify_reports_unrecorded_dispatches() -> Result<(), String> {
        let dir = sandbox("verify-unrecorded")?;
        let plain = dir.join("audit.jsonl");
        let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        logger
            .record(&request(1), "p1", "SUCCESS")
            .map_err(|e| e.to_string())?;
        let chain = logger.chain().path().to_path_buf();
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let chain_arg = chain.display().to_string();
        assert_eq!(
            run_cli(&args(&["audit-verify", "--chain", &chain_arg])),
            Some(EXIT_INTACT)
        );
        let (text, code) = verify(&chain)?;
        let (text, code, notice) = with_plain_log(text, code, Some(&plain))?;
        assert_eq!(code, EXIT_INTACT, "{text}");
        assert_eq!(notice, None);
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["plain_log"]["status"], "checked");
        assert_eq!(report["plain_log"]["dispatched_unrecorded"], 0);

        let revoke = |n: u64| RequestEnvelope {
            capability: "workspace.trust.revoke".into(),
            operation: "revoke".into(),
            ..request(n)
        };
        for n in 2..5 {
            logger
                .record_unrecorded_dispatch(&revoke(n), "p1", None)
                .map_err(|e| e.to_string())?;
        }
        // The plain log is found beside `--chain`, or named with `--log`.
        assert_eq!(
            run_cli(&args(&["audit-verify", "--chain", &chain_arg])),
            Some(crate::audit_unrecorded::EXIT_DISPATCHED_UNRECORDED)
        );
        let plain_arg = plain.display().to_string();
        assert_eq!(
            run_cli(&args(&[
                "audit-verify",
                "--log",
                &plain_arg,
                "--chain",
                &chain_arg
            ])),
            Some(crate::audit_unrecorded::EXIT_DISPATCHED_UNRECORDED)
        );
        let (text, code) = verify(&chain)?;
        let (text, code, notice) = with_plain_log(text, code, Some(&plain))?;
        assert_eq!(
            code,
            crate::audit_unrecorded::EXIT_DISPATCHED_UNRECORDED,
            "{text}"
        );
        assert!(notice.is_some_and(|notice| notice.starts_with("3 DISPATCHED_UNRECORDED")));
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["verdict"], "intact", "not a break in the chain");
        assert_eq!(report["plain_log"]["dispatched_unrecorded"], 3);
        assert_eq!(
            report["plain_log"]["entries"][0]["capability"],
            "workspace.trust.revoke"
        );
        assert!(!text.contains("SECRET-ARGUMENT"));

        // A plain log that is missing leaves the code as the chain's.
        let absent = dir.join("absent.jsonl").display().to_string();
        assert_eq!(
            run_cli(&args(&[
                "audit-verify",
                "--chain",
                &chain_arg,
                "--log",
                &absent
            ])),
            Some(EXIT_INTACT)
        );
        let (text, code) = verify(&chain)?;
        let (text, _, _) = with_plain_log(text, code, Some(&dir.join("absent.jsonl")))?;
        let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        assert_eq!(report["plain_log"]["status"], "missing");
        // `--log` twice, or without a path, is a usage error.
        assert_eq!(run_cli(&args(&["audit-verify", "--log"])), Some(EXIT_USAGE));
        assert_eq!(
            run_cli(&args(&[
                "audit-verify",
                "--log",
                &plain_arg,
                "--log",
                &plain_arg
            ])),
            Some(EXIT_USAGE)
        );
        // `audit-move-aside` takes no `--log`.
        assert_eq!(
            run_cli(&args(&["audit-move-aside", "--log", &plain_arg])),
            Some(EXIT_USAGE)
        );
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }
    /// Review: revokes, the emergency revoke and nothing else are recorded
    /// as taking authority away, so their records wait for the chain's lock
    /// only a short fixed time (`orcel_audit::LockWait::Prompt`).
    #[test]
    fn audit_chain_revokes_take_authority_away() {
        let shaped = |capability: &str, operation: &str| RequestEnvelope {
            capability: capability.into(),
            operation: operation.into(),
            ..request(1)
        };
        for (capability, operation) in [
            ("browser.lease.revoke", "revoke"),
            ("remote.lease.revoke", "revoke"),
            ("workspace.trust.revoke", "revoke"),
            ("trust.revoke_emergency", "revoke"),
        ] {
            assert!(
                crate::takes_authority_away(&shaped(capability, operation)),
                "{capability}"
            );
        }
        for (capability, operation) in [
            ("fs.search", "search"),
            ("workspace.trust.grant", "grant"),
            ("browser.lease.list", "list"),
            ("remote.lease.revoke", "list"),
        ] {
            assert!(
                !crate::takes_authority_away(&shaped(capability, operation)),
                "{capability}"
            );
        }
    }

    /// The code of the function `name` in `source` (comments left out, CRLF
    /// read as LF), up to the first line that closes a top-level item.
    fn code_of(source: &str, name: &str) -> Result<String, String> {
        let source = source.replace("\r\n", "\n");
        let start = source
            .find(&format!("fn {name}("))
            .ok_or_else(|| format!("no fn {name}"))?;
        let rest = &source[start..];
        let end = rest
            .find("\n}\n")
            .ok_or_else(|| format!("fn {name} has no end"))?;
        Ok(rest[..end]
            .lines()
            .map(|line| line.split("//").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n"))
    }

    /// Review: every request that only takes authority away runs through
    /// `run_taking_away`, whose records use the short waits, before any
    /// `audit_before_dispatch` that would refuse it; and the app API's
    /// `task.stop` records with the short waits too. Taking any of that away
    /// fails here.
    #[test]
    fn audit_chain_take_aways_are_wired_to_the_short_wait() -> Result<(), String> {
        let main = include_str!("sg000039_main.rs");
        let app = include_str!("app_api.rs");
        let run = code_of(main, "run_taking_away")?;
        assert!(run.contains(".taking_authority_away()"), "{run}");
        assert!(run.contains("LockWait::Brief"), "{run}");
        let stop = code_of(app, "audit_stop")?;
        assert!(stop.contains(".taking_authority_away()"), "{stop}");
        assert!(stop.contains("LockWait::Brief"), "{stop}");
        assert!(stop.contains(".record_unrecorded_dispatch("), "{stop}");
        // In `handle_envelope` the take-away is remote lease management; what
        // comes before it serves other capabilities.
        for (handler, from) in [
            ("handle_browser_lease", ""),
            (
                "handle_envelope",
                "if remote_lease::is_lease_management(&request.capability) {",
            ),
            ("handle_request", ""),
        ] {
            let code = code_of(main, handler)?;
            let at = code
                .find(from)
                .ok_or_else(|| format!("{handler}: no {from}"))?;
            let section = &code[at..];
            let routed = section
                .find("if takes_authority_away(&request) {")
                .ok_or_else(|| format!("{handler} does not route its revokes"))?;
            let run = section
                .find("run_taking_away(")
                .ok_or_else(|| format!("{handler} does not call run_taking_away"))?;
            let refused = section
                .find("audit_before_dispatch(")
                .unwrap_or(section.len());
            assert!(
                routed < run && run < refused,
                "{handler}: a revoke could reach audit_before_dispatch first"
            );
        }
        Ok(())
    }

    /// Every call to a dispatch function (any `dispatch*` function or
    /// `authorize_enrollment`) inside one of orceld's request entry points
    /// (any `handle_*` function), discovered by scanning the source, is
    /// preceded by the write-before-dispatch guard in the same function. A
    /// new entry point or call site without it fails here.
    #[test]
    fn audit_chain_every_dispatch_site_writes_its_record_first() {
        let main = include_str!("sg000039_main.rs");
        let report = include_str!("report_task.rs");
        let mut found = 0;
        for (file, source) in [("sg000039_main.rs", main), ("report_task.rs", report)] {
            let production = source
                .split("\n#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or_default();
            let mut function = String::new();
            let mut body: Vec<&str> = Vec::new();
            for line in production.lines() {
                let top = ["fn ", "pub fn ", "pub(crate) fn ", "pub(super) fn "]
                    .iter()
                    .find_map(|prefix| line.strip_prefix(prefix));
                if let Some(rest) = top {
                    function = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    body.clear();
                }
                if function.starts_with("handle_") {
                    for call in dispatch_calls(line) {
                        found += 1;
                        let recent = &body[body.len().saturating_sub(12)..];
                        // `run_taking_away` writes the record first too.
                        assert!(
                            recent.iter().any(|line| line.contains("audit_before_dispatch(")
                                || line.contains("run_taking_away(")),
                            "{file}: {function} calls {call} without writing its dispatch record first"
                        );
                    }
                }
                body.push(line);
            }
        }
        assert!(
            found >= 8,
            "only {found} dispatch sites were found; the scan is broken"
        );
    }

    /// The dispatch functions `line` calls (not defines).
    fn dispatch_calls(line: &str) -> Vec<String> {
        let code = line.split("//").next().unwrap_or_default();
        let mut calls = Vec::new();
        let mut word = String::new();
        let mut previous = String::new();
        for c in code.chars().chain(std::iter::once(' ')) {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
                continue;
            }
            if !word.is_empty() {
                if c == '('
                    && previous != "fn"
                    && (word.starts_with("dispatch") || word == "authorize_enrollment")
                {
                    calls.push(word.clone());
                }
                previous = std::mem::take(&mut word);
            }
        }
        calls
    }
}
