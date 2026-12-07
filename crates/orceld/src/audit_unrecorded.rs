//! `orceld audit-verify`'s plain-log check: the `DISPATCHED_UNRECORDED`
//! lines in the plain audit log (`audit.jsonl`).
//!
//! A request that only takes authority away (a lease revoke, a workspace's
//! trust revoke, the emergency revoke, the app API's `task.stop`) runs even
//! when its dispatch record cannot be written to the chain; the plain log
//! then gets a `DISPATCHED_UNRECORDED` line, synced to disk
//! (`AuditLogger::record_unrecorded_dispatch`). This module finds those
//! lines and reports them as their own finding, beside the chain's verdict:
//! an action ran that the chain has no dispatch record of. It never says the
//! chain is broken; whether it is stays the chain verifier's verdict.
//!
//! The log is read as orceld's other verifiers read files: the path is
//! opened as itself (a link or reparse point is refused, never followed),
//! only a regular file is read, at most [`MAX_PLAIN_LOG_BYTES`] of it (the
//! newest part), and at most [`MAX_LINE_BYTES`] of each line. Each entry
//! lists only the line's time, request id, session, workspace, capability
//! and operation, each cleaned and bounded; its target and caller are left
//! out. The plain log is not tamper-evident, so what is found is a lower
//! bound: a writer of the state folder can remove a line.

use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// The plain log's outcome word for a dispatch that ran unrecorded.
pub(crate) const OUTCOME: &str = "DISPATCHED_UNRECORDED";

/// Exit code of `orceld audit-verify` when the chain is intact (and, asked,
/// every receipt verifies and every intent has its receipt), but the plain
/// log has `DISPATCHED_UNRECORDED` lines.
pub(crate) const EXIT_DISPATCHED_UNRECORDED: i32 = 11;

/// The most bytes of the plain log read: its newest part, when it is larger.
pub(crate) const MAX_PLAIN_LOG_BYTES: u64 = 256 * 1024 * 1024;

/// The most bytes of one line read; a longer line is malformed (orceld's
/// own lines are far shorter: their fields are bounded when written).
pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024;

/// The most entries listed (the newest); all are counted.
pub(crate) const MAX_LISTED: usize = 100;

/// What the plain-log check found: the report section and whether the log
/// has an unrecorded dispatch (a line, or a malformed line naming one).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlainLogReport {
    pub value: Value,
    pub unrecorded: u64,
}

impl PlainLogReport {
    fn status(path: Option<&Path>, status: &str, note: impl Into<String>) -> Self {
        Self {
            value: json!({
                "path": path.map(|path| path.display().to_string()),
                "status": status,
                "note": note.into(),
            }),
            unrecorded: 0,
        }
    }
}

/// The plain log beside the chain at `chain`, when the chain's name is the
/// one orceld gives it (`<stem>-chain.jsonl` beside `<stem>.jsonl`).
pub(crate) fn plain_beside(chain: &Path) -> Option<PathBuf> {
    let name = chain.file_name()?.to_str()?;
    let stem = name.strip_suffix("-chain.jsonl")?;
    let plain = chain.with_file_name(format!("{stem}.jsonl"));
    (orcel_audit::chain_path_for(&plain) == chain).then_some(plain)
}

/// Checks the plain log at `path` (`None`: no plain log was named or found
/// beside the chain).
pub(crate) fn scan(path: Option<&Path>) -> PlainLogReport {
    let Some(path) = path else {
        return PlainLogReport::status(
            None,
            "not_checked",
            "no plain audit log beside the chain under the name orceld gives it; \
             pass --log <path> to check one",
        );
    };
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return PlainLogReport::status(
                Some(path),
                "missing",
                "the plain audit log does not exist; no DISPATCHED_UNRECORDED line can be checked",
            );
        }
        Err(error) => {
            return PlainLogReport::status(Some(path), "unreadable", format!("inspect: {error}"));
        }
        Ok(metadata) if crate::browser_broker::is_reparse(&metadata) => {
            return PlainLogReport::status(
                Some(path),
                "unreadable",
                "is a link or reparse point, which is not followed",
            );
        }
        Ok(metadata) if !metadata.is_file() => {
            return PlainLogReport::status(Some(path), "unreadable", "is not a regular file");
        }
        Ok(_) => {}
    }
    match read(path) {
        Ok(found) => found.report(path),
        Err(message) => PlainLogReport::status(Some(path), "unreadable", message),
    }
}

/// What the lines read hold.
#[derive(Debug, Default)]
struct Found {
    count: u64,
    entries: VecDeque<Value>,
    malformed: u64,
    malformed_naming: u64,
    bytes_read: u64,
    bytes_not_read: u64,
}

impl Found {
    fn report(self, path: &Path) -> PlainLogReport {
        let unrecorded = self.count + self.malformed_naming;
        let finding = if unrecorded == 0 {
            "no DISPATCHED_UNRECORDED line".to_owned()
        } else {
            format!(
                "{unrecorded} action(s) that take authority away (a revoke or a task stop) ran \
                 although their dispatch record could not be written to the audit chain \
                 (DISPATCHED_UNRECORDED in the plain log). This is not a break in the chain: \
                 the chain's own verdict is reported above. The plain log is not tamper-evident, \
                 so this count is a lower bound"
            )
        };
        let mut value = json!({
            "path": path.display().to_string(),
            "status": "checked",
            "dispatched_unrecorded": self.count,
            "entries": Vec::from(self.entries),
            "entries_listed_newest": MAX_LISTED,
            "malformed_lines": self.malformed,
            "malformed_lines_naming_dispatched_unrecorded": self.malformed_naming,
            "bytes_read": self.bytes_read,
            "finding": finding,
        });
        if self.bytes_not_read > 0 {
            if let Value::Object(map) = &mut value {
                map.insert("bytes_not_read".into(), Value::from(self.bytes_not_read));
                map.insert(
                    "note".into(),
                    Value::from(format!(
                        "only the newest {MAX_PLAIN_LOG_BYTES} bytes were read; \
                         older lines were not checked"
                    )),
                );
            }
        }
        PlainLogReport { value, unrecorded }
    }
}

/// Reads the regular file at `path`, opened as itself.
fn read(path: &Path) -> Result<Found, String> {
    let file =
        crate::live_sessions::open_no_follow(path).map_err(|error| format!("open: {error}"))?;
    // The file as opened: a link put in its place after the check above is
    // opened as itself and refused here.
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspect: {error}"))?;
    if crate::browser_broker::is_reparse(&metadata) || !metadata.is_file() {
        return Err("is not a regular file".to_owned());
    }
    let length = metadata.len();
    let start = length.saturating_sub(MAX_PLAIN_LOG_BYTES);
    let mut reader = BufReader::new(file);
    if start > 0 {
        reader
            .seek(SeekFrom::Start(start))
            .map_err(|error| format!("read: {error}"))?;
    }
    // Bounded to the length seen, also while orceld appends.
    let mut reader = reader.take(length - start);
    scan_lines(&mut reader, start > 0)
        .map(|mut found| {
            found.bytes_not_read = start;
            found
        })
        .map_err(|error| format!("read: {error}"))
}

/// One line as read.
enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// The next line of `reader` without its newline, at most [`MAX_LINE_BYTES`]
/// kept (a longer one is read to its end and is [`Line::TooLong`]); `None`
/// at the end.
fn next_line(reader: &mut impl BufRead, read: &mut u64) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let (used, ended) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            any = true;
            let (part, ended) = match available.iter().position(|byte| *byte == b'\n') {
                Some(at) => (at, true),
                None => (available.len(), false),
            };
            if !too_long {
                if line.len() + part > MAX_LINE_BYTES {
                    too_long = true;
                    line = Vec::new();
                } else {
                    line.extend_from_slice(&available[..part]);
                }
            }
            (if ended { part + 1 } else { part }, ended)
        };
        reader.consume(used);
        *read += used as u64;
        if ended {
            break;
        }
    }
    Ok(match (any, too_long) {
        (false, _) => None,
        (true, true) => Some(Line::TooLong),
        (true, false) => Some(Line::Text(line)),
    })
}

/// Counts and lists the `DISPATCHED_UNRECORDED` lines of `reader`.
/// `mid_line`: the reader starts inside a line, which is skipped.
fn scan_lines(reader: &mut impl BufRead, mid_line: bool) -> io::Result<Found> {
    let mut found = Found::default();
    let mut read = 0;
    if mid_line {
        next_line(reader, &mut read)?;
    }
    while let Some(line) = next_line(reader, &mut read)? {
        let bytes = match line {
            Line::TooLong => {
                found.malformed += 1;
                continue;
            }
            Line::Text(bytes) => bytes,
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(record)) => {
                if record.get("outcome").and_then(Value::as_str) == Some(OUTCOME) {
                    found.count += 1;
                    if found.entries.len() == MAX_LISTED {
                        found.entries.pop_front();
                    }
                    found.entries.push_back(entry(&record));
                }
            }
            _ => {
                found.malformed += 1;
                if contains(&bytes, OUTCOME.as_bytes()) {
                    found.malformed_naming += 1;
                }
            }
        }
    }
    found.bytes_read = read;
    Ok(found)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// One entry: the line's time and ids, cleaned and bounded (no target, no
/// caller, no policy revision).
fn entry(record: &Map<String, Value>) -> Value {
    let text = |name: &str| {
        record
            .get(name)
            .and_then(Value::as_str)
            .and_then(|text| crate::live_sessions::sanitize(text, orcel_audit::MAX_FIELD_CHARS))
    };
    json!({
        "timestamp_ms": record.get("timestamp_ms").and_then(Value::as_u64),
        "request_id": text("request_id"),
        "client_session_id": text("client_session_id"),
        "workspace_id": text("workspace_id"),
        "capability": text("capability"),
        "operation": text("operation"),
    })
}

/// A one-line notice for a person reading the terminal, when the log has
/// an unrecorded dispatch.
pub(crate) fn notice(report: &PlainLogReport) -> Option<String> {
    (report.unrecorded > 0).then(|| {
        format!(
            "{} DISPATCHED_UNRECORDED line(s) in the plain audit log: a revoke or task stop ran \
             without its dispatch record on the chain (listed under plain_log; the chain's \
             verdict is unchanged)",
            report.unrecorded
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcel_audit::AuditLogger;
    use orcel_contracts::RequestEnvelope;

    fn sandbox(label: &str) -> Result<PathBuf, String> {
        let dir = std::env::temp_dir().join(format!(
            "orceld-audit-unrecorded-{label}-{}-{}",
            std::process::id(),
            crate::browser_receipts::now_nanos()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn revoke(n: u64) -> RequestEnvelope {
        RequestEnvelope {
            version: 1,
            request_id: format!("r-{n}"),
            client_session_id: "s".into(),
            workspace_id: "w".into(),
            capability: "browser.lease.revoke".into(),
            operation: "revoke".into(),
            target: Some("SECRET-TARGET".into()),
            arguments: serde_json::json!({"lease": "SECRET-ARGUMENT"}),
        }
    }

    #[test]
    fn audit_unrecorded_none_one_and_several_lines() -> Result<(), String> {
        let dir = sandbox("counts")?;
        let plain = dir.join("audit.jsonl");
        let logger = AuditLogger::new(&plain).map_err(|e| e.to_string())?;
        logger
            .record(&revoke(1), "p1", "SUCCESS")
            .map_err(|e| e.to_string())?;
        let none = scan(Some(&plain));
        assert_eq!(none.value["status"], "checked", "{}", none.value);
        assert_eq!(none.value["dispatched_unrecorded"], 0);
        assert_eq!(none.unrecorded, 0);
        assert_eq!(notice(&none), None);

        logger
            .record_unrecorded_dispatch(&revoke(2), "p1", None)
            .map_err(|e| e.to_string())?;
        let one = scan(Some(&plain));
        assert_eq!(one.unrecorded, 1, "{}", one.value);
        let entry = &one.value["entries"][0];
        assert_eq!(entry["request_id"], "r-2");
        assert_eq!(entry["capability"], "browser.lease.revoke");
        assert_eq!(entry["operation"], "revoke");
        assert!(entry["timestamp_ms"].as_u64().is_some_and(|ms| ms > 0));
        let text = one.value.to_string();
        assert!(!text.contains("SECRET-TARGET"), "{text}");
        assert!(!text.contains("SECRET-ARGUMENT"), "{text}");
        assert!(notice(&one).is_some());

        for n in 3..6 {
            logger
                .record_unrecorded_dispatch(&revoke(n), "p1", None)
                .map_err(|e| e.to_string())?;
        }
        let several = scan(Some(&plain));
        assert_eq!(several.unrecorded, 4, "{}", several.value);
        assert_eq!(several.value["dispatched_unrecorded"], 4);
        assert_eq!(several.value["entries"][3]["request_id"], "r-5");
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn audit_unrecorded_listing_keeps_the_newest() -> Result<(), String> {
        let mut text = String::new();
        for n in 0..(MAX_LISTED + 5) {
            text.push_str(&format!(
                "{{\"timestamp_ms\":{n},\"request_id\":\"r-{n}\",\"outcome\":\"DISPATCHED_UNRECORDED\"}}\n"
            ));
        }
        let found = scan_lines(&mut text.as_bytes(), false).map_err(|e| e.to_string())?;
        assert_eq!(found.count, (MAX_LISTED + 5) as u64);
        assert_eq!(found.entries.len(), MAX_LISTED);
        assert_eq!(found.entries[0]["request_id"], "r-5");
        Ok(())
    }

    #[test]
    fn audit_unrecorded_malformed_lines_are_counted_not_trusted() -> Result<(), String> {
        let long = "x".repeat(MAX_LINE_BYTES + 1);
        let text = format!(
            "not json\n\n[1,2]\n{{\"outcome\":\"DISPATCHED_UNRECORDED\",\"request_id\":\"r-1\"\n\
             {long}\n{{\"outcome\":\"SUCCESS\"}}\n\
             {{\"outcome\":\"DISPATCHED_UNRECORDED\",\"request_id\":\"r\\u202e-2\\n\",\"timestamp_ms\":\"x\"}}\n\
             {{\"outcome\":\"DISPATCHED_UNRECORDED\""
        );
        let found = scan_lines(&mut text.as_bytes(), false).map_err(|e| e.to_string())?;
        // Two torn lines naming it, one plain text, one array, one too long.
        assert_eq!(found.malformed, 5);
        assert_eq!(found.malformed_naming, 2);
        assert_eq!(found.count, 1);
        // Control and direction characters are removed; a wrong type is null.
        assert_eq!(found.entries[0]["request_id"], "r-2");
        assert_eq!(found.entries[0]["timestamp_ms"], Value::Null);
        let report = found.report(Path::new("audit.jsonl"));
        assert_eq!(report.unrecorded, 3);
        assert_eq!(
            report.value["malformed_lines_naming_dispatched_unrecorded"],
            2
        );
        // Starting inside a line skips it.
        let found = scan_lines(
            &mut "UNRECORDED\"}\n{\"outcome\":\"SUCCESS\"}\n".as_bytes(),
            true,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!((found.count, found.malformed), (0, 0));
        Ok(())
    }

    #[test]
    fn audit_unrecorded_missing_absent_and_not_a_file() -> Result<(), String> {
        let dir = sandbox("missing")?;
        let missing = scan(Some(&dir.join("audit.jsonl")));
        assert_eq!(missing.value["status"], "missing");
        assert_eq!(missing.unrecorded, 0);
        let unnamed = scan(None);
        assert_eq!(unnamed.value["status"], "not_checked");
        let folder = scan(Some(&dir));
        assert_eq!(folder.value["status"], "unreadable");
        assert_eq!(folder.unrecorded, 0);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn audit_unrecorded_a_link_is_not_followed() -> Result<(), String> {
        let dir = sandbox("link")?;
        let real = dir.join("real.jsonl");
        std::fs::write(&real, "{\"outcome\":\"DISPATCHED_UNRECORDED\"}\n")
            .map_err(|e| e.to_string())?;
        let link = dir.join("audit.jsonl");
        std::os::unix::fs::symlink(&real, &link).map_err(|e| e.to_string())?;
        let report = scan(Some(&link));
        assert_eq!(report.value["status"], "unreadable", "{}", report.value);
        assert_eq!(report.unrecorded, 0);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn audit_unrecorded_plain_log_is_found_beside_its_chain() {
        let plain = Path::new("/state/audit.jsonl");
        let chain = orcel_audit::chain_path_for(plain);
        assert_eq!(plain_beside(&chain).as_deref(), Some(plain));
        // The chain's name keeps the stem only: an override such as
        // `custom.log` is named with --log.
        let custom = Path::new("/state/custom.log");
        assert_eq!(
            plain_beside(&orcel_audit::chain_path_for(custom)).as_deref(),
            Some(Path::new("/state/custom.jsonl"))
        );
        assert_eq!(plain_beside(Path::new("/state/other.jsonl")), None);
        assert_eq!(plain_beside(Path::new("/state/-chain.jsonl")), None);
    }
}
