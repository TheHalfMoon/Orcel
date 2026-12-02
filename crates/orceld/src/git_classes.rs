//! Founder decision of 2026-12-02: Git restored in separately authorized
//! operation classes (`orcel_provider_git::classes`).
//!
//! Two things happen here for every Git request, Safe mode (`git.*`) and
//! Full Control (`fc.git`) alike:
//!
//! - [`gate`]: before any remote-session lease, policy, approval or journal
//!   step, the request's class is found and a class that is not offered
//!   (merge, destructive) or a Git request that names no class is refused;
//! - [`evidence`]: after it ran, the execution evidence (class, scope,
//!   approval rule, outcome, the refs and object ids Git reported and a
//!   digest of the whole result) is written to orceld's hash-chained audit
//!   log, before the outcome record, so the chain holds what Git did and not
//!   only that a request was made.

use orcel_contracts::{FailureCode, RequestEnvelope};
use orcel_provider_fs::ProviderError;
use orcel_provider_git::{request_class, ClassApproval, GitOperationClass};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The evidence record's own name in the chain's `detail.source`.
pub(crate) const SOURCE: &str = "orcel.git-execution/1";

/// The result fields copied into the evidence: refs, object ids and the
/// names Git reported. Paths, diffs, messages and URLs are not copied; the
/// digest covers them.
const EVIDENCE_FIELDS: &[&str] = &[
    "head",
    "previous_head",
    "parent",
    "branch",
    "created",
    "source_ref",
    "destination_ref",
    "source_id",
    "prior",
    "result",
    "policy_id",
    "truncated",
    "staged",
];

/// The longest field value the evidence keeps.
const MAX_FIELD_CHARS: usize = 256;

/// Whether the request is a Git request at all (`git.*` or `fc.git`).
pub(crate) fn is_git(request: &RequestEnvelope) -> bool {
    request.capability.starts_with("git.") || request.capability == "fc.git"
}

/// The class of a Git request, or the refusal: a Git request that names no
/// Git operation Orcel offers, or one of a class that is not offered.
/// `None` for a request that is not a Git request.
pub(crate) fn gate(request: &RequestEnvelope) -> Option<Result<GitOperationClass, ProviderError>> {
    if !is_git(request) {
        return None;
    }
    Some(
        match request_class(&request.capability, &request.operation) {
            None => Err(ProviderError::new(
                FailureCode::CapabilityDenied,
                format!(
                    "{}/{} is not a Git operation Orcel offers",
                    request.capability, request.operation
                ),
            )),
            Some(class) => class
                .require_offered()
                .map(|()| class)
                .map_err(|error| ProviderError::new(error.code, error.message)),
        },
    )
}

fn approval_name(approval: ClassApproval) -> &'static str {
    match approval {
        ClassApproval::None => "none",
        ClassApproval::EveryCall => "os_dialog_every_call",
        ClassApproval::NotOffered => "not_offered",
    }
}

/// The Git capability as it is, for `workspace.get`: whether the pinned Git
/// program was found (review of #885: nothing is offered without it), and
/// each class with its scope, whether it is offered and how it is approved.
pub(crate) fn capability() -> Value {
    capability_with(
        orcel_provider_git::git_program()
            .map(|_| ())
            .map_err(|error| error.message),
    )
}

fn capability_with(program: Result<(), String>) -> Value {
    let available = program.is_ok();
    json!({
        "available": available,
        "reason": program.err(),
        "classes": GitOperationClass::ALL
            .iter()
            .map(|class| {
                json!({
                    "scope": class.scope(),
                    "offered": available && class.offered(),
                    "approval": approval_name(class.approval()),
                })
            })
            .collect::<Vec<_>>(),
    })
}

fn bounded(text: &str) -> String {
    text.chars().take(MAX_FIELD_CHARS).collect()
}

/// The chain event for one Git request that reached its class's dispatch.
pub(crate) fn evidence(
    request: &RequestEnvelope,
    class: GitOperationClass,
    result: &Result<Value, ProviderError>,
) -> orcel_audit::EventDraft {
    let mut reported = Map::new();
    let (outcome, state, digest) = match result {
        Ok(value) => {
            // `fc.git` answers with the worker's result inside.
            let fields = value.get("result").filter(|inner| inner.is_object());
            let source = fields.unwrap_or(value);
            for name in EVIDENCE_FIELDS {
                match source.get(*name) {
                    Some(Value::String(text)) => {
                        reported.insert((*name).to_owned(), Value::String(bounded(text)));
                    }
                    Some(Value::Bool(flag)) => {
                        reported.insert((*name).to_owned(), Value::Bool(*flag));
                    }
                    _ => {}
                }
            }
            let canonical = serde_json::to_vec(value).unwrap_or_default();
            (
                "completed".to_owned(),
                Some(orcel_contracts::ExecutionState::Completed),
                Some(hex(&Sha256::digest(&canonical))),
            )
        }
        Err(error) => (
            serde_json::to_value(&error.code)
                .ok()
                .and_then(|code| code.as_str().map(str::to_owned))
                .unwrap_or_else(|| "FAILED".to_owned()),
            None,
            None,
        ),
    };
    orcel_audit::EventDraft {
        request_id: Some(bounded(&request.request_id)),
        principal_id: Some(bounded(&request.client_session_id)),
        capability: Some(bounded(&request.capability)),
        operation: Some(bounded(&request.operation)),
        state,
        ..orcel_audit::EventDraft::new(
            orcel_contracts::event::AuditEventKind::State,
            json!({
                "source": SOURCE,
                "class": class.scope(),
                "approval": approval_name(class.approval()),
                "outcome": outcome,
                "reported": Value::Object(reported),
                "result_sha256": digest,
            }),
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcel_contracts::INTERNAL_PROTOCOL_VERSION;

    fn request(capability: &str, operation: &str) -> RequestEnvelope {
        RequestEnvelope {
            version: INTERNAL_PROTOCOL_VERSION,
            request_id: "r-1".to_owned(),
            client_session_id: "s-1".to_owned(),
            workspace_id: "w".to_owned(),
            capability: capability.to_owned(),
            operation: operation.to_owned(),
            target: Some(".".to_owned()),
            arguments: Value::Null,
        }
    }

    #[test]
    fn every_offered_class_passes_the_gate_and_the_others_are_refused() {
        use GitOperationClass::*;
        for (capability, operation, class) in [
            ("git.status", "status", Read),
            ("git.diff", "diff", Read),
            ("git.log", "log", Read),
            ("git.fetch.preview", "preview", Read),
            ("git.push.preview", "preview", Read),
            ("fc.git", "git_status", Read),
            ("git.stage", "stage", WorkspaceModification),
            ("git.unstage", "unstage", WorkspaceModification),
            ("git.branch.create", "create", WorkspaceModification),
            ("fc.git", "git_add", WorkspaceModification),
            ("git.commit", "commit", Commit),
            ("fc.git", "git_commit", Commit),
            ("git.push", "push", Push),
            ("git.fetch", "fetch", Push),
        ] {
            let gated = gate(&request(capability, operation)).expect("a Git request");
            assert_eq!(gated.ok(), Some(class), "{capability}/{operation}");
        }
        for (capability, operation) in [
            ("git.merge", "merge"),
            ("git.pull", "pull"),
            ("git.push", "force-push"),
            ("git.push", "delete"),
            ("git.reset", "hard"),
            ("git.clean", "clean"),
            ("git.branch.delete", "delete"),
            ("git.rebase", "rebase"),
            ("git.history", "rewrite"),
            ("git.shell", "run"),
            ("git.status", "run"),
            ("fc.git", "git_reset"),
        ] {
            let refused = gate(&request(capability, operation))
                .expect("a Git request")
                .unwrap_err();
            assert_eq!(
                refused.code,
                FailureCode::CapabilityDenied,
                "{capability}/{operation}"
            );
        }
        assert!(gate(&request("fs.read", "read")).is_none());
        assert!(gate(&request("fc.fs", "read_text")).is_none());
    }

    #[test]
    fn the_evidence_names_the_class_and_what_git_reported() {
        let ok: Result<Value, ProviderError> = Ok(json!({
            "repository_root": "C:/private/path",
            "previous_head": "a".repeat(40),
            "head": "b".repeat(40),
            "branch": "main",
            "parent": "a".repeat(40),
            "message": "not copied",
        }));
        let draft = evidence(
            &request("git.commit", "commit"),
            GitOperationClass::Commit,
            &ok,
        );
        assert_eq!(draft.kind, orcel_contracts::event::AuditEventKind::State);
        assert_eq!(
            draft.state,
            Some(orcel_contracts::ExecutionState::Completed)
        );
        assert_eq!(draft.detail["source"], SOURCE);
        assert_eq!(draft.detail["class"], "git.commit");
        assert_eq!(draft.detail["approval"], "os_dialog_every_call");
        assert_eq!(draft.detail["outcome"], "completed");
        assert_eq!(draft.detail["reported"]["head"], "b".repeat(40));
        assert_eq!(draft.detail["reported"]["branch"], "main");
        let text = draft.detail.to_string();
        assert!(!text.contains("private"), "{text}");
        assert!(!text.contains("not copied"), "{text}");
        assert_eq!(
            draft.detail["result_sha256"].as_str().map(str::len),
            Some(64)
        );

        // Full Control's worker result is one level down.
        let worker: Result<Value, ProviderError> =
            Ok(json!({"result": {"head": "c".repeat(40), "branch": "dev"}}));
        let draft = evidence(
            &request("fc.git", "git_branch_create"),
            GitOperationClass::WorkspaceModification,
            &worker,
        );
        assert_eq!(draft.detail["reported"]["branch"], "dev");
        assert_eq!(draft.detail["class"], "git.workspace");

        let refused: Result<Value, ProviderError> = Err(ProviderError::new(
            FailureCode::ApprovalDenied,
            "the person did not approve",
        ));
        let draft = evidence(
            &request("git.push", "push"),
            GitOperationClass::Push,
            &refused,
        );
        assert_eq!(draft.detail["outcome"], "APPROVAL_DENIED");
        assert_eq!(draft.state, None);
        assert_eq!(draft.detail["result_sha256"], Value::Null);
        assert_eq!(draft.detail["class"], "git.push");
        let draft = evidence(&request("git.log", "log"), GitOperationClass::Read, &ok);
        assert_eq!(draft.detail["approval"], "none");
    }

    /// Review of #885: `workspace.get` reports the Git capability as it is.
    #[test]
    fn the_capability_report_names_each_class_as_it_is() {
        // As found here: CI installs Git where the pinned program is.
        let found = capability();
        assert_eq!(
            found["available"],
            orcel_provider_git::git_program().is_ok(),
            "{found}"
        );
        // Without the pinned Git program nothing is offered.
        let missing = capability_with(Err("no Git".to_owned()));
        assert_eq!(missing["available"], false);
        assert_eq!(missing["reason"], "no Git");
        assert!(missing["classes"]
            .as_array()
            .expect("classes")
            .iter()
            .all(|class| class["offered"] == false));
        let report = capability_with(Ok(()));
        assert_eq!(report["reason"], Value::Null);
        let classes = report["classes"].as_array().expect("classes");
        assert_eq!(classes.len(), 6);
        for (scope, offered, approval) in [
            ("git.read", true, "none"),
            ("git.workspace", true, "os_dialog_every_call"),
            ("git.commit", true, "os_dialog_every_call"),
            ("git.push", true, "os_dialog_every_call"),
            ("git.merge", false, "not_offered"),
            ("git.destructive", false, "not_offered"),
        ] {
            assert!(
                classes.iter().any(|class| class["scope"] == scope
                    && class["offered"] == offered
                    && class["approval"] == approval),
                "{scope}: {report}"
            );
        }
    }
}
