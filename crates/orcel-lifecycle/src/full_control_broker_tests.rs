//! The scripted approval broker used by the `full_control` tests. Compiled
//! only into Windows and macOS test builds (see the `broker_tests` module
//! declaration in `full_control.rs`).

use orcel_approval::{ApprovalBroker, ApprovalDecision, ApprovalPrompt};

/// A broker that answers every STRONG prompt with one scripted decision and
/// records that it was asked; it never shows anything. For tests of
/// [`super::grant_approved`] only.
pub(super) struct ScriptedBroker {
    pub(super) decision: ApprovalDecision,
    pub(super) asked: std::rc::Rc<std::cell::Cell<bool>>,
}

impl ApprovalBroker for ScriptedBroker {
    fn request_token(
        &self,
        _prompt: &ApprovalPrompt,
    ) -> Result<orcel_approval::ApprovedToken, orcel_approval::ApprovalError> {
        unreachable!("the scripted broker answers `request` itself")
    }

    fn consume(
        &self,
        _token: &orcel_approval::ApprovedToken,
        _expected: &orcel_approval::ConsumeExpectation,
        _now_ms: u64,
    ) -> Result<(), orcel_approval::ApprovalError> {
        unreachable!("the scripted broker answers `request` itself")
    }

    fn request(
        &self,
        prompt: &ApprovalPrompt,
    ) -> Result<ApprovalDecision, orcel_approval::ApprovalError> {
        assert_eq!(prompt.approval_class, orcel_approval::ApprovalClass::Strong);
        self.asked.set(true);
        Ok(self.decision)
    }
}
