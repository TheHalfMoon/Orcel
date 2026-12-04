//! SG-000036 deterministic bounded coordinate execution tests.
//!
//! These tests use an injected fake adapter, so they prove lease grant,
//! single-use consumption, expiry, operation confinement, stale
//! fail-closed behavior, protected-surface exclusion, approval digest
//! shape, window confinement, element resolution, and control-pattern
//! selection deterministically on every platform without a live desktop.
//! The live click against a disposable Windows window is
//! `tests/uia_execute_live.rs` (CI, `ORCEL_UIA_EXECUTE_LIVE=1`); the native
//! in-process adapter still reports execution as unavailable instead of
//! fabricating it.

use super::*;
use std::cell::RefCell;
use std::collections::HashMap;

const WORKSPACE: &str = "execute-test-workspace";
const POLICY: &str = "sg-000036-v1";
const NOW: u64 = 1_000_000;

fn fake_process(pid: u32, exe: &str, generation: u64) -> NativeProcess {
    NativeProcess {
        pid,
        exe_name: format!("{exe}.exe"),
        exe_id: digest_hex(&format!("{UIA_SCHEMA}|exe|{exe}"), ID_HEX_CHARS),
        session_id: 1,
        session_verified: true,
        start_generation: generation,
        generation_source: "fake-adapter",
        signature: SignatureState::Unknown.into(),
    }
}

fn fake_window(hwnd: u64, title: &str, class: &str, nonce: u64) -> NativeWindow {
    NativeWindow {
        hwnd,
        title: title.to_owned(),
        class: class.to_owned(),
        visible: true,
        window_nonce: nonce,
    }
}

fn deterministic_image(hwnd: u64) -> CapturedImage {
    let width = 8u32;
    let height = 6u32;
    let mut bytes = Vec::with_capacity((width as usize) * (height as usize) * 4);
    for index in 0..(width as usize) * (height as usize) {
        let base = ((hwnd as usize) + index) & 0xFF;
        bytes.push(base as u8);
        bytes.push((base.wrapping_add(1)) as u8);
        bytes.push((base.wrapping_add(2)) as u8);
        bytes.push(255u8);
    }
    CapturedImage {
        width,
        height,
        bytes,
    }
}

#[derive(Default)]
struct FakeExecuteState {
    processes: Vec<NativeProcess>,
    windows_by_pid: HashMap<u32, Vec<NativeWindow>>,
    images_by_hwnd: HashMap<u64, CapturedImage>,
    clicks: Vec<(u64, u64, u64)>,
    clicked_targets: Vec<ExecuteTarget>,
    point_reads: Vec<(u64, u64, u64)>,
    element_at_point: Option<NativeElement>,
    /// The element's rectangle a point read reports; `None` covers the
    /// whole 8x6 fake frame.
    element_bounds: Option<FrameRect>,
    fail_execute: bool,
    stale_execute: bool,
}

fn fake_button(runtime_id: &str, patterns: &[&str]) -> NativeElement {
    NativeElement {
        runtime_id: runtime_id.to_owned(),
        control_type: "Button".to_owned(),
        automation_id: "ok".to_owned(),
        name: "OK".to_owned(),
        enabled: true,
        selected: false,
        toggled: false,
        scroll_horizontal_percent: 0,
        scroll_vertical_percent: 0,
        patterns: patterns.iter().map(|name| (*name).to_owned()).collect(),
        value: None,
        value_is_password: false,
        children: Vec::new(),
    }
}

#[derive(Default)]
struct FakeExecuteAdapter {
    state: RefCell<FakeExecuteState>,
}

impl FakeExecuteAdapter {
    fn with_process(pid: u32, exe: &str, generation: u64) -> Self {
        let adapter = Self::default();
        adapter
            .state
            .borrow_mut()
            .processes
            .push(fake_process(pid, exe, generation));
        adapter
    }

    fn set_windows(&self, pid: u32, windows: Vec<NativeWindow>) {
        self.state.borrow_mut().windows_by_pid.insert(pid, windows);
    }

    fn set_image(&self, hwnd: u64, image: CapturedImage) {
        self.state.borrow_mut().images_by_hwnd.insert(hwnd, image);
    }

    fn set_fail_execute(&self, fail: bool) {
        self.state.borrow_mut().fail_execute = fail;
    }

    fn set_stale_execute(&self, stale: bool) {
        self.state.borrow_mut().stale_execute = stale;
    }

    fn set_element_at_point(&self, element: Option<NativeElement>) {
        self.state.borrow_mut().element_at_point = element;
    }

    fn set_element_bounds(&self, bounds: FrameRect) {
        self.state.borrow_mut().element_bounds = Some(bounds);
    }

    fn click_count(&self) -> usize {
        self.state.borrow().clicks.len()
    }

    fn point_read_count(&self) -> usize {
        self.state.borrow().point_reads.len()
    }
}

impl UiaAdapter for FakeExecuteAdapter {
    fn list_processes(&self) -> Result<Vec<NativeProcess>, UiaError> {
        Ok(self.state.borrow().processes.clone())
    }

    fn list_windows(&self, pid: u32) -> Result<Vec<NativeWindow>, UiaError> {
        Ok(self
            .state
            .borrow()
            .windows_by_pid
            .get(&pid)
            .cloned()
            .unwrap_or_default())
    }

    fn read_tree(&self, _hwnd: u64) -> Result<Vec<NativeElement>, UiaError> {
        Ok(Vec::new())
    }

    fn capture_window(&self, hwnd: u64) -> Result<CapturedImage, UiaError> {
        self.state
            .borrow()
            .images_by_hwnd
            .get(&hwnd)
            .cloned()
            .ok_or_else(|| {
                UiaError::new(
                    FailureCode::ProviderUnavailable,
                    "no fake capture image is registered for this window",
                )
            })
    }

    fn element_at_point(&self, hwnd: u64, point: FramePoint) -> Result<PointElement, UiaError> {
        let mut state = self.state.borrow_mut();
        state.point_reads.push((hwnd, point.x, point.y));
        assert_eq!(
            (point.frame_width, point.frame_height),
            (8, 6),
            "the point carries its frame's size"
        );
        let bounds = state.element_bounds.unwrap_or(FrameRect {
            x: 0,
            y: 0,
            width: 8,
            height: 6,
        });
        let element = state.element_at_point.clone().ok_or_else(|| {
            UiaError::new(FailureCode::TargetStale, "fake: no element at the point")
        })?;
        Ok(PointElement { element, bounds })
    }

    fn execute_click(
        &self,
        hwnd: u64,
        point: FramePoint,
        target: &ExecuteTarget,
    ) -> Result<(), UiaError> {
        let (x, y) = (point.x, point.y);
        let mut state = self.state.borrow_mut();
        if state.fail_execute {
            return Err(UiaError::new(
                FailureCode::ProviderUnavailable,
                "fake execution broker is unavailable",
            ));
        }
        if state.stale_execute {
            // The host found another element at the point.
            return Err(UiaError::new(
                FailureCode::TargetStale,
                "fake: the element at the approved point is no longer the approved element",
            ));
        }
        state.clicks.push((hwnd, x, y));
        state.clicked_targets.push(target.clone());
        Ok(())
    }
}

fn setup_coord() -> (FakeExecuteAdapter, UiaRegistry, String, u64) {
    let adapter = FakeExecuteAdapter::with_process(4242, "notepad", 9001);
    adapter.set_windows(4242, vec![fake_window(100, "Document", "Notepad", 1)]);
    adapter.set_image(100, deterministic_image(100));
    adapter.set_element_at_point(Some(fake_button("42.100.7", &["Invoke"])));
    let mut registry = UiaRegistry::new();
    let list = registry.list_windows(&adapter, WORKSPACE, POLICY).unwrap();
    let window_id = list["windows"][0]["window_id"]
        .as_str()
        .expect("window id")
        .to_owned();
    let window_generation = list["windows"][0]["window_generation"]
        .as_u64()
        .expect("window generation");
    let capture = registry
        .capture_window(
            &adapter,
            &window_id,
            window_generation,
            "target-window",
            WORKSPACE,
            POLICY,
        )
        .unwrap();
    let frame_id = capture["frame_id"].as_str().expect("frame id").to_owned();
    let capture_generation = capture["capture_generation"]
        .as_u64()
        .expect("capture generation");
    let proposal = registry
        .propose_visual_target(
            &frame_id,
            capture_generation,
            VisualRegion {
                x: 1,
                y: 1,
                width: 4,
                height: 3,
            },
            WORKSPACE,
            POLICY,
        )
        .unwrap();
    let proposal_id = proposal["proposal_id"]
        .as_str()
        .expect("proposal id")
        .to_owned();
    let proposal_generation = proposal["proposal_generation"]
        .as_u64()
        .expect("proposal generation");
    let derived = registry
        .derive_coordinates(&proposal_id, proposal_generation, WORKSPACE, POLICY)
        .unwrap();
    let coord_id = derived["coord_id"].as_str().expect("coord id").to_owned();
    let derivation_generation = derived["derivation_generation"]
        .as_u64()
        .expect("derivation generation");
    (adapter, registry, coord_id, derivation_generation)
}

fn grant_unresolved(
    registry: &mut UiaRegistry,
    coord_id: &str,
    derivation_generation: u64,
) -> ExecuteBinding {
    registry
        .grant_input_lease(
            coord_id,
            derivation_generation,
            "click",
            WORKSPACE,
            POLICY,
            NOW,
        )
        .expect("lease grant")
}

/// Grants a lease and resolves its element, as dispatch does before it asks
/// for the approval.
fn grant(
    adapter: &FakeExecuteAdapter,
    registry: &mut UiaRegistry,
    coord_id: &str,
    derivation_generation: u64,
) -> ExecuteBinding {
    let binding = grant_unresolved(registry, coord_id, derivation_generation);
    registry
        .resolve_input_target(adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
        .expect("element resolution");
    binding
}

fn mint_coord(adapter: &FakeExecuteAdapter, registry: &mut UiaRegistry) -> (String, u64) {
    let list = registry.list_windows(adapter, WORKSPACE, POLICY).unwrap();
    let window_id = list["windows"][0]["window_id"]
        .as_str()
        .expect("window id")
        .to_owned();
    let window_generation = list["windows"][0]["window_generation"]
        .as_u64()
        .expect("window generation");
    let capture = registry
        .capture_window(
            adapter,
            &window_id,
            window_generation,
            "target-window",
            WORKSPACE,
            POLICY,
        )
        .unwrap();
    let frame_id = capture["frame_id"].as_str().expect("frame id").to_owned();
    let capture_generation = capture["capture_generation"]
        .as_u64()
        .expect("capture generation");
    let proposal = registry
        .propose_visual_target(
            &frame_id,
            capture_generation,
            VisualRegion {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
            },
            WORKSPACE,
            POLICY,
        )
        .unwrap();
    let proposal_id = proposal["proposal_id"]
        .as_str()
        .expect("proposal id")
        .to_owned();
    let proposal_generation = proposal["proposal_generation"]
        .as_u64()
        .expect("proposal generation");
    let derived = registry
        .derive_coordinates(&proposal_id, proposal_generation, WORKSPACE, POLICY)
        .unwrap();
    (
        derived["coord_id"].as_str().expect("coord id").to_owned(),
        derived["derivation_generation"]
            .as_u64()
            .expect("derivation generation"),
    )
}

#[test]
fn execute_shape_operation_and_lease_helpers_behave() {
    assert!(is_input_execute_shape("uia.input", "execute"));
    assert!(!is_input_execute_shape("uia.input", "keyboard"));
    assert!(!is_input_execute_shape("uia.input", "mouse"));
    assert!(!is_input_execute_shape("uia.input", "sendinput"));
    assert!(!is_input_execute_shape("uia.coordinates", "propose"));
    assert!(!is_input_execute_shape("uia.visual", "propose"));
    assert!(!is_input_execute_shape("uia.elevation", "request"));
    assert!(is_execute_operation("click"));
    assert!(!is_execute_operation("double-click"));
    assert!(!is_execute_operation("keyboard"));
    assert!(!is_execute_operation("drag"));
    assert!(!is_execute_operation(""));
    assert!(is_well_formed_lease_id("uia-lease-0123456789abcdef"));
    assert!(!is_well_formed_lease_id("uia-lease-0123456789ABCDEF"));
    assert!(!is_well_formed_lease_id("uia-lease-short"));
    assert!(!is_well_formed_lease_id("uia-coord-0123456789abcdef"));
    assert!(!is_well_formed_lease_id("caller-lease-1"));
    assert!(is_denied_uia_shape("uia.input", "keyboard"));
    assert!(is_denied_uia_shape("uia.input", "mouse"));
    assert!(is_denied_uia_shape("uia.input", "sendinput"));
    assert!(!is_denied_uia_shape("uia.input", "execute"));
    assert!(!is_allowed_uia_shape("uia.input", "execute"));
    assert_eq!(LEASE_TTL_MS, 60_000);
}

#[test]
fn happy_path_click_executes_once_with_lease_evidence() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    assert_eq!(binding.operation, "click");
    assert!(is_well_formed_lease_id(&binding.lease_id));
    assert_eq!(binding.lease_expires_at_ms, NOW + LEASE_TTL_MS);
    assert_eq!((binding.x, binding.y), (3, 2));
    assert_eq!(registry.lease_count(), 1);
    let result = registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap();
    assert_eq!(result["schema"], EXECUTE_SCHEMA);
    assert_eq!(result["action"], "execute");
    assert_eq!(result["operation"], "click");
    assert_eq!(result["lease_id"], binding.lease_id);
    assert_eq!(result["coord_id"], coord_id);
    assert_eq!(result["x"], 3);
    assert_eq!(result["y"], 2);
    assert_eq!(adapter.click_count(), 1);
    let clicks = adapter.state.borrow().clicks.clone();
    assert_eq!(clicks[0], (100, 3, 2));
    assert_eq!(registry.lease_consumed(&binding.lease_id), Some(true));
    for key in [
        "keyboard",
        "drag",
        "sendinput",
        "mouse",
        "lease_transfer",
        "pixels",
    ] {
        assert!(result.get(key).is_none(), "execution must not carry {key}");
    }
}

#[test]
fn replayed_lease_fails_closed_without_second_actuation() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap();
    let replay = registry.execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 2);
    assert_eq!(
        replay.expect_err("lease replay must fail").code,
        FailureCode::TargetStale
    );
    assert_eq!(adapter.click_count(), 1);
}

#[test]
fn non_click_operations_are_denied_without_minting_leases() {
    let (_adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    for operation in ["keyboard", "drag", "double-click", "wheel", "focus", ""] {
        let error = registry
            .grant_input_lease(
                &coord_id,
                derivation_generation,
                operation,
                WORKSPACE,
                POLICY,
                NOW,
            )
            .expect_err("non-click operation must fail");
        assert_eq!(error.code, FailureCode::CapabilityDenied);
    }
    assert_eq!(registry.lease_count(), 0);
}

#[test]
fn malformed_and_foreign_leases_fail_closed() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let malformed = registry.execute_input(&adapter, "not-a-lease", WORKSPACE, POLICY, NOW);
    assert_eq!(
        malformed.expect_err("malformed lease must fail").code,
        FailureCode::InvalidRequest
    );
    let forged = registry.execute_input(
        &adapter,
        "uia-lease-ffffffffffffffff",
        WORKSPACE,
        POLICY,
        NOW,
    );
    assert_eq!(
        forged.expect_err("foreign lease must fail").code,
        FailureCode::TargetStale
    );
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    let foreign_workspace = registry.execute_input(
        &adapter,
        &binding.lease_id,
        "other-workspace",
        POLICY,
        NOW + 1,
    );
    assert_eq!(
        foreign_workspace
            .expect_err("workspace drift must fail")
            .code,
        FailureCode::TargetStale
    );
    let drifted_policy = registry.execute_input(
        &adapter,
        &binding.lease_id,
        WORKSPACE,
        "sg-000035-v1",
        NOW + 1,
    );
    assert_eq!(
        drifted_policy.expect_err("policy drift must fail").code,
        FailureCode::TargetStale
    );
    assert_eq!(adapter.click_count(), 0);
}

#[test]
fn expired_lease_fails_closed_and_is_swept() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    let expired = registry.execute_input(
        &adapter,
        &binding.lease_id,
        WORKSPACE,
        POLICY,
        NOW + LEASE_TTL_MS + 1,
    );
    assert_eq!(
        expired.expect_err("expired lease must fail").code,
        FailureCode::TargetStale
    );
    assert_eq!(adapter.click_count(), 0);
    assert_eq!(registry.lease_count(), 0);
}

#[test]
fn stale_chain_grants_and_executions_fail_closed() {
    let (_adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let unknown = registry.grant_input_lease(
        "uia-coord-ffffffffffffffff",
        derivation_generation,
        "click",
        WORKSPACE,
        POLICY,
        NOW,
    );
    assert_eq!(
        unknown.expect_err("unknown coordinate must fail").code,
        FailureCode::TargetStale
    );
    let drifted = registry.grant_input_lease(
        &coord_id,
        derivation_generation + 1,
        "click",
        WORKSPACE,
        POLICY,
        NOW,
    );
    assert_eq!(
        drifted.expect_err("generation drift must fail").code,
        FailureCode::TargetStale
    );
    let foreign = registry.grant_input_lease(
        &coord_id,
        derivation_generation,
        "click",
        "other-workspace",
        POLICY,
        NOW,
    );
    assert_eq!(
        foreign.expect_err("workspace drift must fail").code,
        FailureCode::TargetStale
    );
    assert_eq!(registry.lease_count(), 0);
}

#[test]
fn replaced_window_revokes_live_lease() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    let window_id = binding.window_id.clone();
    assert!(registry.bump_window_generation(&window_id));
    let error = registry.execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1);
    assert_eq!(
        error
            .expect_err("replaced window must revoke the lease")
            .code,
        FailureCode::TargetStale
    );
    assert_eq!(adapter.click_count(), 0);
}

#[test]
fn superseded_process_revokes_live_lease() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    let list = registry
        .list_windows(&adapter, WORKSPACE, POLICY)
        .expect("re-list");
    let process_id = list["windows"][0]["process_id"]
        .as_str()
        .expect("process id")
        .to_owned();
    assert!(registry.mark_process_superseded(&process_id));
    let error = registry.execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1);
    assert_eq!(
        error
            .expect_err("superseded process must revoke the lease")
            .code,
        FailureCode::TargetStale
    );
    assert_eq!(adapter.click_count(), 0);
}

#[test]
fn execution_approval_digest_binds_complete_material() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    let target = registry
        .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
        .expect("element resolution");
    let digest = |binding: &ExecuteBinding, target: &ExecuteTarget| {
        execute_approval_digest(WORKSPACE, POLICY, binding, target)
    };
    let first = digest(&binding, &target);
    assert_eq!(first.len(), 64);
    assert!(first.chars().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(first, digest(&binding, &target));
    assert_ne!(
        first,
        execute_approval_digest("other", POLICY, &binding, &target)
    );
    assert_ne!(
        first,
        execute_approval_digest(WORKSPACE, "sg-000035-v1", &binding, &target)
    );
    let mut drifted_lease = binding.clone();
    drifted_lease.lease_id = "uia-lease-ffffffffffffffff".to_owned();
    assert_ne!(first, digest(&drifted_lease, &target));
    let mut drifted_coords = binding.clone();
    drifted_coords.x += 1;
    assert_ne!(first, digest(&drifted_coords, &target));
    let mut drifted_op = binding.clone();
    drifted_op.operation = "drag".to_owned();
    assert_ne!(first, digest(&drifted_op, &target));
    // The approval names the element and the pattern: another element,
    // another identity field, or another pattern is another approval.
    let mut other = target.clone();
    other.runtime_id = "42.100.8".to_owned();
    assert_ne!(first, digest(&binding, &other));
    let mut other = target.clone();
    other.name = "Cancel".to_owned();
    assert_ne!(first, digest(&binding, &other));
    let mut other = target.clone();
    other.control_type = "CheckBox".to_owned();
    assert_ne!(first, digest(&binding, &other));
    let mut other = target.clone();
    other.automation_id = "cancel".to_owned();
    assert_ne!(first, digest(&binding, &other));
    let mut other = target.clone();
    other.pattern = ActivationPattern::Toggle;
    assert_ne!(first, digest(&binding, &other));
    // Field boundaries are unambiguous: moving a separator between the
    // name and the automation id changes the digest.
    let mut left = target.clone();
    left.automation_id = "a|b".to_owned();
    left.name = "c".to_owned();
    let mut right = target.clone();
    right.automation_id = "a".to_owned();
    right.name = "b|c".to_owned();
    assert_ne!(digest(&binding, &left), digest(&binding, &right));
}

#[test]
fn adapter_failure_does_not_consume_the_lease() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    adapter.set_fail_execute(true);
    let error = registry.execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1);
    assert_eq!(
        error.expect_err("adapter failure must fail").code,
        FailureCode::ProviderUnavailable
    );
    assert_eq!(registry.lease_consumed(&binding.lease_id), Some(false));
    adapter.set_fail_execute(false);
    registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 2)
        .expect("retry after adapter recovery executes");
    assert_eq!(adapter.click_count(), 1);
}

#[test]
fn lease_bound_denies_standing_input_sessions() {
    let (adapter, mut registry, _coord_id, _derivation_generation) = setup_coord();
    let mut leases = Vec::new();
    for _ in 0..MAX_LEASES {
        let (fresh_id, fresh_generation) = mint_coord(&adapter, &mut registry);
        let binding = registry
            .grant_input_lease(&fresh_id, fresh_generation, "click", WORKSPACE, POLICY, NOW)
            .expect("grant within bound");
        leases.push(binding.lease_id);
    }
    assert_eq!(leases.len(), MAX_LEASES);
    let (fresh_id, fresh_generation) = mint_coord(&adapter, &mut registry);
    let overflow =
        registry.grant_input_lease(&fresh_id, fresh_generation, "click", WORKSPACE, POLICY, NOW);
    assert_eq!(
        overflow.expect_err("lease bound must fail closed").code,
        FailureCode::OutputLimit
    );
    let recovered = registry.grant_input_lease(
        &fresh_id,
        fresh_generation,
        "click",
        WORKSPACE,
        POLICY,
        NOW + LEASE_TTL_MS + 1,
    );
    assert!(recovered.is_ok(), "expiry sweep must free the bound");
}

#[test]
fn native_adapter_reports_execution_unavailable_without_fabrication() {
    let adapter = NativeAdapter::new();
    let target = ExecuteTarget {
        runtime_id: "42.100.7".to_owned(),
        control_type: "Button".to_owned(),
        automation_id: "ok".to_owned(),
        name: "OK".to_owned(),
        pattern: ActivationPattern::Invoke,
    };
    let point = FramePoint {
        x: 3,
        y: 2,
        frame_width: 8,
        frame_height: 6,
    };
    let error = adapter
        .execute_click(12345, point, &target)
        .expect_err("headless execution must fail closed");
    assert_eq!(error.code, FailureCode::ProviderUnavailable);
    let error = adapter
        .element_at_point(12345, point)
        .expect_err("headless resolution must fail closed");
    assert_eq!(error.code, FailureCode::ProviderUnavailable);
}

// ---------------------------------------------------------------------
// The click is a UI Automation pattern on a resolved, approved element.
// ---------------------------------------------------------------------

fn element_with(patterns: &[&str]) -> NativeElement {
    fake_button("42.100.7", patterns)
}

#[test]
fn pattern_selection_prefers_invoke_toggle_selection_then_expand_collapse() {
    let pick = |patterns: &[&str]| select_activation_pattern(&element_with(patterns));
    assert_eq!(pick(&["Invoke"]).unwrap(), ActivationPattern::Invoke);
    assert_eq!(
        pick(&["ExpandCollapse", "SelectionItem", "Toggle", "Invoke"]).unwrap(),
        ActivationPattern::Invoke
    );
    assert_eq!(
        pick(&["Value", "ExpandCollapse", "Toggle"]).unwrap(),
        ActivationPattern::Toggle
    );
    assert_eq!(
        pick(&["ScrollItem", "SelectionItem"]).unwrap(),
        ActivationPattern::SelectionItem
    );
    assert_eq!(
        pick(&["Value", "ExpandCollapse"]).unwrap(),
        ActivationPattern::ExpandCollapse
    );
    assert_eq!(ActivationPattern::Invoke.host_action(), "invoke");
    assert_eq!(ActivationPattern::Toggle.host_action(), "toggle");
    assert_eq!(ActivationPattern::SelectionItem.host_action(), "select");
    assert_eq!(
        ActivationPattern::ExpandCollapse.host_action(),
        "expand_collapse"
    );
}

#[test]
fn pattern_selection_never_falls_back_to_a_coordinate_click() {
    // A text field is set by the value action, never clicked or typed into.
    let text = select_activation_pattern(&element_with(&["Value"])).unwrap_err();
    assert_eq!(text.code, FailureCode::CapabilityDenied);
    assert!(text.message.contains("text field"), "{text:?}");
    for patterns in [&[][..], &["Scroll"][..], &["Text", "ScrollItem"][..]] {
        let none = select_activation_pattern(&element_with(patterns)).unwrap_err();
        assert_eq!(none.code, FailureCode::CapabilityDenied);
        assert!(none.message.contains("never falls back"), "{none:?}");
    }
}

#[test]
fn pattern_selection_refuses_unstable_disabled_secret_and_oversized_elements() {
    let mut unidentified = element_with(&["Invoke"]);
    unidentified.runtime_id = "unidentified.4242.3".to_owned();
    assert_eq!(
        select_activation_pattern(&unidentified).unwrap_err().code,
        FailureCode::TargetStale
    );
    let mut empty = element_with(&["Invoke"]);
    empty.runtime_id.clear();
    assert_eq!(
        select_activation_pattern(&empty).unwrap_err().code,
        FailureCode::TargetStale
    );
    let mut disabled = element_with(&["Invoke"]);
    disabled.enabled = false;
    assert_eq!(
        select_activation_pattern(&disabled).unwrap_err().code,
        FailureCode::CapabilityDenied
    );
    let mut secret = element_with(&["Invoke"]);
    secret.value_is_password = true;
    assert_eq!(
        select_activation_pattern(&secret).unwrap_err().code,
        FailureCode::CapabilityDenied
    );
    let mut named_password = element_with(&["Invoke"]);
    named_password.name = "Password".to_owned();
    assert_eq!(
        select_activation_pattern(&named_password).unwrap_err().code,
        FailureCode::CapabilityDenied
    );
    let mut oversized = element_with(&["Invoke"]);
    oversized.name = "n".repeat(MAX_EXECUTE_NAME_CHARS + 1);
    assert_eq!(
        select_activation_pattern(&oversized).unwrap_err().code,
        FailureCode::OutputLimit
    );
    let mut long_id = element_with(&["Invoke"]);
    long_id.runtime_id = "1".repeat(MAX_EXECUTE_RUNTIME_ID_BYTES + 1);
    assert_eq!(
        select_activation_pattern(&long_id).unwrap_err().code,
        FailureCode::OutputLimit
    );
}

#[test]
fn resolution_reads_the_lease_point_once_and_binds_element_and_pattern() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    adapter.set_element_at_point(Some(fake_button("42.100.9", &["Toggle", "Invoke"])));
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    let target = registry
        .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
        .unwrap();
    assert_eq!(target.runtime_id, "42.100.9");
    assert_eq!(target.pattern, ActivationPattern::Invoke);
    assert_eq!(
        adapter.state.borrow().point_reads.clone(),
        vec![(100, 3, 2)]
    );
    // A lease names exactly one element: it is never re-resolved.
    let again = registry
        .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap_err();
    assert_eq!(again.code, FailureCode::CapabilityDenied);
    assert_eq!(adapter.point_read_count(), 1);
    registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 2)
        .unwrap();
    let clicked = adapter.state.borrow().clicked_targets.clone();
    assert_eq!(clicked, vec![target]);
}

#[test]
fn an_unresolved_lease_never_clicks_a_bare_coordinate() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    let error = registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap_err();
    assert_eq!(error.code, FailureCode::CapabilityDenied);
    assert!(error.message.contains("bare coordinate"), "{error:?}");
    assert_eq!(adapter.click_count(), 0);
    assert_eq!(registry.lease_consumed(&binding.lease_id), Some(false));
}

#[test]
fn an_element_without_an_activation_pattern_is_refused_before_approval() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let mut text = fake_button("42.100.10", &["Value"]);
    text.control_type = "Edit".to_owned();
    adapter.set_element_at_point(Some(text));
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    let error = registry
        .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
        .unwrap_err();
    assert_eq!(error.code, FailureCode::CapabilityDenied);
    // Nothing was bound, so the lease still cannot execute.
    let error = registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap_err();
    assert_eq!(error.code, FailureCode::CapabilityDenied);
    assert_eq!(adapter.click_count(), 0);
}

#[test]
fn resolution_revalidates_the_chain_before_reading_the_point() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    assert!(registry.bump_window_generation(&binding.window_id));
    let error = registry
        .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
        .unwrap_err();
    assert_eq!(error.code, FailureCode::TargetStale);
    assert_eq!(adapter.point_read_count(), 0);

    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
    for (workspace, policy, now) in [
        ("other-workspace", POLICY, NOW),
        (WORKSPACE, "sg-000035-v1", NOW),
        (WORKSPACE, POLICY, NOW + LEASE_TTL_MS + 1),
    ] {
        assert_eq!(
            registry
                .resolve_input_target(&adapter, &binding.lease_id, workspace, policy, now)
                .unwrap_err()
                .code,
            FailureCode::TargetStale
        );
    }
    assert_eq!(
        registry
            .resolve_input_target(&adapter, "not-a-lease", WORKSPACE, POLICY, NOW)
            .unwrap_err()
            .code,
        FailureCode::InvalidRequest
    );
    assert_eq!(adapter.point_read_count(), 0);
}

#[test]
fn a_changed_element_at_execution_is_refused_and_the_lease_survives() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    adapter.set_stale_execute(true);
    let error = registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap_err();
    assert_eq!(error.code, FailureCode::TargetStale);
    assert_eq!(adapter.click_count(), 0);
    assert_eq!(registry.lease_consumed(&binding.lease_id), Some(false));
}

#[test]
fn execution_evidence_names_the_pattern_but_not_the_runtime_id() {
    let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
    let binding = grant(&adapter, &mut registry, &coord_id, derivation_generation);
    let result = registry
        .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
        .unwrap();
    assert_eq!(result["pattern"], "Invoke");
    assert_eq!(result["element_control_type"], "Button");
    let text = result.to_string();
    assert!(!text.contains("42.100.7"), "runtime ids stay in orceld");
}

#[test]
fn a_proposal_that_is_not_wholly_on_the_element_never_binds_it() {
    // setup_coord proposes the region x 1..5, y 1..4 of the 8x6 frame.
    for bounds in [
        // The element under the centre ends before the region does.
        FrameRect {
            x: 0,
            y: 0,
            width: 4,
            height: 6,
        },
        FrameRect {
            x: 2,
            y: 0,
            width: 6,
            height: 6,
        },
        FrameRect {
            x: 0,
            y: 2,
            width: 8,
            height: 4,
        },
        // An empty rectangle contains nothing.
        FrameRect {
            x: 0,
            y: 0,
            width: 0,
            height: 6,
        },
    ] {
        let (adapter, mut registry, coord_id, derivation_generation) = setup_coord();
        adapter.set_element_bounds(bounds);
        let binding = grant_unresolved(&mut registry, &coord_id, derivation_generation);
        let error = registry
            .resolve_input_target(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW)
            .unwrap_err();
        assert_eq!(error.code, FailureCode::TargetStale, "{bounds:?}");
        assert!(error.message.contains("wholly inside"), "{error:?}");
        let error = registry
            .execute_input(&adapter, &binding.lease_id, WORKSPACE, POLICY, NOW + 1)
            .unwrap_err();
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        assert_eq!(adapter.click_count(), 0);
    }
    // Exactly the region's edges still count as inside.
    let exact = FrameRect {
        x: 1,
        y: 1,
        width: 4,
        height: 3,
    };
    assert!(exact.contains_region(VisualRegion {
        x: 1,
        y: 1,
        width: 4,
        height: 3
    }));
    assert!(!exact.contains_region(VisualRegion {
        x: u64::MAX,
        y: 1,
        width: 1,
        height: 1
    }));
}
