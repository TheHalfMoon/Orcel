// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//
// XP-04 private computer host protocol generations. The adapter offers
// `orcel-computer-host/2` first and falls back to `/1` only when the host
// refuses `/2` with `invalid_request`, and only on Windows: the macOS and
// Linux host (`orcel-native-host`, XP-06) has no `/1` history, and `/1` has no
// window kind to name its windows with. The capability table a `/2` host
// returns is advisory: it can only make the adapter skip a call that cannot
// work. It never grants anything; the kernel registry still enforces every
// binding and approval. Specification:
// docs/orcel/implementation-readiness/protocol/ORCEL_COMPUTER_HOST_2.md

use crate::UiaError;
use orcel_contracts::FailureCode;
use serde::Deserialize;
use std::collections::BTreeMap;

pub(crate) const PROTOCOL_V1: &str = "orcel-computer-host/1";
pub(crate) const PROTOCOL_V2: &str = "orcel-computer-host/2";
/// The Windows host (`apps/orcel-computer-host`).
pub(crate) const WINDOWS_HOST_IDENTITY: &str = "orcel-windows-computer-host";
/// The macOS and Linux host (`apps/orcel-native-host`, XP-06).
pub(crate) const NATIVE_HOST_IDENTITY: &str = "orcel-native-host";

/// Upper bound on capability entries accepted from one `/2` hello.
const MAX_CAPABILITY_ENTRIES: usize = 64;
/// Upper bound on one capability reason accepted from a host.
const MAX_REASON_BYTES: usize = 128;

/// The exact `/1` operation surface. A `/1` host has no capability table,
/// so these operations keep their historical availability.
pub(crate) const V1_OPERATIONS: [&str; 16] = [
    "hello",
    "ping",
    "list_windows",
    "observe_window",
    "capture_window",
    "cursor_position",
    "semantic_action",
    "window_action",
    "input_move",
    "input_click",
    "input_drag",
    "input_scroll",
    "input_type_text",
    "input_key",
    "input_hotkey",
    "shutdown",
];

/// The observations the kernel accepts from the macOS and Linux host (XP-06).
/// XP-07 adds `capture_window`, an observation: it reads the pixels of one
/// exact window and changes nothing.
pub(crate) const NATIVE_OBSERVATION_OPERATIONS: [&str; 7] = [
    "hello",
    "ping",
    "shutdown",
    "list_windows",
    "observe_window",
    "cursor_position",
    "capture_window",
];

/// The mutations the kernel accepts from the macOS and Linux host: XP-11's
/// accessibility-addressed `semantic_action` and, since XP-12, five raw input
/// operations (`input_click`, `input_drag`, `input_scroll`, `input_type_text`
/// and `input_key`). Naming an operation here only stops the negotiation from
/// capping it. It is not enough to send one: the adapter delivers each only
/// while an approval bound to the exact target is armed
/// (`ComputerHostAdapter::authorize_semantic` and `authorize_input`), and the
/// registry still binds, redacts and revalidates the target. `input_move` and
/// `input_hotkey` have no bounded native delivery (a hover is not an effect the
/// registry can verify, and a key chord can reach a system shortcut), and
/// `window_action` is a window-manager command; the three stay unavailable
/// (`observation_only`) whatever the host advertises.
pub(crate) const NATIVE_ACTION_OPERATIONS: [&str; 6] = [
    "semantic_action",
    "input_click",
    "input_drag",
    "input_scroll",
    "input_type_text",
    "input_key",
];

const PLATFORMS: [&str; 3] = ["windows", "macos", "linux"];

/// The hello `permissions` key that reports the macOS SkyLight input SPI
/// capability (P-11).
pub(crate) const MACOS_BACKGROUND_SPI: &str = "macos_background_spi";

/// The kernel's own opt-in to the macOS SkyLight input SPI: the variable it
/// forwards to the host, read by the same rule the host applies. The host's
/// hello must report the same value, or raw input stays unavailable.
pub(crate) fn kernel_background_spi_opt_in() -> bool {
    std::env::var_os("ORCEL_MACOS_BACKGROUND_SPI").is_some_and(|value| value == "1")
}

/// The route raw input takes on the negotiated host. The kernel derives it
/// from the platform, the backend and, on macOS, the SPI capability it checked
/// against its own opt-in; the approval prompt names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputRoute {
    /// The Windows host (`/1` or `/2`), unchanged.
    WindowsHost,
    /// macOS, P-11 on: SkyLight `SLEventPostToPid` (a private API).
    MacosSkyLightSpi,
    /// macOS, P-11 off: the public `CGEvent` post-to-pid route.
    MacosPublicCgEvent,
    /// X11: XTest events on Cua's virtual master device, addressed to the
    /// window.
    X11VirtualMaster,
    /// No raw input route: Wayland, or a host whose SPI report did not match
    /// the kernel's opt-in.
    None,
}

impl InputRoute {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::WindowsHost => "windows-computer-host",
            Self::MacosSkyLightSpi => {
                "macos-skylight-spi (private SLEventPostToPid, background, opted in)"
            }
            Self::MacosPublicCgEvent => "macos-cgevent-post-to-pid (public CGEvent, background)",
            Self::X11VirtualMaster => "x11-xtest-virtual-master (Cua MPX device, background)",
            Self::None => "none",
        }
    }
}
const BACKENDS: [&str; 4] = ["uia", "ax", "atspi-x11", "atspi-wayland"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ProtocolGeneration {
    #[default]
    V1,
    V2,
}

impl ProtocolGeneration {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::V1 => PROTOCOL_V1,
            Self::V2 => PROTOCOL_V2,
        }
    }
}

/// Closed `support` values. Any other value is read as `Unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapabilitySupport {
    Delivered,
    ForegroundOnly,
    Refused,
    Unavailable,
}

impl CapabilitySupport {
    fn parse(value: &str) -> Self {
        match value {
            "delivered" => Self::Delivered,
            "foreground_only" => Self::ForegroundOnly,
            "refused" => Self::Refused,
            _ => Self::Unavailable,
        }
    }

    fn is_usable(self) -> bool {
        matches!(self, Self::Delivered | Self::ForegroundOnly)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct WireError {
    code: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct WireCapability {
    support: String,
    #[serde(default)]
    reason: Option<String>,
}

/// One hello response frame. Fields a generation does not define are
/// ignored, so `/1` and `/2` replies decode the same way.
#[derive(Debug, Deserialize)]
pub(crate) struct HelloFrame {
    pub(crate) id: u64,
    pub(crate) ok: bool,
    pub(crate) protocol: String,
    pub(crate) host: String,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    capabilities: Option<BTreeMap<String, WireCapability>>,
    /// Informational capability facts. A value that is not a boolean reads
    /// as not reported.
    #[serde(default)]
    permissions: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    error: Option<WireError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostCapability {
    support: CapabilitySupport,
    reason: Option<String>,
}

/// The negotiated generation and, for `/2`, the capability table, the host
/// identity every response must echo and the window kind bound requests use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NegotiatedHost {
    generation: ProtocolGeneration,
    capabilities: BTreeMap<String, HostCapability>,
    identity: &'static str,
    window_kind: &'static str,
    input_route: InputRoute,
}

impl NegotiatedHost {
    /// A `/1` session with the Windows host.
    pub(crate) fn v1() -> Self {
        Self {
            generation: ProtocolGeneration::V1,
            capabilities: BTreeMap::new(),
            identity: WINDOWS_HOST_IDENTITY,
            window_kind: "hwnd",
            input_route: InputRoute::WindowsHost,
        }
    }

    /// The route raw input takes on this host.
    pub(crate) fn input_route(&self) -> InputRoute {
        self.input_route
    }

    pub(crate) fn generation(&self) -> ProtocolGeneration {
        self.generation
    }

    /// Whether this is the macOS and Linux host (`orcel-native-host`).
    pub(crate) fn is_native(&self) -> bool {
        self.identity == NATIVE_HOST_IDENTITY
    }

    /// The host identity every response must echo.
    pub(crate) fn identity(&self) -> &'static str {
        self.identity
    }

    /// The `/2` window reference kind the negotiated backend serves.
    pub(crate) fn window_kind(&self) -> &'static str {
        self.window_kind
    }

    /// Unknown or omitted capabilities are unavailable.
    pub(crate) fn support(&self, op: &str) -> CapabilitySupport {
        match self.generation {
            ProtocolGeneration::V1 if V1_OPERATIONS.contains(&op) => CapabilitySupport::Delivered,
            ProtocolGeneration::V1 => CapabilitySupport::Unavailable,
            ProtocolGeneration::V2 => self
                .capabilities
                .get(op)
                .map(|capability| capability.support)
                .unwrap_or(CapabilitySupport::Unavailable),
        }
    }

    /// Fails closed before any frame is sent for an operation the host does
    /// not deliver. This only removes calls; it never adds one.
    pub(crate) fn require(&self, op: &str) -> Result<(), UiaError> {
        if self.support(op).is_usable() {
            return Ok(());
        }
        let reason = self
            .capabilities
            .get(op)
            .and_then(|capability| capability.reason.as_deref())
            .unwrap_or("not reported");
        Err(UiaError::new(
            FailureCode::ProviderUnavailable,
            format!("computer host does not deliver {op} on this machine ({reason})"),
        ))
    }
}

/// The platform tag this build expects from a `/2` host.
pub(crate) fn current_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// The host identity a host serving `platform` must report.
pub(crate) fn expected_host_identity(platform: &str) -> &'static str {
    if platform == "windows" {
        WINDOWS_HOST_IDENTITY
    } else {
        NATIVE_HOST_IDENTITY
    }
}

/// The window kind of a backend, when the backend serves `platform`. Each
/// platform has its own closed backend set, so a host cannot claim, for
/// example, UIA on Linux.
fn window_kind(platform: &str, backend: &str) -> Option<&'static str> {
    match (platform, backend) {
        ("windows", "uia") => Some("hwnd"),
        ("macos", "ax") => Some("cgwindow"),
        ("linux", "atspi-x11") => Some("x11"),
        ("linux", "atspi-wayland") => Some("wl_toplevel"),
        _ => None,
    }
}

fn handshake_error(message: &str) -> UiaError {
    UiaError::new(FailureCode::ProviderUnavailable, message.to_owned())
}

/// Negotiates the protocol generation. `hello` performs one hello exchange
/// in the given generation. A transport failure (for example a host crash)
/// is returned at once: there is no retry. The macOS SPI report is checked
/// against the kernel's own opt-in (`kernel_background_spi_opt_in`).
pub(crate) fn negotiate(
    expected_platform: &str,
    hello: impl FnMut(&'static str) -> Result<HelloFrame, UiaError>,
) -> Result<NegotiatedHost, UiaError> {
    negotiate_with(expected_platform, kernel_background_spi_opt_in(), hello)
}

/// [`negotiate`] with the kernel's SPI opt-in given explicitly.
pub(crate) fn negotiate_with(
    expected_platform: &str,
    background_spi_opt_in: bool,
    mut hello: impl FnMut(&'static str) -> Result<HelloFrame, UiaError>,
) -> Result<NegotiatedHost, UiaError> {
    let identity = expected_host_identity(expected_platform);
    let reply = hello(PROTOCOL_V2)?;
    if reply.host != identity {
        return Err(handshake_error("computer host handshake identity mismatch"));
    }
    if reply.ok {
        if reply.protocol != PROTOCOL_V2 {
            return Err(handshake_error("computer host handshake identity mismatch"));
        }
        return accept_v2(expected_platform, background_spi_opt_in, reply);
    }
    let refused_as_invalid = reply.protocol == PROTOCOL_V1
        && reply
            .error
            .as_ref()
            .is_some_and(|error| error.code == "invalid_request");
    if !refused_as_invalid {
        return Err(handshake_error(
            "computer host refused the protocol handshake",
        ));
    }
    if expected_platform != "windows" {
        return Err(handshake_error(
            "computer host on this platform must speak orcel-computer-host/2",
        ));
    }
    let legacy = hello(PROTOCOL_V1)?;
    if !legacy.ok || legacy.protocol != PROTOCOL_V1 || legacy.host != identity {
        return Err(handshake_error("computer host handshake identity mismatch"));
    }
    Ok(NegotiatedHost::v1())
}

/// The raw input route a host serves, and the reason its input operations
/// are capped when it serves none it may use. On macOS the hello must report
/// `macos_background_spi` as a boolean equal to the kernel's own opt-in: the
/// SPI is gated by orceld's environment, and this is where the kernel checks
/// that the host applied it. A host that reports another value, or none, gets
/// no raw input. A host off macOS never reports the SPI on.
fn native_input_route(
    platform: &str,
    backend: &str,
    background_spi_opt_in: bool,
    permissions: Option<&BTreeMap<String, serde_json::Value>>,
) -> (InputRoute, Option<&'static str>) {
    let reported = permissions
        .and_then(|permissions| permissions.get(MACOS_BACKGROUND_SPI))
        .map(serde_json::Value::as_bool);
    match platform {
        "windows" => (InputRoute::WindowsHost, None),
        "macos" => match reported {
            Some(Some(spi)) if spi == background_spi_opt_in => {
                if spi {
                    (InputRoute::MacosSkyLightSpi, None)
                } else {
                    (InputRoute::MacosPublicCgEvent, None)
                }
            }
            Some(Some(_)) => (InputRoute::None, Some("macos_background_spi_mismatch")),
            _ => (InputRoute::None, Some("macos_background_spi_unreported")),
        },
        _ if reported.is_some_and(|spi| spi != Some(false)) => {
            (InputRoute::None, Some("macos_background_spi_mismatch"))
        }
        _ if backend == "atspi-x11" => (InputRoute::X11VirtualMaster, None),
        _ => (InputRoute::None, None),
    }
}

fn accept_v2(
    expected_platform: &str,
    background_spi_opt_in: bool,
    reply: HelloFrame,
) -> Result<NegotiatedHost, UiaError> {
    let platform = reply.platform.as_deref().unwrap_or_default();
    if !PLATFORMS.contains(&platform) || platform != expected_platform {
        return Err(handshake_error(
            "computer host reported a platform this build does not serve",
        ));
    }
    let backend = reply.backend.as_deref().unwrap_or_default();
    if !BACKENDS.contains(&backend) {
        return Err(handshake_error("computer host reported an unknown backend"));
    }
    let Some(window_kind) = window_kind(platform, backend) else {
        return Err(handshake_error(
            "computer host reported a backend its platform does not serve",
        ));
    };
    let (input_route, input_cap) = native_input_route(
        platform,
        backend,
        background_spi_opt_in,
        reply.permissions.as_ref(),
    );
    let table = reply.capabilities.unwrap_or_default();
    if table.len() > MAX_CAPABILITY_ENTRIES {
        return Err(handshake_error(
            "computer host capability table exceeds the bounded size",
        ));
    }
    // Spec section 5: keys that name no operation are ignored, so an
    // advertised unknown operation stays unavailable.
    let capabilities = table
        .into_iter()
        .filter(|(op, _)| V1_OPERATIONS.contains(&op.as_str()))
        .map(|(op, wire)| {
            let reason = wire
                .reason
                .filter(|reason| reason.len() <= MAX_REASON_BYTES && reason.is_ascii());
            let mut capability = HostCapability {
                support: CapabilitySupport::parse(&wire.support),
                reason,
            };
            // Kernel cap: off Windows the kernel accepts observation, semantic
            // actions (XP-11) and five raw input operations (XP-12), whatever
            // the hello claims. The rest stay unavailable.
            if expected_platform != "windows"
                && !NATIVE_OBSERVATION_OPERATIONS.contains(&op.as_str())
                && !NATIVE_ACTION_OPERATIONS.contains(&op.as_str())
            {
                capability = HostCapability {
                    support: CapabilitySupport::Unavailable,
                    reason: Some("observation_only".to_owned()),
                };
            } else if let Some(reason) = input_cap.filter(|_| op.starts_with("input_")) {
                capability = HostCapability {
                    support: CapabilitySupport::Unavailable,
                    reason: Some(reason.to_owned()),
                };
            }
            (op, capability)
        })
        .collect();
    Ok(NegotiatedHost {
        generation: ProtocolGeneration::V2,
        capabilities,
        identity: expected_host_identity(expected_platform),
        window_kind,
        input_route,
    })
}

/// Maps a host refusal code onto an existing public failure code. No host
/// code creates a new public code. A `/1` session keeps the exact `/1`
/// mapping; the closed `/2` set applies only once `/2` is negotiated. Codes
/// outside the set, and the mutation outcome states `cancelled`,
/// `outcome_unknown` and `user_active` when they reach this path, map to
/// `ProviderUnavailable`.
pub(crate) fn map_refusal_code(generation: ProtocolGeneration, code: &str) -> FailureCode {
    if generation == ProtocolGeneration::V1 {
        return match code {
            "invalid_request" => FailureCode::InvalidRequest,
            "capability_denied" => FailureCode::CapabilityDenied,
            "target_stale" => FailureCode::TargetStale,
            "output_limit" => FailureCode::OutputLimit,
            _ => FailureCode::ProviderUnavailable,
        };
    }
    match code {
        "invalid_request" => FailureCode::InvalidRequest,
        "capability_denied"
        | "background_unavailable"
        | "background_occluded"
        | "background_uipi_blocked"
        | "protected_surface" => FailureCode::CapabilityDenied,
        "target_stale" => FailureCode::TargetStale,
        "output_limit" => FailureCode::OutputLimit,
        "timeout" => FailureCode::ProcessTimeout,
        _ => FailureCode::ProviderUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn frame(raw: &str) -> HelloFrame {
        serde_json::from_str(raw).unwrap()
    }

    const V2_WINDOWS_HELLO: &str = r#"{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-windows-computer-host","platform":"windows","backend":"uia","capabilities":{"hello":{"support":"delivered"},"list_windows":{"support":"delivered"},"capture_window":{"support":"delivered","delivery":"background"},"input_click":{"support":"foreground_only","delivery":"foreground"},"input_hotkey":{"support":"refused","reason":"background_unavailable"},"input_key":{"support":"sideways"}}}"#;
    const V1_REFUSES_V2: &str = r#"{"id":1,"ok":false,"protocol":"orcel-computer-host/1","host":"orcel-windows-computer-host","error":{"code":"invalid_request","message":"protocol generation mismatch"}}"#;
    const V1_HELLO: &str = r#"{"id":2,"ok":true,"protocol":"orcel-computer-host/1","host":"orcel-windows-computer-host"}"#;

    #[test]
    fn negotiation_picks_v2_and_stores_the_capability_table() {
        let offered = RefCell::new(Vec::new());
        let host = negotiate("windows", |protocol| {
            offered.borrow_mut().push(protocol);
            Ok(frame(V2_WINDOWS_HELLO))
        })
        .unwrap();
        assert_eq!(offered.into_inner(), vec![PROTOCOL_V2]);
        assert_eq!(host.generation(), ProtocolGeneration::V2);
        assert_eq!(host.generation().as_str(), PROTOCOL_V2);
        assert_eq!(host.support("list_windows"), CapabilitySupport::Delivered);
        assert_eq!(
            host.support("input_click"),
            CapabilitySupport::ForegroundOnly
        );
        assert!(host.require("capture_window").is_ok());
        assert!(host.require("input_click").is_ok());
        let refused = host.require("input_hotkey").unwrap_err();
        assert_eq!(refused.code, FailureCode::ProviderUnavailable);
        assert!(refused.message.contains("background_unavailable"));
    }

    #[test]
    fn omitted_or_unknown_capability_is_unavailable() {
        let host = negotiate("windows", |_| Ok(frame(V2_WINDOWS_HELLO))).unwrap();
        assert_eq!(
            host.support("observe_window"),
            CapabilitySupport::Unavailable
        );
        assert_eq!(host.support("input_key"), CapabilitySupport::Unavailable);
        assert_eq!(
            host.support("launch_process"),
            CapabilitySupport::Unavailable
        );
        let error = host.require("observe_window").unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert!(error.message.contains("not reported"));
    }

    #[test]
    fn v1_host_that_refuses_v2_as_invalid_request_still_works() {
        let offered = RefCell::new(Vec::new());
        let host = negotiate("windows", |protocol| {
            offered.borrow_mut().push(protocol);
            Ok(frame(if protocol == PROTOCOL_V2 {
                V1_REFUSES_V2
            } else {
                V1_HELLO
            }))
        })
        .unwrap();
        assert_eq!(offered.into_inner(), vec![PROTOCOL_V2, PROTOCOL_V1]);
        assert_eq!(host.generation(), ProtocolGeneration::V1);
        for op in V1_OPERATIONS {
            assert!(host.require(op).is_ok(), "{op}");
        }
        assert!(host.require("launch_process").is_err());
    }

    #[test]
    fn other_refusals_never_fall_back_to_v1() {
        let calls = RefCell::new(0);
        let refusal = r#"{"id":1,"ok":false,"protocol":"orcel-computer-host/1","host":"orcel-windows-computer-host","error":{"code":"capability_denied","message":"no"}}"#;
        let error = negotiate("windows", |_| {
            *calls.borrow_mut() += 1;
            Ok(frame(refusal))
        })
        .unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert_eq!(*calls.borrow(), 1);
    }

    #[test]
    fn host_crash_during_hello_is_unavailable_without_retry() {
        let calls = RefCell::new(0);
        let error = negotiate("windows", |_| {
            *calls.borrow_mut() += 1;
            Err(UiaError::new(
                FailureCode::ProviderUnavailable,
                "computer host exited before returning a response",
            ))
        })
        .unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert_eq!(*calls.borrow(), 1);

        let calls = RefCell::new(0);
        let error = negotiate("windows", |protocol| {
            *calls.borrow_mut() += 1;
            if protocol == PROTOCOL_V2 {
                Ok(frame(V1_REFUSES_V2))
            } else {
                Err(UiaError::new(
                    FailureCode::ProviderUnavailable,
                    "computer host exited before returning a response",
                ))
            }
        })
        .unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert_eq!(*calls.borrow(), 2);
    }

    #[test]
    fn v2_hello_must_match_identity_platform_and_backend() {
        let wrong_platform = V2_WINDOWS_HELLO.replace("\"windows\"", "\"macos\"");
        assert!(negotiate("windows", |_| Ok(frame(&wrong_platform))).is_err());
        // The Windows identity with a macOS tag is not the macOS host, and
        // UIA is not a macOS backend.
        assert!(negotiate("macos", |_| Ok(frame(&wrong_platform))).is_err());
        let uia_on_macos =
            wrong_platform.replace("orcel-windows-computer-host", NATIVE_HOST_IDENTITY);
        assert!(negotiate("macos", |_| Ok(frame(&uia_on_macos))).is_err());
        let ax_on_macos = uia_on_macos.replace("\"uia\"", "\"ax\"");
        assert!(negotiate("macos", |_| Ok(frame(&ax_on_macos))).is_ok());
        let unknown_platform = V2_WINDOWS_HELLO.replace("\"windows\"", "\"plan9\"");
        assert!(negotiate("plan9", |_| Ok(frame(&unknown_platform))).is_err());
        let unknown_backend = V2_WINDOWS_HELLO.replace("\"uia\"", "\"vnc\"");
        assert!(negotiate("windows", |_| Ok(frame(&unknown_backend))).is_err());
        let wrong_host = V2_WINDOWS_HELLO.replace("orcel-windows-computer-host", "other-host");
        assert!(negotiate("windows", |_| Ok(frame(&wrong_host))).is_err());
        let v1_claiming_ok =
            V2_WINDOWS_HELLO.replace("orcel-computer-host/2", "orcel-computer-host/1");
        assert!(negotiate("windows", |_| Ok(frame(&v1_claiming_ok))).is_err());
        let missing_platform = r#"{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-windows-computer-host","backend":"uia"}"#;
        assert!(negotiate("windows", |_| Ok(frame(missing_platform))).is_err());
    }

    #[test]
    fn capability_table_and_reasons_are_bounded() {
        let entries = (0..=MAX_CAPABILITY_ENTRIES)
            .map(|index| format!("\"op{index}\":{{\"support\":\"delivered\"}}"))
            .collect::<Vec<_>>()
            .join(",");
        let oversized = format!(
            r#"{{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-windows-computer-host","platform":"windows","backend":"uia","capabilities":{{{entries}}}}}"#
        );
        assert!(negotiate("windows", |_| Ok(frame(&oversized))).is_err());

        let long_reason = "x".repeat(MAX_REASON_BYTES + 1);
        let raw = format!(
            r#"{{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-windows-computer-host","platform":"windows","backend":"uia","capabilities":{{"input_key":{{"support":"refused","reason":"{long_reason}"}}}}}}"#
        );
        let host = negotiate("windows", |_| Ok(frame(&raw))).unwrap();
        let error = host.require("input_key").unwrap_err();
        assert!(!error.message.contains(&long_reason));
    }

    #[test]
    fn refusal_codes_map_onto_existing_failure_codes() {
        let cases = [
            ("invalid_request", FailureCode::InvalidRequest),
            ("capability_denied", FailureCode::CapabilityDenied),
            ("target_stale", FailureCode::TargetStale),
            ("permission_missing", FailureCode::ProviderUnavailable),
            ("background_unavailable", FailureCode::CapabilityDenied),
            ("background_occluded", FailureCode::CapabilityDenied),
            ("background_uipi_blocked", FailureCode::CapabilityDenied),
            ("protected_surface", FailureCode::CapabilityDenied),
            ("output_limit", FailureCode::OutputLimit),
            ("timeout", FailureCode::ProcessTimeout),
            ("provider_unavailable", FailureCode::ProviderUnavailable),
            ("postcondition_failed", FailureCode::ProviderUnavailable),
            ("cancelled", FailureCode::ProviderUnavailable),
            ("user_active", FailureCode::ProviderUnavailable),
            ("outcome_unknown", FailureCode::ProviderUnavailable),
            ("never_defined", FailureCode::ProviderUnavailable),
        ];
        for (code, expected) in cases {
            assert_eq!(
                map_refusal_code(ProtocolGeneration::V2, code),
                expected,
                "{code}"
            );
        }
    }

    #[test]
    fn v1_sessions_keep_the_v1_refusal_mapping() {
        let cases = [
            ("invalid_request", FailureCode::InvalidRequest),
            ("capability_denied", FailureCode::CapabilityDenied),
            ("target_stale", FailureCode::TargetStale),
            ("output_limit", FailureCode::OutputLimit),
            ("provider_unavailable", FailureCode::ProviderUnavailable),
            ("timeout", FailureCode::ProviderUnavailable),
            ("background_unavailable", FailureCode::ProviderUnavailable),
            ("background_occluded", FailureCode::ProviderUnavailable),
            ("background_uipi_blocked", FailureCode::ProviderUnavailable),
            ("protected_surface", FailureCode::ProviderUnavailable),
            ("permission_missing", FailureCode::ProviderUnavailable),
            ("postcondition_failed", FailureCode::ProviderUnavailable),
            ("never_defined", FailureCode::ProviderUnavailable),
        ];
        for (code, expected) in cases {
            assert_eq!(
                map_refusal_code(ProtocolGeneration::V1, code),
                expected,
                "{code}"
            );
        }
        assert_eq!(ProtocolGeneration::default(), ProtocolGeneration::V1);
    }

    #[test]
    fn advertised_unknown_operation_stays_unavailable() {
        let raw = r#"{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-windows-computer-host","platform":"windows","backend":"uia","capabilities":{"launch_process":{"support":"delivered"},"shell":{"support":"delivered"},"ping":{"support":"delivered"}}}"#;
        let host = negotiate("windows", |_| Ok(frame(raw))).unwrap();
        assert_eq!(
            host.support("launch_process"),
            CapabilitySupport::Unavailable
        );
        assert_eq!(host.support("shell"), CapabilitySupport::Unavailable);
        assert!(host.require("launch_process").is_err());
        assert!(host.require("ping").is_ok());
        assert!(!host.capabilities.contains_key("launch_process"));
    }

    const V2_LINUX_HELLO: &str = r#"{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-native-host","platform":"linux","backend":"atspi-x11","capabilities":{"hello":{"support":"delivered"},"list_windows":{"support":"delivered"},"observe_window":{"support":"unavailable","reason":"permission_missing"},"input_click":{"support":"refused","reason":"capability_denied"}}}"#;

    #[test]
    fn native_host_negotiates_identity_and_window_kind_per_backend() {
        let host = negotiate("linux", |_| Ok(frame(V2_LINUX_HELLO))).unwrap();
        assert_eq!(host.generation(), ProtocolGeneration::V2);
        assert_eq!(host.identity(), NATIVE_HOST_IDENTITY);
        assert_eq!(host.window_kind(), "x11");
        let error = host.require("observe_window").unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert!(error.message.contains("permission_missing"));
        assert!(host.require("input_click").is_err());
        let wayland = V2_LINUX_HELLO.replace("atspi-x11", "atspi-wayland");
        let host = negotiate("linux", |_| Ok(frame(&wayland))).unwrap();
        assert_eq!(host.window_kind(), "wl_toplevel");
        let macos = V2_LINUX_HELLO
            .replace("\"linux\"", "\"macos\"")
            .replace("atspi-x11", "ax");
        let host = negotiate("macos", |_| Ok(frame(&macos))).unwrap();
        assert_eq!(host.window_kind(), "cgwindow");
        let windows = negotiate("windows", |_| Ok(frame(V2_WINDOWS_HELLO))).unwrap();
        assert_eq!(windows.identity(), WINDOWS_HOST_IDENTITY);
        assert_eq!(windows.window_kind(), "hwnd");
        // The Windows host is not accepted on Linux, nor the native host on
        // Windows, nor an AT-SPI backend on macOS.
        assert!(negotiate("linux", |_| Ok(frame(V2_WINDOWS_HELLO))).is_err());
        assert!(negotiate("windows", |_| Ok(frame(V2_LINUX_HELLO))).is_err());
        let atspi_on_macos = V2_LINUX_HELLO.replace("\"linux\"", "\"macos\"");
        assert!(negotiate("macos", |_| Ok(frame(&atspi_on_macos))).is_err());
    }

    /// XP-07: capture is an observation the kernel accepts from the native
    /// host, and the cap still never lets it enable input or actions.
    #[test]
    fn native_observation_set_holds_capture_and_no_mutation() {
        assert!(NATIVE_OBSERVATION_OPERATIONS.contains(&"capture_window"));
        for op in NATIVE_OBSERVATION_OPERATIONS {
            assert!(
                !op.starts_with("input_") && op != "semantic_action" && op != "window_action",
                "{op}"
            );
        }
    }

    /// XP-11 and XP-12: the mutations let through the native cap are the
    /// semantic action and five raw input operations. A hover, a key chord
    /// and a window command stay capped.
    #[test]
    fn native_action_set_is_semantic_action_and_five_input_operations() {
        assert_eq!(
            NATIVE_ACTION_OPERATIONS,
            [
                "semantic_action",
                "input_click",
                "input_drag",
                "input_scroll",
                "input_type_text",
                "input_key"
            ]
        );
        for op in NATIVE_ACTION_OPERATIONS {
            assert!(V1_OPERATIONS.contains(&op));
            assert!(!NATIVE_OBSERVATION_OPERATIONS.contains(&op));
        }
        let still_capped: Vec<_> = V1_OPERATIONS
            .iter()
            .filter(|op| {
                !NATIVE_OBSERVATION_OPERATIONS.contains(op)
                    && !NATIVE_ACTION_OPERATIONS.contains(op)
            })
            .copied()
            .collect();
        assert_eq!(
            still_capped,
            vec!["window_action", "input_move", "input_hotkey"]
        );
    }

    /// #404: a macOS hello whose input operations all claim delivery, with
    /// the given `permissions` object spliced in (or none).
    fn macos_input_hello(permissions: Option<&str>) -> String {
        let permissions = permissions
            .map(|permissions| format!(r#""permissions":{permissions},"#))
            .unwrap_or_default();
        format!(
            r#"{{"id":1,"ok":true,"protocol":"orcel-computer-host/2","host":"orcel-native-host","platform":"macos","backend":"ax",{permissions}"capabilities":{{"hello":{{"support":"delivered"}},"list_windows":{{"support":"delivered"}},"semantic_action":{{"support":"delivered"}},"input_click":{{"support":"delivered","delivery":"background"}},"input_key":{{"support":"delivered","delivery":"background"}}}}}}"#
        )
    }

    /// #404: the SPI is gated by orceld's environment, and the kernel checks
    /// the host applied it. A macOS host whose hello reports the SPI as the
    /// kernel opted in serves raw input on the matching route; any other
    /// report, or none, leaves raw input unavailable with the reason, and
    /// nothing else changes.
    #[test]
    fn macos_raw_input_needs_the_spi_report_to_match_the_kernels_opt_in() {
        for (opt_in, route) in [
            (false, InputRoute::MacosPublicCgEvent),
            (true, InputRoute::MacosSkyLightSpi),
        ] {
            let raw = macos_input_hello(Some(&format!(
                r#"{{"accessibility":true,"macos_background_spi":{opt_in}}}"#
            )));
            let host = negotiate_with("macos", opt_in, |_| Ok(frame(&raw))).unwrap();
            assert_eq!(host.input_route(), route);
            assert!(host.require("input_click").is_ok());
            assert!(host.require("input_key").is_ok());
        }
        let refused = [
            (
                false,
                Some(r#"{"macos_background_spi":true}"#),
                "macos_background_spi_mismatch",
            ),
            (
                true,
                Some(r#"{"macos_background_spi":false}"#),
                "macos_background_spi_mismatch",
            ),
            (false, None, "macos_background_spi_unreported"),
            (true, None, "macos_background_spi_unreported"),
            (
                false,
                Some(r#"{"accessibility":true}"#),
                "macos_background_spi_unreported",
            ),
            (
                false,
                Some(r#"{"macos_background_spi":"false"}"#),
                "macos_background_spi_unreported",
            ),
            (
                true,
                Some(r#"{"macos_background_spi":1}"#),
                "macos_background_spi_unreported",
            ),
        ];
        for (opt_in, permissions, reason) in refused {
            let raw = macos_input_hello(permissions);
            let host = negotiate_with("macos", opt_in, |_| Ok(frame(&raw))).unwrap();
            assert_eq!(host.input_route(), InputRoute::None, "{permissions:?}");
            for op in ["input_click", "input_key"] {
                let error = host.require(op).unwrap_err();
                assert_eq!(error.code, FailureCode::ProviderUnavailable, "{op}");
                assert!(error.message.contains(reason), "{op}: {error:?}");
            }
            // Observation and semantic actions do not depend on the SPI.
            assert!(host.require("list_windows").is_ok());
            assert!(host.require("semantic_action").is_ok());
        }
    }

    /// #404: the route the approval prompt names, for every host.
    #[test]
    fn the_input_route_is_named_for_every_host() {
        assert_eq!(NegotiatedHost::v1().input_route(), InputRoute::WindowsHost);
        let windows = negotiate_with("windows", false, |_| Ok(frame(V2_WINDOWS_HELLO))).unwrap();
        assert_eq!(windows.input_route(), InputRoute::WindowsHost);
        let x11 = negotiate_with("linux", false, |_| Ok(frame(V2_LINUX_HELLO))).unwrap();
        assert_eq!(x11.input_route(), InputRoute::X11VirtualMaster);
        let wayland = V2_LINUX_HELLO.replace("atspi-x11", "atspi-wayland");
        let wayland = negotiate_with("linux", false, |_| Ok(frame(&wayland))).unwrap();
        assert_eq!(wayland.input_route(), InputRoute::None);
        // A Linux host claiming the macOS SPI is on is not one the kernel
        // can name a route for.
        let claims_spi = V2_LINUX_HELLO
            .replace(
                r#""capabilities":"#,
                r#""permissions":{"macos_background_spi":true},"capabilities":"#,
            )
            .replace(
                r#""input_click":{"support":"refused","reason":"capability_denied"}"#,
                r#""input_click":{"support":"delivered"}"#,
            );
        for opt_in in [false, true] {
            let host = negotiate_with("linux", opt_in, |_| Ok(frame(&claims_spi))).unwrap();
            assert_eq!(host.input_route(), InputRoute::None);
            let error = host.require("input_click").unwrap_err();
            assert!(
                error.message.contains("macos_background_spi_mismatch"),
                "{error:?}"
            );
        }
        for route in [
            InputRoute::WindowsHost,
            InputRoute::MacosSkyLightSpi,
            InputRoute::MacosPublicCgEvent,
            InputRoute::X11VirtualMaster,
            InputRoute::None,
        ] {
            let named = route.describe();
            assert!(!named.is_empty() && named.is_ascii(), "{route:?}");
        }
        assert!(InputRoute::MacosSkyLightSpi.describe().contains("private"));
        assert!(InputRoute::MacosPublicCgEvent.describe().contains("public"));
    }

    #[test]
    fn native_hello_claiming_input_or_capture_is_capped_to_observation() {
        let claims_everything = V2_LINUX_HELLO
            .replace(
                r#""input_click":{"support":"refused","reason":"capability_denied"}"#,
                r#""input_click":{"support":"delivered"},"input_move":{"support":"delivered"},"input_hotkey":{"support":"foreground_only"},"semantic_action":{"support":"delivered"},"capture_window":{"support":"delivered"},"window_action":{"support":"delivered"},"cursor_position":{"support":"delivered"}"#,
            );
        for platform in ["linux", "macos"] {
            // A macOS hello must report the SPI capability for raw input to
            // be usable at all (#404); this one reports it off, as the
            // kernel opted out.
            let raw = if platform == "macos" {
                claims_everything
                    .replace("\"linux\"", "\"macos\"")
                    .replace("atspi-x11", "ax")
                    .replace(
                        r#""capabilities":"#,
                        r#""permissions":{"macos_background_spi":false},"capabilities":"#,
                    )
            } else {
                claims_everything.clone()
            };
            let host = negotiate_with(platform, false, |_| Ok(frame(&raw))).unwrap();
            for op in ["input_move", "input_hotkey", "window_action"] {
                let error = host.require(op).unwrap_err();
                assert_eq!(error.code, FailureCode::ProviderUnavailable, "{op}");
                assert!(
                    error.message.contains("observation_only"),
                    "{op}: {error:?}"
                );
            }
            // XP-11 and XP-12: a semantic action and five raw input
            // operations are no longer capped; the host's own claim decides,
            // and the adapter still needs an armed approval.
            assert!(host.require("semantic_action").is_ok());
            assert!(host.require("input_click").is_ok());
            assert!(host.require("list_windows").is_ok());
            assert!(host.require("cursor_position").is_ok());
            // XP-07: capture is an observation; the host's own claim decides.
            assert!(host.require("capture_window").is_ok());
        }
        // A native host that does not deliver capture or actions keeps them
        // unavailable, with its own reason.
        let no_capture = negotiate("linux", |_| Ok(frame(V2_LINUX_HELLO))).unwrap();
        let no_action = no_capture.require("semantic_action").unwrap_err();
        assert_eq!(no_action.code, FailureCode::ProviderUnavailable);
        assert!(
            !no_action.message.contains("observation_only"),
            "{no_action:?}"
        );
        let error = no_capture.require("capture_window").unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert!(!error.message.contains("observation_only"), "{error:?}");
        // Windows keeps whatever its host reports.
        let windows = negotiate("windows", |_| Ok(frame(V2_WINDOWS_HELLO))).unwrap();
        assert!(windows.require("input_click").is_ok());
    }

    #[test]
    fn native_platforms_never_fall_back_to_v1() {
        let offered = RefCell::new(Vec::new());
        let refuses_v2 = V1_REFUSES_V2.replace("orcel-windows-computer-host", NATIVE_HOST_IDENTITY);
        let error = negotiate("linux", |protocol| {
            offered.borrow_mut().push(protocol);
            Ok(frame(&refuses_v2))
        })
        .unwrap_err();
        assert_eq!(error.code, FailureCode::ProviderUnavailable);
        assert_eq!(offered.into_inner(), vec![PROTOCOL_V2]);
    }

    #[test]
    fn current_platform_is_a_closed_platform_tag() {
        assert!(PLATFORMS.contains(&current_platform()));
    }
}
