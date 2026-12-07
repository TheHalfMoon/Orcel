# `orcel-computer-host/2`: private native host protocol

Status: specification for backlog task XP-04 (proposed grain SG-000110). Authority delta: none. This is a private protocol between `orceld` and the native host process it spawns. It adds no tool, scope, approval path or listener.

Implementations:

- Windows host (Go): `apps/orcel-computer-host/protocol.go` (`decodeRequest`, `handleFrame`, `helloV2`, `windowsCapabilities`).
- Kernel adapter (Rust): `crates/orcel-provider-uia/src/host_protocol.rs` (negotiation, capability table, refusal mapping) and `crates/orcel-provider-uia/src/computer_host.rs` (session framing).
- macOS and Linux host (Rust, `orcel-native-host`, XP-06): `apps/orcel-native-host/src/protocol.rs` (frames, bounds, capability table), `supervisor.rs` (stdio loop, worker spawning), `worker.rs` (one observation or capture per worker), `cua_adapter.rs` (the allowlisted Cua tools and, XP-07, Cua's window capture), `map.rs` (window and element facts) and `capture.rs` (XP-07 capture rules). Observation only: section 5.2.

## 1. Design rules

1. `/2` is a strict superset of `/1`. Every `/1` operation, field, bound and refusal keeps its meaning.
2. A host that speaks `/2` keeps answering `/1` frames byte for byte as before. The `/1` vectors in `apps/orcel-computer-host/protocol_test.go` (`TestProtocolV1VectorsAreByteIdentical`) are frozen.
3. The capability table is advisory to the kernel. It can only make the adapter skip a call that cannot work. It never grants a capability: the kernel registry still enforces every binding, lease and approval. `delivered` is not permission.
4. Omission means unavailable. An operation missing from the table, or carrying a `support` value outside the closed set, is unavailable.
5. Refusal codes form a closed set. The adapter maps each one to an existing `orcel_contracts::FailureCode`. A new public failure code needs governance; this protocol adds none.

## 2. Transport and frames

- Transport: JSON lines over the host process's inherited stdin and stdout pipes. One request line, then exactly one response line. No listener, socket, port or second channel. Stderr is discarded by the adapter.
- Environment: the adapter starts the host with a cleared environment plus, on Windows, `SystemRoot`, `WINDIR`, `COMSPEC`, `TEMP`, `TMP` and `PATH` (unchanged from `/1`); on macOS `PATH`, `LANG` and `TMPDIR`; on Linux `PATH`, `LANG`, `HOME` and the display, session-bus and desktop variables X11, Wayland and AT-SPI clients read (`DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`, `XDG_SESSION_DESKTOP`, `DESKTOP_SESSION`, `SWAYSOCK`, `KDE_FULL_SESSION`). The native host passes its workers the same allowlist and nothing else, so no `CUA_*` switch reaches the vendored code; it adds `CUA_DRIVER_RS_ENABLE_WAYLAND=1` itself exactly when it serves the session as Wayland.
- Request bound: 64 KiB per line (`maxRequestBytes`). A longer line ends the host's read loop.
- Response bound: 16 MiB per line (`maxResponseBytes`, `MAX_HOST_RESPONSE_BYTES`). The host replaces an oversized response with `output_limit`; the adapter refuses a longer line with `OutputLimit`.
- Other bounds (unchanged from `/1`): 64 windows, 256 tree nodes, tree depth 8, 8 MiB capture at most 7680x4320, 16 KiB text or value, 64-byte key, scroll of at most 20 ticks per axis, worker timeout 8000 ms, 2 worker attempts for observation and 1 for mutation.
- Request ids: the adapter numbers requests from 1 and never reuses an id within a session. Every response must echo the request `id`, the negotiated `protocol` and the host identity `host`: `orcel-windows-computer-host` on Windows, `orcel-native-host` on macOS and Linux. Any mismatch is `ProviderUnavailable`.

### 2.1 Request frame

```json
{"id": 7, "protocol": "orcel-computer-host/2", "op": "observe_window", "max_nodes": 256, "max_depth": 8,
 "window": {"kind": "hwnd", "id": 1312, "expected_pid": 4410, "expected_start_generation": 133702, "expected_window_nonce": 9}}
```

Request fields are the `/1` fields (`hwnd`, `expected_pid`, `expected_start_generation`, `expected_window_nonce`, `max_nodes`, `max_depth`, `element_runtime_id`, `semantic_action`, `window_action`, `value`, `x`, `y`, `to_x`, `to_y`, `button`, `click_count`, `scroll_x`, `scroll_y`, `text`, `key`, `expected_last_input_tick`) plus `window`.

`element_runtime_id` names a `semantic_action` target or, on `observe_window`, a subtree root (SG-000128 slice 1b), and nothing else. Any other operation that carries it gets `invalid_request`, and the id is at most 512 bytes.
- **Windows computer host:** it finds the root inside the same bound window with a bounded search: 4096 nodes, depth 64, raw view, content elements only. It then returns the tree below that root with the unchanged `max_nodes` / `max_depth` caps (256 nodes, depth 8 below the root). A root that does not resolve there is `target_stale`, and nothing is observed. The `semantic_action` lookup uses the same bounded search, so an element that orceld issued from a subtree read can be acted on under the action's unchanged approval when it lies within that search. An element beyond it is `target_stale`: the lookup fails closed and never widens.
- **Client check:** the adapter accepts a subtree reply only if its single root element is the requested runtime id. A host that ignored the field and answered with the whole window is refused.
- **macOS and Linux native host:** it does not serve subtrees and refuses `observe_window` with `element_runtime_id` (`capability_denied`). The adapter never sends one to it.

`x`, `y`, `frame_width` and `frame_height` (SG-000036 bounded execution, Windows computer host only) are a point of one capture frame of the bound window and that frame's size. All four are always given together, and the point must lie inside the frame (`invalid_request` otherwise). They appear on exactly two shapes.

**Mapping the point.** The host maps the point to the screen with the origin of the capture that produced a frame of that size:
- a Windows Graphics Capture frame covers the window's DWM extended frame bounds (`DWMWA_EXTENDED_FRAME_BOUNDS`, without the invisible resize border);
- a PrintWindow or GDI frame covers `GetWindowRect`.

A frame whose size matches neither is refused, because its origin is unknown. Every geometry read (the DPI checks, `GetWindowRect`, the DWM frame bounds, `ElementFromPoint` and the element's bounding rectangle) runs on a thread made per-monitor-aware-v2 for its duration and restored afterwards. If the thread's awareness cannot be set, the request is refused. The request is also refused unless the system DPI and the effective DPI of every monitor are 96. A DPI-unaware host would otherwise mix logical and physical coordinates. Scaled and mixed-DPI desktops stay unsupported until scaling is handled.

**Point read:** `observe_window` with the four fields, and no `element_runtime_id` and no `ref_tree`. It is read only.
- The host hit-tests the mapped point with UIA `ElementFromPoint`, using the hit only to name the element.
- The element it reports is the one found by that runtime id inside the bound window's own tree with the bounded search above. It must be of the bound process, and its bounding rectangle must contain the point. An overlapping window, another process, or a rectangle that misses the point is `target_stale`. An unknown origin, a scaled or mixed-DPI desktop, or a thread that cannot be made per-monitor aware is `capability_denied`.
- The answer is exactly one element, with no children and with `bounds` (its rectangle in frame coordinates). Its `patterns` also name `ExpandCollapse` when the element supports it. `bounds` appears on no other element.
- The adapter refuses a reply that is not exactly one childless element whose `bounds` contain the point. The kernel then requires the whole proposed region the point was derived from to lie inside `bounds`. A proposal that straddles two elements, or a point that landed on a neighbour, never binds an element.

**Point-bound semantic action:** `semantic_action` with the four fields, `element_runtime_id` and `expected_element` (required: `invalid_request` without it). Only `invoke`, `toggle`, `select` and `expand_collapse` may be point-bound, and `expand_collapse` exists only point-bound. The worker:
1. calls the human-priority hook (`semanticHumanPriorityHold`, a marked no-op until the founder confirms the PR #888 rule for semantic actions), so every check below runs after any hold;
2. checks the window binding;
3. finds the named element by its runtime id;
4. maps and hit-tests the point again, and requires the element there to be the named element (inside the bound window and process, containing the point);
5. compares `expected_element`;
6. calls only the one named pattern.

`expand_collapse` expands a collapsed or partly expanded element and collapses an expanded one; a leaf node is `target_stale`. Any refusal of a point-bound action, including an unknown origin, a scaled desktop or an awareness failure, is `target_stale`, with nothing called. Only the point read reports those geometry refusals as `capability_denied`. No pointer, keyboard or other synthetic input is ever sent, and there is no coordinate fallback.

**Residuals.**
- Steps 4 to 6 are not atomic. An application that moves the approved element between them still gets the pattern call on that same element, never on another one.
- A UIA runtime id is unique only while its element lives, so an application that reuses the approved element's id for a new element at the same point, with the same identity, passes the checks. That is still confined to the bound window of the approved process.

The macOS and Linux native host serves neither shape. The adapter refuses both with `capability_denied` before sending anything.

Under `/2` the host refuses an unknown field with `invalid_request`. Under `/1` it keeps ignoring unknown fields, as it always did. In particular, a `/1` frame that carries `window` has that field ignored, whatever its JSON type: the `/1` request shape has no `window` field, and only the strict `/2` path decodes it.

### 2.2 Response frame

```json
{"id": 7, "ok": true, "protocol": "orcel-computer-host/2", "host": "orcel-windows-computer-host", "elements": [...]}
{"id": 7, "ok": false, "protocol": "orcel-computer-host/2", "host": "orcel-windows-computer-host", "error": {"code": "target_stale", "message": "..."}}
```

The payload fields (`pong`, `windows`, `elements`, `capture`, `cursor`, `action`) are unchanged from `/1`. `/2` adds `platform`, `backend` and `capabilities`, which appear only on a `/2` hello response. Clients ignore response fields they do not know. Hosts may add response fields within `/2`, but only fields that grant nothing.

A request that cannot be parsed as JSON is answered with id `0` in `/1` framing, as before, because its generation is unknown.

## 3. Operations

The operation set is exactly the `/1` set of 16. `/2` adds no operation.

| Operation | Window binding | Kind |
|---|---|---|
| `hello` | no | session |
| `ping` | no | session |
| `shutdown` | no | session |
| `list_windows` | no | observation |
| `cursor_position` | no | observation |
| `observe_window` | exact | observation |
| `capture_window` | exact | observation |
| `semantic_action` | exact | mutation |
| `window_action` | exact, plus fresh human-input tick | mutation |
| `input_move`, `input_click`, `input_drag`, `input_scroll`, `input_type_text`, `input_key`, `input_hotkey` | exact, plus fresh human-input tick | mutation |

Any other `op` is refused with `capability_denied`.

## 4. Version negotiation

1. The adapter sends `{"id": 1, "protocol": "orcel-computer-host/2", "op": "hello"}`.
2. A `/2` host answers `ok: true` in `/2` with the hello fields of section 5. The adapter checks `host`, `platform` (in the closed set and equal to the platform the build serves) and `backend` (in the closed set), and bounds the table at 64 entries. Every later frame in the session uses `/2`.
3. A `/1` host answers with a refusal with `error.code` `invalid_request` in `/1` framing (`ok: false`, `protocol: "orcel-computer-host/1"`; the `/1` host says "protocol generation mismatch"). Only such a refusal makes the adapter send `{"id": 2, "protocol": "orcel-computer-host/1", "op": "hello"}` and run the session in `/1`, and only on Windows. On macOS and Linux there is no `/1` host and `/1` has no window kind, so the same refusal is a failed handshake. `orcel-native-host` itself answers any `/1` frame with exactly that refusal.
4. Any other answer is a failed handshake (`ProviderUnavailable`): a refusal with another code, a `/1` frame claiming success to a `/2` hello, a wrong host identity, an unknown or foreign platform or backend, or a backend the platform does not serve (Windows: `uia`; macOS: `ax`; Linux: `atspi-x11` or `atspi-wayland`). The negotiated backend fixes the window kind of every bound request in the session (section 6).
5. A transport failure during hello (the host exits, the pipe closes, or the JSON is corrupt) is a failed handshake at once. The adapter does not retry the hello and does not respawn. The provider reports unavailable until the next adapter construction.

A `/1` session has no capability table. The 16 `/1` operations keep their historical availability, and every other operation is unavailable.

Future generations follow the same pattern. `/N` is offered first and the adapter falls back one generation only on `invalid_request` in the older generation's framing. A host must answer each generation it implements in that generation's framing.

## 5. Hello response

```json
{
  "id": 1, "ok": true, "protocol": "orcel-computer-host/2", "host": "orcel-windows-computer-host",
  "platform": "windows",
  "backend": "uia",
  "capabilities": {
    "list_windows":   {"support": "delivered"},
    "capture_window": {"support": "delivered", "delivery": "background"},
    "input_click":    {"support": "foreground_only", "delivery": "foreground"},
    "input_hotkey":   {"support": "refused", "reason": "background_unavailable"}
  }
}
```

| Field | Values | Notes |
|---|---|---|
| `platform` | `windows`, `macos`, `linux` | Closed. Required. |
| `backend` | `uia`, `ax`, `atspi-x11`, `atspi-wayland` | Closed. Required. |
| `capabilities` | object keyed by operation | At most 64 entries. Keys that name no operation are dropped at negotiation, so an advertised unknown operation stays unavailable. |
| `capabilities.*.support` | `delivered`, `foreground_only`, `refused`, `unavailable` | Closed. Any other value is read as `unavailable`. |
| `capabilities.*.delivery` | `background`, `foreground` | Optional and informational. |
| `capabilities.*.reason` | a refusal code from section 7 | Optional. The adapter keeps it only when it is ASCII and at most 128 bytes, and uses it only in error text. |
| `host_version`, `donor`, `permissions` | informational | Optional. Sent by the macOS and Linux host (XP-06): its crate version, the Cua pin, and on macOS the Accessibility and Screen Recording booleans. The adapter ignores them. |

`delivered` and `foreground_only` are usable. Before sending a frame, the adapter refuses an operation whose support is `refused`, `unavailable` or absent, with `ProviderUnavailable` ("computer host does not deliver <op> on this machine (<reason>)"). `hello` itself is never gated.

### 5.1 Windows capability table

| Operation | support | delivery | Basis |
|---|---|---|---|
| `hello`, `ping`, `shutdown` | delivered | - | supervisor-only |
| `list_windows`, `observe_window`, `cursor_position` | delivered | - | Win32 enumeration, UIA in a sacrificial worker |
| `capture_window` | delivered | background | `PrintWindow`/DWM capture of the exact window |
| `semantic_action` | delivered | background | UIA patterns on the exact element |
| `window_action` | delivered | foreground | Win32 window commands, human-input tick required |
| `input_*` (7 operations) | foreground_only | foreground | `SetForegroundWindow` on the exact target, then `SendInput` |

The Go test `TestProtocolV2HelloReportsPlatformBackendAndCapabilities` requires exactly one entry for each of the 16 operations, with no extras.

### 5.2 macOS and Linux capability table (`orcel-native-host`, XP-06)

| Operation | support | reason when not delivered | Basis |
|---|---|---|---|
| `hello`, `ping`, `shutdown` | delivered | - | supervisor-only |
| `list_windows`, `observe_window` | delivered or unavailable | `permission_missing` (macOS without Accessibility or Screen Recording) or `provider_unavailable` (no display or session bus) | Cua `list_windows` and `get_window_state` in a one-shot worker |
| `cursor_position` | delivered or unavailable | `provider_unavailable` (no display; native Wayland, where a client cannot read the pointer) | Cua `get_cursor_position` and `get_screen_size` |
| `capture_window` | delivered (`delivery: background`) or unavailable | `permission_missing` (macOS without Accessibility, Screen Recording or, from macOS 15, replayd's recorded direct-capture consent for the app macOS holds responsible for the host) or `provider_unavailable` (no display or session bus; native Wayland, which offers this host no exact-window capture) | XP-07: Cua's window capture (ScreenCaptureKit window filter on macOS, MIT-SHM or `XGetImage` on X11; patch P-08) in a one-shot worker |
| `semantic_action` | delivered (`delivery: background`) or unavailable | the reason of `observe_window` (`permission_missing`, `provider_unavailable`) | XP-11: one accessibility action on the exact element, in a one-shot worker (section 5.3) |
| `input_click`, `input_drag`, `input_scroll`, `input_type_text`, `input_key` | delivered (`delivery: background`) or unavailable | the reason of `observe_window` (`permission_missing`, which on macOS also covers a missing recorded direct-capture consent: Cua's pixel tools measure a window's scale from a capture), or `provider_unavailable` (no readable human-input clock; native Wayland, which offers no non-interactive way to address one window; and, for `input_type_text` and `input_key` only, an X11 session without Cua's real input backend, an Xorg server with a uinput device the user can open, which a headless Xvfb cannot have) | XP-12: bounded raw input to the exact window, in a one-shot worker (section 5.4) |
| `window_action`, `input_move`, `input_hotkey` | refused | `capability_denied` | a window-manager command, a hover with no effect the kernel can verify, and a key chord that can reach a system shortcut |

The kernel caps this table (`host_protocol::NATIVE_OBSERVATION_OPERATIONS` and `NATIVE_ACTION_OPERATIONS`): on macOS and Linux every operation other than `hello`, `ping`, `shutdown`, `list_windows`, `observe_window`, `cursor_position`, (XP-07) `capture_window`, (XP-11) `semantic_action` and (XP-12) `input_click`, `input_drag`, `input_scroll`, `input_type_text` and `input_key` is unavailable (reason `observation_only`) whatever the host advertises. Capture is in the set because it is an observation: it reads one window's pixels and changes nothing. The other six are mutations, and being in the set does not authorize anything: the adapter sends a semantic action to a native host only while an approval bound to the exact target is armed (section 5.3), and a raw input only while an approval bound to the exact window and the exact input is armed (section 5.4). `window_action`, `input_move` and `input_hotkey` stay unavailable. orceld starts the host only from a pinned path (`orcel_provider_uia::trusted_native_host_path`, the XP-10 helper rule): `ORCEL_COMPUTER_HOST_BIN` must be an absolute canonical path next to orceld or at `/usr/libexec/orcel/orcel-native-host`, a file owned by root or this user that nobody else can write, in directories nobody else can write; `PATH` is never searched. The check records the file's device, inode, size and SHA-256. Immediately before the spawn the adapter opens the file once and checks, through that descriptor, that it is still the same file: device and inode against the path, size, the SHA-256 of the bytes read through the descriptor, owner and mode (`TrustedHostBinary::open_verified`). A file replaced by rename, rewritten in place, loosened or swapped for a symlink in between is refused. On Linux the host is then started from that descriptor (`/proc/self/fd/N`), so the path is not resolved again. Two windows remain, both open only to root and this user, who can already replace orceld itself: on macOS, which has no descriptor exec, the host is started by path right after the descriptor check; and on Linux the descriptor names the same inode the path did, so a process of the same user (or root) can still rewrite the file in place between the digest and the exec. A host under `/Applications` (`root:admin` 0775) is refused by the ancestor rule; see the XP-16 note in CROSS_PLATFORM_ARCHITECTURE.md section 7.

### 5.3 Semantic actions on `orcel-native-host` (XP-11)

`semantic_action` takes the window reference, `semantic_action` (the closed verbs `invoke`, `set_value`, `select`, `toggle`, `scroll`), `element_runtime_id`, and `value` for `set_value` (the text) and `toggle` (`"true"` or `"false"`, the state it asks for). The host acts on a toggle only when the live element is not already in that state; otherwise it is `target_stale`, so a toggle never flips blindly. Any field that could carry a point, a button, a key, text to type, a scroll amount, a tick, a window action or a tree bound (`x`, `y`, `to_x`, `to_y`, `button`, `click_count`, `scroll_x`, `scroll_y`, `text`, `key`, `expected_last_input_tick`, `window_action`, `max_nodes`, `max_depth`) is `invalid_request`, and so is a `value` on any verb but `set_value` and `toggle`, a toggle without `"true"` or `"false"`, an unknown verb and an unbound frame, all before native work. `scroll` is `capability_denied`: Cua delivers it as a wheel event at a screen position, which is pixel-addressed input; it is the `input_scroll` operation of section 5.4, under its own approval, never a semantic action. The success answer is `action: {"state": "completed", "action": "semantic_<verb>"}`.

Element identity. `runtime_id` in an `observe_window` tree is `e<index>-<16 hex>`: the element's index in Cua's document-order list and a digest of its role, label, advertised actions and its parent's digest. It carries no value and is not Cua's `element_token`, which names a snapshot of one process and means nothing to the next worker. The worker that acts lists the window and its tree again, recomputes the ids over the same bounded set (256 nodes, depth 8) and acts only on the one element whose id equals the request's. An id that is absent, ambiguous or outside the bounded tree is `target_stale`. A tree that moved or an element whose role, label, actions or parent changed has another id, so an action never lands on a neighbour.

Order of checks in the worker, all before one action is delivered: the exact window binding and owner identity (the `observe_window` checks, `target_stale`; an owner that runs as another user, is a protected executable, or is any Orcel executable is `protected_surface`); the window is not a protected surface (`protected_surface`: Orcel approval, trust and revoke windows, lock and authentication surfaces, the kernel's markers) and is on screen (`provider_unavailable`; the host acts only on a window the user can see); the element is found by its id; the verb suits the live element; the element is enabled and is not a password, secret or secure field (`protected_surface`); the owner's start generation is read again. The host acts on web content except that `set_value` into web content is `capability_denied`, because an accessibility value write there is echoed back without reaching the page.

| Verb | Acts on | Delivered as |
|---|---|---|
| `invoke` | Button, Hyperlink or MenuItem that advertises an activation action and is not a toggle | macOS `AXPress`; Linux AT-SPI `doAction` |
| `toggle` | CheckBox or toggle Button | the same activation action |
| `select` | RadioButton, TabItem, ListItem or TreeItem that advertises one | the same activation action |
| `set_value` | text field, slider or spin button outside web content | macOS `AXValue` write; Linux `EditableText` or `Value` write |

Each is one accessibility call on the exact element through the P-09 tool of the vendored Cua crates (`PATCHES.md`). There is no fallback: an element that lacks the action is `capability_denied` ("no pointer fallback"); a declined AT-SPI `doAction` is `postcondition_failed`; an unacknowledged one is `outcome_unknown` with the message that it must not be repeated. The supervisor runs a semantic action in one worker attempt (observation gets two), kills it at 8 s with `timeout`, and says in the message that the action may have been delivered. The kernel registry observes the window again after every action. Immediately before acting, the Linux tool re-reads the live AT-SPI object's role and checked state and the macOS tool re-reads `AXRole`, `AXSubrole`, `AXEnabled` and a toggle's `AXValue`: a changed role is `target_stale`, a password or secure field is `protected_surface`.

Approval. The host cannot see an approval and does not claim to. In the kernel, `ComputerHostAdapter` delivers a semantic action to a native host only while `authorize_semantic` has armed the approval for exactly that window, element, verb and value digest, on the window binding (pid, start generation, nonce) it had when it was armed. The caller (orceld) arms it after `consume` of the approval for the registry's server-resolved binding; the armed approval is used up by the next action whether or not it succeeds, and the caller disarms it (`disarm_semantic`) when the registry call returns, so a call that fails before reaching the adapter leaves nothing armed; a toggle's approval covers the requested state (`"true"` or `"false"`); a window replaced since (a new nonce) is `TargetStale`; scroll is refused in the adapter without a frame. A Windows host is unchanged and is not armed. orceld's `require_full_user_desktop` (the Full User lease) is still Windows-only, so no approved action reaches a native host through orceld on macOS or Linux until that lease exists off Windows; this task adds no way around it.

The availability comes from a worker probe at hello time (macOS: the Cua `check_permissions` tool, read without prompting; Linux: the session variables). A failed probe never fails the handshake; it marks observation unavailable. Every observation request re-checks in its own worker and refuses with the same code. The host never prompts for a permission. A refused or unavailable operation sent anyway is answered with `capability_denied`, or with the code of the probe, before any native work.

### 5.4 Raw input on `orcel-native-host` (XP-12)

Five operations deliver pointer, scroll and key input to one exact window: `input_click`, `input_drag`, `input_scroll`, `input_type_text` and `input_key`. They are `foreground_only` on Windows; here they are `delivered` with `delivery: background`. The host never raises, focuses or restores a window, and never sends a foreground delivery mode, a `scope`, a modifier, an element token or a capture id to the vendored tools (`cua_adapter::InputCall`).

Fields. Each operation takes the window reference, `expected_last_input_tick` and exactly these, and any other field is `invalid_request` before native work:

| Operation | Fields |
|---|---|
| `input_click` | `x`, `y`, `button` (`left` or `right`, default `left`), `click_count` (1 to 3, default 1) |
| `input_drag` | `x`, `y`, `to_x`, `to_y` |
| `input_scroll` | `x`, `y`, `scroll_x`, `scroll_y`: exactly one axis, 1 to 20 lines, up and left negative |
| `input_type_text` | `text`: 1 to 256 characters, no control character |
| `input_key` | `key`: one of Enter/Return, Tab, Escape, Space, Backspace, Delete, Up, Down, Left, Right, Home, End, PageUp, PageDown, or one letter or digit |

Coordinates are window-relative points from the top-left of the window as `list_windows` frames it, `[0, width) x [0, height)`. A point outside the live frame is `invalid_request`; it is refused and never clamped onto the edge, because a clamped event is not the event the approval named. A negative or absurd (above 1,000,000) coordinate is refused before the window is looked up. On macOS the host multiplies the points by the backing scale it measures from a capture of the window (1 or 2; any other ratio is `provider_unavailable`) before it calls the vendored tool, which takes physical window pixels.

A key chord (`ctrl+alt+delete`, `cmd+q`, `cmd+space`, `alt+f4`, `super+l`), a modifier name, a function key and any name containing `+`, `-` or a space are `capability_denied`. A name outside the closed set is `invalid_request`. There is no way to name a combination that reaches lock, log out, force quit, Spotlight, task switching or a screenshot. `input_hotkey` and `input_move` are refused for the same reason: no combination is delivered, and a hover has no effect the kernel can verify.

Delivery units. The host does not deliver a request as one opaque call. A click, a drag, a scroll and a key are one unit each. Typed text is delivered eight characters at a time. Before every unit, and again before the first, the worker proves the following on live facts, in this order: the window binding and owner identity (same process instance, same window id and application, so the nonce matches), not a protected surface (owner-based, as in section 6), on screen and on the current Space, the same frame the points were checked against (a window that moved or resized is `target_stale`), not covered, the owner's start generation, and the human-input tick. A click, drag or scroll is refused when any window in front of the target covers a point the unit touches; a key or typed text is refused when one covers the centre of the window. On X11 the XP-07 exposure check decides (the whole window must be its own); on macOS the stacking order of every on-screen window decides, and an unreadable order is not a proof. The window's observed tree must show no secure text field (`protected_surface`): a click can focus one, and the host cannot tell which element holds the focus. A target the vendored tool cannot reach without taking the foreground (a GTK, WebKit or Chromium application on X11 in a session with no real pointer backend, which Xvfb cannot have) is `background_unavailable` (kernel: `capability_denied`), and a point Cua finds covered (`target_occluded`) is `background_occluded`; the host never retries in the foreground. A unit refused after an earlier one was delivered is `outcome_unknown` with the number of units delivered, and is never repeated.

Human-input binding. `cursor_position` reports `last_input_tick`: the milliseconds on the machine's monotonic clock at which the person last touched the keyboard or pointer (macOS: `CGEventSourceSecondsSinceLastEventType` over the combined session; X11: the MIT-SCREEN-SAVER idle time; both are 0 when unreadable, and then no input is served because the hello says `provider_unavailable`). The kernel reads it after the approval is consumed and sends it as `expected_last_input_tick`. A live tick newer than that by more than 30 ms (clock jitter) means the person acted since, and the unit is not sent: `user_active`, an execution state the adapter returns as a `DesktopActionResult`. The three-second manual-intervention rule: the worker requires the person to have been quiet for 3000 ms (`QUIET_MS` of `crates/orcel-browser-session/src/machine.rs`, the single source of truth, pinned by a test in each host) before the first unit. It waits out the remainder and holds the input (`user_active`, nothing sent) if the tick moves meanwhile; a clock it cannot read means the person's activity cannot be determined, and the input is held (`user_active`) rather than sent. Between the units of one request the host reads the tick again 40 ms after each unit. On macOS the host's events (posted to one process) never move the session clock, so the tick must be exactly what it was, up to the reader's 1 ms rounding. On X11 the X server counts the host's events as input, so the tick may also lie inside that unit's delivery call: from the clock read just before the call to the one just after it returns, with 20 ms of reading slack on either side; the 40 ms settle wait is outside that window. Anything else is the person, and stops the rest (`user_active` before the first unit, `outcome_unknown` after one landed). The person's keystrokes are never adopted as a new baseline. Typed text and keys also re-read the accessibility tree before every unit and refuse a window with a secure field or with no readable tree.

Keyboard on X11. Cua's background key route is a virtual master keyboard fed by a uinput device. Where `/dev/uinput` cannot be opened or the server is Xvfb, the hello says `unavailable` (`provider_unavailable`) for `input_type_text` and `input_key` alone and still serves the three pointer operations; a pointer to a GTK, WebKit or Chromium application needs the same backend and is `background_unavailable` without it, which no hello can say because it depends on the target.

Wayland. Raw input is `provider_unavailable`. A Wayland client cannot read the human-input clock or address one window without the user's interaction (the portal and libei routes ask the user, and the GNOME helper is a Shell extension the user installs and enables with a session restart; KWin documents a focus race). This host defines no non-interactive path, so it returns Unavailable instead of guessing, and installs nothing.

Kernel gate. `ComputerHostAdapter::authorize_input(hwnd, action)` arms one approval after orceld consumed the approval for the request: the window and the SHA-256 digest of the exact input (`input_sequence_digest`: operation and every argument), on the window's host binding (pid, start generation, nonce). `execute_raw_input` to a native host takes it: no approval is `capability_denied`; another window or another input is `capability_denied`; a window replaced since is `target_stale`; and an approval is used up by the first input whether or not it succeeds, so a replay is refused. The kernel also refuses before it arms: a negative coordinate, a button other than left or right, a click count outside 1 to 3, text over 256 characters or with a control character, a scroll that is not one axis of 1 to 20 lines, a key that is empty, over 32 bytes or contains `+`, `-` or a space, a hover and a chord (`check_native_input_limits`, which orceld also runs before it asks the user). Raw input to one adapter is paced: a second sequence within 250 ms of the last is `capability_denied` (rate limited). One approval is one input: at most 3 clicks, one drag of 500 ms in 20 steps, 20 scroll lines, 256 characters or one key.

The success answer is `action: {"state": "completed", "action": "<operation>"}`. The supervisor runs a raw input in one worker attempt with four times the worker deadline, and says in a timeout that the input may have been delivered.

## 6. Window identity

Every bound request carries a platform-tagged window reference:

```json
{"kind": "hwnd" | "cgwindow" | "x11" | "wl_toplevel", "id": u64,
 "expected_pid": u32, "expected_start_generation": u64, "expected_window_nonce": u64}
```

- `kind` is closed. A host serves only its platform's kinds (Windows: `hwnd`). It refuses any other kind with `invalid_request`.
- All five fields are required. A missing binding is refused with `invalid_request` ("exact window binding is required"), as in `/1`.
- `id` is opaque to the kernel. It is meaningful only to the host that issued it, together with `expected_pid`, `expected_start_generation` (process start generation; Windows: creation time) and `expected_window_nonce` (host-issued). If any of these no longer matches the live window, the host refuses with `target_stale`.
- The legacy `/1` fields (`hwnd` plus the three `expected_*` fields) stay accepted in `/2` frames from Windows callers. A frame that sends both `window` and any legacy window field is refused with `invalid_request`.
- The Windows host turns `window` into the `/1` fields before any native work, and gives the sacrificial worker a `/1` frame, so the worker and its response binding are unchanged. The Rust adapter sends `window` under `/2` and the legacy fields under `/1`.
- `orcel-native-host` serves `cgwindow` on macOS, `x11` on Linux X11 and `wl_toplevel` on Linux Wayland, and refuses the legacy `/1` fields with `invalid_request`. `id` is the Cua window id (CGWindowID, X11 window id, or the Wayland toplevel id that a Cua compositor route attests). `expected_start_generation` is the start generation of the owner from `orcel-platform` (XP-03). The nonce hashes the kind, id, pid, start generation, Linux boot id and owning application. Before observing, the worker lists the live windows of the pid, re-reads the facts of the owner and recomputes the nonce; after the tree walk it reads the start generation again. Any difference is `target_stale`. Windows without an attested owner pid are never listed; identity is never inferred from a title. Windows of processes running as another user, and of protected executables (Orcel itself, `loginwindow`, `SecurityAgent`, `ScreenSaverEngine`, `coreautha`; polkit agents and screen lockers on Linux), are never listed or observed.

`capture_window` on `orcel-native-host` (XP-07) uses the same binding checks as `observe_window`, then, in this order and before any pixel is read: the window's title and owning application must not match the kernel's protected-window markers (`protected_surface`; the host mirrors `is_protected_window` of `orcel-provider-uia` and a host test keeps the lists equal); the window must be on screen and not minimized (`provider_unavailable`; the host never restores, raises, focuses or moves it); its reported size must fit 7680x4320 and 8 MiB of RGBA (`output_limit`); and on X11 it must be wholly exposed: not covered by any viewable window stacked above it, not clipped by the screen or a parent (`provider_unavailable`, `window_obscured` or `window_clipped`), because X11 capture reads the screen's copy of the window. After the capture the worker re-reads the owner's start generation and, on X11, the exposure; a change discards the frame. The frame is converted to unpadded RGBA8 within the same bounds (`output_limit`, never scaled down). No pointer is drawn. There is no display, monitor or region form: a request field naming one is an unknown field (`invalid_request`).

Process facts in `list_windows` (`pid`, `start_generation`, `generation_source`, `session_id`, `session_verified`) are unchanged. XP-03 supplies the macOS and Linux generation sources.

### 6.1 Windows raw input: the three-second manual-intervention rule

The Windows host holds every raw input and window action until the person has been idle for 3000 ms, and never sends input to fight them (`apps/orcel-computer-host/user_activity.go`, `user_activity_windows.go`).

- Telling the person from Orcel. Every event the host injects carries a per-process random 31-bit marker in `dwExtraInfo`, compared on the low 32 bits (Windows passes only those for pointer events; bit 31 is always clear, so the marker never matches the touch and pen signature). While an input worker holds and delivers, it runs a low-level keyboard and mouse hook (`WH_KEYBOARD_LL`, `WH_MOUSE_LL`; no elevation, no setting changed, every event passed on unchanged). The hook keeps three counts and nothing else about any event: events that were not injected, events injected without the marker, and Orcel's own marked events. The first two are the person's. Before the worker starts, only `GetLastInputInfo` is available, and Orcel's own `SendInput` moves it too. The supervisor therefore keeps a record of Orcel's last input (the last-input tick its final event left, and the person's tick before it), taken out of the worker's response and never forwarded, and passes it to the next held worker through the worker's environment. A live tick exactly equal to Orcel's own means nobody touched anything since; any other tick is the person's.
- The hold. The worker reads the live tick, which must equal `expected_last_input_tick` (else `user_active`), and waits until 3000 ms after the person's last input, requiring the tick not to move and the hook to count none of the person's events meanwhile. A last-input tick later than the clock is held at once. The window binding and layout frame are checked again after the wait.
- During the action. Before every `SendInput` call, and right before a window action, the hook must have counted none of the person's events, and it must have counted every event Orcel sent so far (its liveness canary, with a bounded 200 ms wait measured on the clock): Windows can remove a low-level hook without telling its owner, and a hook that stops seeing Orcel's own events is treated as gone, which holds. The last-input tick must also be the baseline or inside Orcel's previous call (32 ms before it to 64 ms after it). During continuous delivery those windows overlap, so the tick check backs the hook up but cannot replace it; the canary is what proves the hook is still working. A hook removed silently within about 64 ms of the person's input can let at most one more batch through before the next canary check holds, and `finish` could then record the person's tick as Orcel's own. Moving the focus injects no input and leaves the last-input tick where it was (checked on the Windows runner by `TestFocusMoveLeavesTheLastInputTickLive`), so nothing during it is excused: the next boundary requires the hook to have counted none of the person's events and the last-input tick to be exactly the baseline, which also shows input made while the hook was gone. The first sign of the person stops the action at that boundary: `user_active` if nothing changed, `outcome_unknown` (do not repeat) once Orcel moved the focus or sent an event. Only the release of a button or key this action itself pressed is sent after that, so the person's own movement never becomes a drag or a shortcut.
- Fail safe. A hook that cannot be installed or stops counting Orcel's own events, a tick or clock that cannot be read, or a person who does not stay idle within the bounded wait, is `user_active`: held, never sent. Hold messages say only whether the hook saw keyboard or pointer events, and whether they were not injected or injected by another program; never a count or any content.

## 7. Refusal codes

`error.code` is drawn from a closed set. In a `/2` session the adapter maps each code to an existing `orcel_contracts::FailureCode` (`host_protocol::map_refusal_code`). A `/1` session keeps the exact `/1` mapping (section 7.1), so `/1` meanings do not change.

| Host code | Meaning | `FailureCode` |
|---|---|---|
| `invalid_request` | malformed frame, unknown `/2` field, wrong generation, bad bounds | `InvalidRequest` |
| `capability_denied` | operation not exposed by the private host | `CapabilityDenied` |
| `target_stale` | window or element binding no longer matches the live target | `TargetStale` |
| `permission_missing` | OS permission (for example macOS Accessibility or Screen Recording) not granted | `ProviderUnavailable` |
| `background_unavailable` | the operation cannot be delivered without taking the foreground | `CapabilityDenied` |
| `background_occluded` | the target is occluded for background delivery | `CapabilityDenied` |
| `background_uipi_blocked` | integrity-level isolation blocks delivery | `CapabilityDenied` |
| `protected_surface` | secure desktop, password field, or other protected surface | `CapabilityDenied` |
| `output_limit` | response would exceed a bound | `OutputLimit` |
| `timeout` | native work exceeded its deadline | `ProcessTimeout` |
| `provider_unavailable` | native backend or worker failed | `ProviderUnavailable` |
| `postcondition_failed` | native action ran but its postcondition did not hold | `ProviderUnavailable` (as in `/1`) |
| `cancelled` | human input arrived after the bound tick, so the mutation was not sent (the Windows host still emits it when focus cannot be taken) | outcome state (below) |
| `user_active` | the three-second manual-intervention rule held the input: the person used the keyboard or pointer after the bound tick or within 3000 ms before delivery, or their activity cannot be determined; nothing was sent | outcome state (below) |
| `outcome_unknown` | a mutation may have been delivered, but the host lost the result | outcome state (below) |

Any code outside this table maps to `ProviderUnavailable`.

### 7.1 `/1` session mapping (unchanged)

| Host code | `FailureCode` |
|---|---|
| `invalid_request` | `InvalidRequest` |
| `capability_denied` | `CapabilityDenied` |
| `target_stale` | `TargetStale` |
| `output_limit` | `OutputLimit` |
| anything else | `ProviderUnavailable` |

For raw input and window actions, `cancelled`, `user_active` and `outcome_unknown` are execution states, not errors. The adapter returns them as a `DesktopActionResult` with that `state`, exactly as in `/1`. A mutation is never retried after `outcome_unknown`. On any other path they map to `ProviderUnavailable`.

`postcondition_failed` keeps its `/1` mapping so this task changes no client-visible code. Moving it to `PostconditionFailed` is a separate, governed change.

The `background_*` codes come from the Cua Driver action-result contract (`libs/cua-driver/docs/action-result-contract.md`, used as reference only). The Windows host does not emit them today. It reports raw input as `foreground_only` instead.

## 8. Security properties

- No new authority. The table only narrows what the adapter attempts. Registry bindings, leases, approval classes and the human-input tick are unchanged.
- No new surface. Same 16 operations, same pipes, same environment scrub, same sacrificial worker. `/2` adds no field to any non-hello response.
- Fail closed. Unknown generation, platform, backend, window kind, `/2` field, support value or refusal code all lead to refusal or unavailability, never to a wider fallback.
- No retry storm. A failed hello is final for that adapter instance. Mutations keep their single attempt.

## 9. Compatibility and rollback

- `/1` callers (including `apps/orcel-mcp/src/sg000094-host-ci.test.ts`) see identical bytes.
- New adapter with an old host: negotiation falls back to `/1` on `invalid_request`.
- Old adapter with a new host: it sends `/1` and gets `/1` bytes.
- Rollback: revert the Go change and the adapter falls back to `/1` automatically. Revert the adapter change and it speaks `/1` only.

## 10. Test evidence

| Property | Test |
|---|---|
| `/1` byte identity | Go `TestProtocolV1VectorsAreByteIdentical`, `TestProtocolV1BoundRequestReachesWorkerUnchanged` |
| `/2` hello, platform, backend, one entry per operation | Go `TestProtocolV2HelloReportsPlatformBackendAndCapabilities` |
| `/2` unknown field, foreign kind, mixed or partial binding refused | Go `TestProtocolV2RefusesUnknownFieldsAndForeignWindowKinds` |
| Window reference normalized for the worker, refusals re-framed in `/2` | Go `TestProtocolV2WindowReferenceIsNormalizedForTheWorker` |
| Negotiation picks `/2` and stores the table | Rust `host_protocol::tests::negotiation_picks_v2_and_stores_the_capability_table` |
| Omitted or unknown capability is unavailable | Rust `omitted_or_unknown_capability_is_unavailable` |
| `/1` host still works | Rust `v1_host_that_refuses_v2_as_invalid_request_still_works` |
| SG-000036 point read and point-bound semantic action: the point and the frame size all or none, the point inside the frame, frame sizes on these two shapes only, only activation patterns point-bound and always with `expected_element`, `expand_collapse` only point-bound, no subtree root or ref tree on a point read, no raw-input tick, strict `/2` decoding, `bounds` only on a point read | Go `TestPointReadNeedsAFramePointAndNothingElse`, `TestOnlyActivationPatternsArePointBound`, `TestBoundedClickNeedsNoRawInputTickAndIsNeverPointerInput`, `TestFramePointFieldsDecodeStrictlyAndBoundsAreOptional` |
| SG-000036 adapter frames: a point read carries only the bound window, the point and the frame size; a reply that is not exactly one childless element whose `bounds` contain the point is refused; a bounded click names its pattern, element, identity, point and frame size and is never `input_*`; native hosts, unbound windows and points outside their frame get no frame. Kernel: the whole proposed region must lie inside the element's `bounds` | Rust `computer_host::tests::sg000036_*`, `sg000036_tests::a_proposal_that_is_not_wholly_on_the_element_never_binds_it` |
| SG-000036 live, with points measured on the captured frame: a button Invoke changes what the window shows, a text field's Value is set, a click on a text field is refused at resolution as a text field, and a click whose element was replaced at the same point (the approved element still alive elsewhere) is refused by the point check (`target_stale`) with the window unchanged | Rust `crates/orcel-provider-uia/tests/uia_execute_live.rs` against the freshly built Go host and a disposable Windows Forms window (Windows CI with `ORCEL_UIA_EXECUTE_LIVE=1`) |
| Fallback only on `invalid_request` | Rust `other_refusals_never_fall_back_to_v1` |
| Host crash during hello is unavailable, no retry | Rust `host_crash_during_hello_is_unavailable_without_retry` |
| Identity, platform and backend checks; bounds | Rust `v2_hello_must_match_identity_platform_and_backend`, `capability_table_and_reasons_are_bounded` |
| Closed refusal mapping in `/2`; `/1` mapping unchanged | Rust `refusal_codes_map_onto_existing_failure_codes`, `v1_sessions_keep_the_v1_refusal_mapping` |
| Advertised unknown operation stays unavailable | Rust `advertised_unknown_operation_stays_unavailable` |
| Real Go host answers `/1` and `/2` hello on windows-latest | Node `apps/orcel-mcp/src/sg000094-host-ci.test.ts` |
| Per-generation framing of bound requests | Rust `computer_host::tests::bound_requests_are_framed_per_negotiated_generation` (Windows) |
| Real host negotiates `/2` | Rust `configured_host_handshake_is_exact` (Windows, with `ORCEL_COMPUTER_HOST_BIN`) |
| Kernel cap: a native hello claiming input or semantic actions is held to observation; capture is accepted as an observation only when the host delivers it | Rust `host_protocol::tests::native_hello_claiming_input_or_capture_is_capped_to_observation`, `native_observation_set_holds_capture_and_no_mutation` (all OSes) |
| Pinned host path: `/tmp`, `PATH` names, symlinks and writable files refused | Rust `native_host_path::tests::*` (Linux and macOS), orceld `xp06_tests::xp06_unpinned_host_bins_are_refused` |
| Native identity, platform/backend pairing, window kind per backend, no `/1` fallback off Windows | Rust `host_protocol::tests::native_host_negotiates_identity_and_window_kind_per_backend`, `native_platforms_never_fall_back_to_v1` (all OSes) |
| Adapter over a scripted native host: bound frames carry the kind of the backend; mutations refused before any frame; capture bound and decoded, display scope refused, foreign format or size refused; `permission_missing` unavailable; identity echo; output bound; refusal mapping | Rust `computer_host::tests::native_*`, `missing_permission_makes_observation_unavailable_without_a_frame`, `responses_must_echo_the_native_identity`, `oversize_native_response_is_output_limit` (all OSes) |
| Native host frames, bounds, table, refusals | Rust `orcel-native-host` `protocol::tests`, `supervisor::tests` (timeout kill, crash, oversized worker output on Unix) |
| XP-11 frame vocabulary: no position, key, text or scroll field; scroll denied; one attempt per action | Rust `protocol::tests::semantic_action_names_window_and_element_only`, `supervisor::tests::a_failed_semantic_action_is_never_retried`, `semantic_frames_that_name_a_position_or_key_never_reach_a_worker`, `stdio_conformance::semantic_actions_are_element_addressed_and_refused_without_a_live_target` |
| XP-11 element identity and verb policy | Rust `map::tests::runtime_ids_are_stable_and_follow_what_the_element_is`, `observable_elements_are_the_tree_nodes_and_no_others`, `semantic::tests::*`, `map::tests::every_orcel_executable_is_protected` |
| XP-11 the action tool has no pixel, key or delivery argument and upstream's tools are unreachable | Rust `cua_adapter::tests::the_action_tool_refuses_every_argument_that_could_address_a_pixel`, `registry_holds_the_allowlist_and_no_compiled_out_tool` (macOS and Linux CI) |
| XP-11 kernel gate: no frame without an armed approval; one approval, one action; verb, element, value and window must match | Rust `computer_host::tests::native_semantic_action_is_sent_only_under_an_armed_exact_approval`, `a_set_value_approval_covers_exactly_the_approved_text`, `a_replaced_window_voids_the_armed_approval`, `native_scroll_is_refused_without_a_frame`, `windows_semantic_actions_need_no_arming`, `host_protocol::tests::native_action_set_is_exactly_semantic_action` |
| XP-11 measured cells: the fixture's own state shows each action, and focus, stacking and the pointer do not move | `conformance_native.rs` (GTK3 on X11 and Sway, AppKit on macOS), `conformance_shared_web.rs` (macOS web hosts) |
| XP-11 live: password field and Orcel approval window refused, a pixel frame on a stale tick delivers nothing, one real write and press; registry end to end | `live_actions.rs`, `xp11_native_actions_live.rs` (Linux CI; macOS manual) |
| XP-12 kernel cap: the native cap admits exactly the semantic action and the five raw input operations; a hover, a chord and a window command stay capped whatever the hello claims | Rust `host_protocol::tests::native_action_set_is_semantic_action_and_five_input_operations`, `native_hello_claiming_input_or_capture_is_capped_to_observation` (all OSes) |
| XP-12 kernel gate: no frame without an approval armed on the exact window and input; one approval, one input; replay, another input, a replaced window, an over-cap input, a hover, a chord and a second sequence inside the pacing interval are refused with no frame | Rust `computer_host::tests::native_raw_input_is_sent_only_under_an_armed_exact_approval`, `native_raw_input_limits_are_judged_before_any_approval`, `native_raw_input_is_rate_limited`, `a_native_host_that_refuses_input_gets_no_frame`, `the_input_digest_separates_every_argument` (all OSes) |
| XP-12 host policy: field sets, window-relative points inside the live frame and never clamped, one scroll axis, bounded text in checked chunks, a closed key set with no system shortcut, the human-input tick, stacking-order cover check, backing scale, secure-field refusal | Rust `orcel-native-host` `input::tests::*`, `protocol::tests::unknown_op_and_mutations_are_refused`, `supervisor::tests::only_well_formed_raw_input_frames_reach_a_worker`, `only_semantic_actions_and_raw_input_are_mutations` (all OSes) |
| XP-12 the vendored input tools are called with an exact window, background delivery and nothing wider | Rust `cua_adapter::tests::input_arguments_are_exact_window_background_and_nothing_wider`, `input_arguments_are_validated_before_dispatch`, `registry_holds_the_allowlist_and_no_compiled_out_tool` (macOS and Linux CI) |
| XP-12 real host over stdio: malformed, foreign-field, tickless, negative-point, chord, over-long and over-large frames refused with typed codes; a hover, a chord and a window command denied; a well-formed frame for no live window delivers nothing | Rust `stdio_conformance.rs` `raw_input_is_bounded_and_refused_without_a_live_target` (macOS and Linux CI) |
| XP-12 measured: click, double click, right click, drag, scroll, typed text and a key land in window-relative coordinates in an application that journals what it receives; out-of-window, protected, covered, stale-binding, stale-tick, human-moved-tick, chord and over-cap frames deliver nothing; focus, stacking and the pointer do not move | `live_input.rs` (Linux CI under Xvfb and Openbox; macOS CI), `conformance_native.rs` px cells (X11, macOS; Sway reports `unavailable`), `xp12_native_input_live.rs` (registry-level adapter, Linux CI; macOS manual) |
| Real native host over stdio: hello table, refusals, oversize line, unavailability with reason, inherited stdio only | Rust `apps/orcel-native-host/tests/stdio_conformance.rs` (macOS and Linux CI) |
| Live observation of a GTK3 probe, secret never in any frame, recycled binding refused, closed window stale | Rust `apps/orcel-native-host/tests/live_observation.rs` and `crates/orcel-provider-uia/tests/xp06_native_host_live.rs` (Linux CI under Xvfb and AT-SPI with `ORCEL_XP06_LIVE=1`; macOS manual) |
| Capture rules: exact-window request shape, RGBA8 conversion, bounds before decoding, protected markers equal to the kernel's, X11 exposure decision, never naming a display or Wayland output capture | Rust `orcel-native-host` `protocol::tests::capture_is_exact_window_only`, `capture::tests::*`, `cua_adapter::tests::host_source_reaches_only_exact_window_capture` |
| Live capture of a GTK3 probe: marker colour, 320x200 client area only, protected surface refused, other window id stale, covered window refused then captured once clear, minimized window unavailable and never restored; registry end to end with display scope refused | Rust `apps/orcel-native-host/tests/live_capture.rs` and `crates/orcel-provider-uia/tests/xp07_native_capture_live.rs` (Linux CI with `ORCEL_XP07_LIVE=deliver`; macOS CI in `report` mode, full check manual) |
