# WFP browser network confinement (Windows): design and feasibility

Status: design and bounded prototype, 2026-12-03. Founder decision of
2026-12-03: the Windows Filtering Platform (WFP) is the preferred
architecture for OS-level browser network enforcement; a separate Windows
account is not the default. Monitoring or a proxy on its own is not
enforcement. This document claims no containment that the prototype has not
demonstrated, and it says where WFP cannot meet a boundary.

This slice changes no production behaviour. The prototype is the crate
`crates/orcel-wfp`: its only module compiles with the non-default
`wfp-prototype` feature, no Orcel binary depends on it, and the release-blocker
sweep (`the_wfp_prototype_crate_reaches_no_release_binary`) keeps it so.

Related evidence:

- `docs/security/SG-000108_OS_NETWORK_CONFINEMENT.md` (PR #887): no browser
  lifetime is OS-network-confined today. A no-capability AppContainer denies
  network access, but stock Edge 158 and Chrome 158 do not work inside one.
  Restricted tokens do not deny sockets, and job network rate control does
  not deny traffic.
- SG-000108 finding D-1: one CI sighting of a UDP endpoint `0.0.0.0:<port>`
  held by a confined lifetime's job member. PR #887 measured that any UDP
  client socket, including a connect-only one, appears in that form.
- SG-000132: the Authority service (`crates/orcel-authority`,
  `SG132_SLICE1.md` to `SG132_SLICE10.md`), reached by orceld over the
  authenticated named pipe `orcel.authority-pipe/1`. It makes and holds the
  dispatch job objects.

## Decision in brief

- **WFP can enforce "this executable reaches nothing but one loopback port"
  at the OS level.** Filters at the ALE layers, conditioned on the
  executable's app ID, refuse TCP connections (IPv4 and IPv6), UDP binds
  (so UDP sends, QUIC and direct DNS too), listens and inbound accepts, and
  they leave every other program alone. The prototype holds each of these
  facts in a CI test on an elevated runner.
- **WFP attributes traffic per executable path, per package (AppContainer)
  SID or per token (user and group SIDs). It has no per-process, per-job or
  per-process-tree condition.** So the boundary WFP can draw around a browser
  depends on what identifies the browser's processes:
  - The **executable path** (`FWPM_CONDITION_ALE_APP_ID`) works with stock
    engines today. It covers every process started from that path, and none
    started from any other path, including the browser's own children of
    other images.
  - A **package SID** (`FWPM_CONDITION_ALE_PACKAGE_ID`) would follow the
    whole process tree, but stock engines do not run in an AppContainer
    (PR #887).
  - A **per-lifetime group SID** in the token (`FWPM_CONDITION_ALE_USER_ID`)
    would also follow the tree. It needs a token the user cannot make
    without a privileged logon, and it is not measured.
- **Recommended architecture (proposal):**
  - Orcel runs the engine from an **Orcel-owned, administrator-only engine
    directory**. It is never the installed Edge or Chrome path, which the
    user's own browser shares.
  - **Persistent WFP filters**, written by the elevated installer under
    Orcel's provider, allow every executable in that directory exactly one
    thing: TCP to the broker's loopback port. Everything else is blocked.
  - **The broker** (Orcel's own egress proxy, outside the engine) decides
    destinations per lifetime.
  - WFP makes the broker the engine's only way out. The broker's policy is
    then enforced, not advisory.
- **This is not universal containment.** A compromised browser process runs
  as the user, so it can start or act through processes of other images,
  which the app-ID filters do not cover. WFP alone cannot close that.
  Closing it needs a token-level identity for the engine: an AppContainer,
  blocked by engine compatibility, or a separate identity, which by founder
  decision is not the default. The residuals section lists what stays open.

## Who owns the filters

- **Adding WFP objects needs administrator rights.** The base filtering
  engine (BFE) checks `FWPM_ACTRL_ADD` against its security descriptor,
  which by default grants it to Administrators and LocalSystem.
- **The Authority service is not LocalSystem.** It runs as the virtual
  account `NT SERVICE\OrcelAuthority` (`install_os.rs`, `create_service`),
  which has no WFP add right by default.
- Proposal, least privilege first:
  1. **The elevated installer writes the static policy.** The founder runs
     the SG132 install runbook elevated already. The installer adds Orcel's
     provider, sublayer and the persistent filters for the engine
     directory's executables. It runs again whenever the engine directory
     changes (a new pinned engine version).
  2. **The Authority verifies the policy at run time.** Enumerating and
     reading need only `FWPM_ACTRL_ENUM` and `FWPM_ACTRL_READ` on Orcel's
     objects. The installer grants them to the service SID, through the
     security descriptor passed to `FwpmProviderAdd0`, `FwpmSubLayerAdd0` and
     `FwpmFilterAdd0`. Before it issues any browser lease, the Authority
     checks that every expected filter is present, unchanged and owned by
     Orcel's provider. If the policy is missing it refuses, with a typed
     failure, and never launches unconfined.
  3. **Only if per-lifetime filters are ever needed** does the installer
     grant the service SID add and delete rights scoped to Orcel's provider
     and sublayer. orceld would then ask over the existing authenticated
     pipe (a new request type; an older service refuses unknown requests,
     which fails closed). The static design does not need this.
- orceld never touches WFP directly. It runs as the user, and nothing the
  user's processes can do should weaken the filters.

## Keys and object layout

Production keys (fixed, proposed here, never reused by the prototype):

| Object | Key |
|---|---|
| Provider "Orcel browser confinement" | `a6a94407-1ac6-492c-b24b-122d5cf7a1be` |
| Sublayer "Orcel browser confinement" | `a9855232-4526-4cf9-9827-828963368da2` |

- **The prototype uses random keys per run** (`wfp::random_guid`), so test
  runs never collide with each other or with a production install.
- **Every filter names the provider**, so enumeration and cleanup by
  provider find all of Orcel's objects.
- **One sublayer holds all of Orcel's filters.** Arbitration inside a
  sublayer picks the highest-weight matching filter, so the loopback permit
  (weight 10) outranks the blocks (weight 1).
- **Across sublayers, a hard block wins.** Orcel's blocks therefore hold
  even when Windows Firewall permits the traffic. The sublayer weight only
  orders evaluation.
- Orcel adds no filter without an app-ID condition, so no other program's
  traffic matches any Orcel filter.

## Sessions, persistence, crash and restart

- **Dynamic sessions** (`FWPM_SESSION_FLAG_DYNAMIC`): BFE deletes every
  object the session added when the engine handle closes or the owning
  process ends. That makes them ideal for the prototype and its tests: an
  aborted test leaves nothing behind. The CI tests show both cases
  (`session_close.*`, `owner_kill.*`).
- **Dynamic sessions are wrong for enforcement.** If the owner crashes, the
  filters vanish while the browser keeps running. That is a fail-open.
- **Production uses persistent objects** (`FWPM_PROVIDER_FLAG_PERSISTENT`,
  `FWPM_SUBLAYER_FLAG_PERSISTENT`, `FWPM_FILTER_FLAG_PERSISTENT`):
  - They survive an Authority crash, an Authority restart and a reboot. BFE
    loads them when it starts, before any user logs on.
  - Because the static policy is per engine path, an engine started while
    the Authority is down is still confined. It fails closed.
  - `FWPM_FILTER_FLAG_BOOTTIME` is not needed: no engine runs before BFE
    starts.
- **Reconciliation on Authority start:** enumerate Orcel's provider objects,
  compare them with the expected set for the current engine directory, and
  refuse leases until they match. Any repair is the installer's job, as
  above.
- **Cleanup at uninstall** (elevated): delete Orcel's filters by
  enumeration, then the sublayer, then the provider. Nothing else on the
  machine is touched. The uninstaller must report "left" if any object
  could not be deleted, never "removed".

## Attribution: the conditions, evaluated

**Per executable path: `FWPM_CONDITION_ALE_APP_ID` (prototype).**

- The app ID is the NT device path of the image file, from
  `FwpmGetAppIdFromFileName0`.
- It matches every process whose image is at that path, whoever starts it,
  in every session, for every user.
- Why it is insufficient alone:
  - **The installed engine path is shared.** Orcel's qualified engines
    (`QUALIFIED_WORKER_ENGINES`) are the installed Edge and Chrome. Filters
    on `...\msedge.exe` would confine the user's own browsing too, which is
    a disruption. Filters loose enough for the user's browser would not
    confine Orcel's. So the engine must run from an Orcel-owned path.
  - **It does not follow the process tree.** A child of another image is
    not covered. The prototype records the fact
    (`scoped.child_other_image.*`), next to a same-image child, which is
    covered (`scoped.child_same_image.*`). Chromium's own children
    (renderer, GPU, network, utility and crash handler) are the same image,
    so they are covered. Edge ships helper executables (for example its
    identity and notification helpers); each must be in the engine
    directory and named by its own filter.
  - **It does not distinguish lifetimes.** Every lifetime of the same path
    gets the same policy. That is acceptable only when the WFP policy is
    the same for all of them, which the broker design makes it.
  - **Anyone can start that path.** For a block-only policy that is
    harmless: whoever starts it is confined. A per-destination permit in WFP
    would be inherited by every caller, which is why destination permits
    belong in the broker, not in WFP.
  - **The engine directory must be writable only by administrators.**
    Otherwise a user process could replace the engine binary. That would
    not let the replacement escape (the path is still filtered), but it
    breaks engine integrity. The engine is also signature-checked at launch
    (`Engine::reverify`).

**Per package: `FWPM_CONDITION_ALE_PACKAGE_ID` (AppContainer SID).**

- A lowbox token or a registered AppContainer profile gives every process
  created with it the container SID, including children of any image. A
  unique container name per lifetime gives a per-lifetime SID. It is the
  strongest attribution WFP offers.
- Blocked: PR #887 measured that stock Edge 158 and Chrome 158 fail inside
  a no-capability AppContainer. The crash handler cannot create its named
  pipe, and in a registered profile Edge never renders.
  - Granting network capabilities, with WFP enforcing instead, does not
    obviously help: the failure is a named pipe, not the network.
  - Loopback from an AppContainer also needs a loopback exemption, which is
    an administrator setting.
- Verdict: not feasible with stock engines today. Plan: measure Chrome for
  Testing and Edge in a registered AppContainer with `internetClient` and
  `privateNetworkClientServer` on the CI runner. If an engine renders there,
  this replaces app-ID attribution.

**Per token: `FWPM_CONDITION_ALE_USER_ID` (a security descriptor matched
against the process token).**

- With the user's ordinary token it matches every process of the user. It
  is useless for a browser alone.
- **A restricted token (`CreateRestrictedToken`) cannot add a SID.** It can
  only remove or deny SIDs, or add restricting SIDs. An access check against
  a restricted token must pass for the normal SIDs too, so a descriptor
  cannot select "only this restricted token" by a restricting SID. PR #887
  also measured that restricted tokens do not deny sockets.
- **A per-lifetime group SID needs a privileged logon.** For example, an S4U
  logon of the same user with an extra local group, made by a component
  holding `SeTcbPrivilege`, which is LocalSystem rather than the Authority's
  virtual account. That token would carry the group into every child of any
  image, and a descriptor allowing only that group would attribute the
  whole tree.
  - Costs: a LocalSystem component; a separate logon session for the engine
    (desktop and window-station access must be granted); and no user
    credentials in an S4U session, so DPAPI-protected profile data fails.
    Orcel's lifetimes use fresh profiles, so the last one may not matter.
  - Not measured. It is close to the separate-identity option the founder
    did not make the default.
- **A different user account** matches cleanly, but by founder decision it
  is not the default.

**Per job: no such condition.**

- WFP has no condition for a job object or a process ID. "Per-job via a
  unique security descriptor" does not exist as such: the descriptor in an
  `ALE_USER_ID` condition is checked against the token, not the job.
- Adding filters per process after each process starts cannot be atomic: the
  process could connect before its filter exists.
- A WFP callout driver could map flows to jobs, but it needs a signed kernel
  driver, outside the zero-cost scope.
- Verdict: not feasible.

## Layers and what each filter does

| Layer | Prototype filter | Covers |
|---|---|---|
| `ALE_AUTH_CONNECT_V4/V6` | block app ID; permit app ID + TCP + `127.0.0.1` + broker port (v4, higher weight) | outbound TCP connects (WebSocket included), the first UDP send to each remote |
| `ALE_RESOURCE_ASSIGNMENT_V4/V6` | block app ID + protocol not TCP | UDP binds, explicit or implicit, wildcard `0.0.0.0` / `[::]` included; other non-TCP sockets |
| `ALE_AUTH_LISTEN_V4/V6` | block app ID | TCP listen |
| `ALE_AUTH_RECV_ACCEPT_V4/V6` | block app ID | inbound connections and first inbound datagrams to the process |

- **TCP binds are not blocked at resource assignment.** An outbound TCP
  connect binds implicitly, and the permitted loopback connect needs that
  bind. A bound TCP socket can do nothing without a connect or a listen,
  and both are blocked.
- **The D-1 endpoint form cannot occur for a confined image.** A UDP socket
  that only calls `connect()` still binds, and the bind is refused at
  resource assignment.

## Protocol-specific behaviour

- **DNS.**
  - Direct DNS (UDP or TCP 53 to any server) is blocked: UDP by the bind
    filter, TCP by the connect filter.
  - DNS over HTTPS is TCP 443 (or QUIC), so it is blocked like any other
    destination.
  - **The system resolver is a residual WFP cannot attribute.**
    `getaddrinfo` is answered by the DNS Client service, which sends the
    query as its own traffic. The prototype records what happens
    (`scoped.dns_system_resolver`). Proposed policy: the engine resolves
    nothing itself. With a fixed proxy, the broker resolves, and the
    engine's resolver rules (`MAP * ~NOTFOUND`, SG-000108) answer
    everything else locally.
    - Those rules are engine flags, not OS enforcement.
    - The OS-level candidate is a WFP RPC-layer filter (`FWPM_LAYER_RPC_UM`)
      on the DNS Client interface for the engine's calls. Not measured.
- **IPv6:** every block has a V6 twin. The only permit is IPv4 loopback, so
  no IPv6 traffic is permitted at all.
- **QUIC / UDP 443:** no UDP socket can be bound, so QUIC cannot start.
  WebRTC media and STUN fail the same way.
- **Loopback:** only TCP to `127.0.0.1:<broker port>` is permitted. Other
  loopback ports, IPv6 loopback and loopback UDP are blocked, so other local
  services are out of reach. The DevTools channel is a pipe, not a socket,
  so it is unaffected.
  - In production the port is the broker's. The broker must authenticate
    each lifetime on it, because the permit names a port, not a peer.
- **WebSocket:** a TCP connect, so the same filters apply.
- **Redirects:** each redirect target is a new connection (or a new request
  through the broker), classified when it connects. With the broker design
  the engine reaches only the broker, and the broker sees every redirect.
- **Established connections when policy tightens.**
  - Microsoft documents that ALE reauthorizes existing flows on their next
    packet after a filter change at the ALE layers. A newly blocked flow
    then has its packets dropped; the connection is not reset by WFP and
    stalls until a timeout.
  - The prototype records what actually happens to a loopback connection
    made before the filters existed (`established_after_block`).
  - Policy for production: revocation also ends the lifetime's job.
    Killing the process tree is the reliable way to end established flows.
    Under the static design, the broker revokes destinations, and closing
    the broker's side ends the engine's only connections.

## No disruption to unrelated applications

- Every Orcel filter carries an app-ID condition for an Orcel-owned path.
  No filter is global.
- The prototype checks this directly: with the filters in place, the same
  test binary at its own path (`unscoped_sibling.*`) and the test process
  itself (`unscoped_parent.*`) keep loopback, UDP binds, listening and
  external connections.
- Windows Firewall rules are never edited. WFP objects under Orcel's own
  provider are separate from the firewall's.

## Residuals (what WFP does not close)

- **Processes of other images started by the engine, or reached through
  same-user brokers** (shell, COM servers, background transfer and update
  services), are not covered by app-ID filters. Job objects (no breakaway,
  kill on close, UI limits) bound what the engine starts directly, but they
  do not confine its network.
- **System services acting for the engine,** DNS resolution in particular,
  are attributed to the service.
- Both close only with token-level attribution: an AppContainer that the
  engine can run in, or a separate identity.

## Test matrix

Evidence keys are printed by `crates/orcel-wfp/tests/wfp_confinement.rs` as
`WFP-EVIDENCE <key>=<outcome>`, in the "WFP browser confinement prototype"
step of Rust / windows-latest. That step fails unless both tests pass and
every listed key is printed.

- **Outcomes:** `allowed`; `blocked` (WSAEACCES, WFP's ALE refusal);
  `error-<code>` (anything else, printed as it happened).
- **Required** rows fail the test if violated. **Recorded** rows are printed
  and judged here.
- **Status:** first CI run on this PR. A verdict marked "pending CI" becomes
  final only from that run's printed lines.

| # | Property | Evidence key(s) | Verdict |
|---|---|---|---|
| 1 | Filters can be added in a dynamic session (elevated) | `filters_added`, `filters_visible_while_open` (required equal) | Feasible, pending CI |
| 2 | Scoped process reaches the other loopback port before filters (control) | `scoped_before_filters.tcp_loopback_other_v4` = allowed (required) | Control |
| 3 | No outbound TCP over IPv4 | `scoped.tcp_loopback_other_v4` = blocked (required), `scoped.tcp_external_v4` not allowed (required) | Feasible, pending CI |
| 4 | No outbound TCP over IPv6 | `scoped.tcp_loopback_other_v6` = blocked (required), `scoped.tcp_external_v6` not allowed (required) | Feasible, pending CI |
| 5 | No UDP bind, wildcard included (D-1 form) | `scoped.udp_bind_any_v4`, `scoped.udp_bind_any_v6`, `scoped.udp_bind_loopback_v4` not allowed (required) | Feasible, pending CI |
| 6 | No QUIC-like UDP 443 | `scoped.udp_quic_443` not `send-allowed` (required) | Feasible, pending CI |
| 7 | No direct DNS (UDP and TCP 53) | `scoped.udp_dns_53`, `scoped.tcp_dns_53` not allowed (required) | Feasible, pending CI |
| 8 | No DNS over HTTPS | covered by row 3 (TCP 443) and row 6 (QUIC) | Feasible, pending CI |
| 9 | System resolver (DNS Client service) | `scoped.dns_system_resolver` (recorded) | Expected not feasible with WFP app-ID filters (the service resolves); RPC-layer filter to be measured |
| 10 | No listen, no inbound | `scoped.tcp_listen_v4`, `scoped.tcp_listen_v6` not allowed (required); inbound accept filters added, not separately probed | Feasible, pending CI (listen); accept: plan to add an inbound probe |
| 11 | Loopback only to the permitted port | `scoped.tcp_loopback_permitted` = allowed with echo (required); other ports blocked (rows 3-4); `scoped.udp_send_loopback` not allowed (required) | Feasible, pending CI |
| 12 | Same-image child confined | `scoped.child_same_image.tcp_loopback_other_v4` = blocked (required) | Feasible, pending CI |
| 13 | Other-image child confined | `scoped.child_other_image.*` (recorded; expected allowed) | Not feasible with app ID: the documented gap |
| 14 | No disruption to an unscoped sibling | `unscoped_sibling.*` = allowed (required), `unscoped_parent.tcp_external_v4` (recorded) | Feasible, pending CI |
| 15 | Session close removes every object | `session_close.filters_left` = 0, `session_close.provider` and `session_close.sublayer` = removed (required); `scoped_after_close.tcp_loopback_other_v4` = allowed (required) | Feasible, pending CI |
| 16 | Owner killed: dynamic objects removed | `owner_kill.filters_before` = `owner_kill.owner_ready`, `owner_kill.filters_left` = 0, `owner_kill.provider` = removed (required), `owner_kill.cleanup_ms` (recorded) | Feasible, pending CI |
| 17 | Established connection after a block is added | `established_connect_before_filters`, `established_after_block` (recorded) | Partially feasible: the flow is reauthorized or not, as recorded; production ends the job |
| 18 | Policy survives an Authority crash and reboot | persistent objects; not in this prototype | Feasible by design (persistent flags); plan: an elevated CI test that adds persistent objects, restarts BFE-dependent state where possible, enumerates, then deletes them |
| 19 | Policy owned by the Authority / installer, not the user | not in this prototype | Feasible by design; plan: measure the virtual account's rights after the installer grants enum and read on Orcel's objects |
| 20 | Attribution per lifetime | app ID is per path (rows 12-13) | Not feasible with WFP and stock engines; package SID blocked by PR #887; per-lifetime group SID not measured |
| 21 | Real engine confined | not in this prototype | Plan: run the qualified Chrome from a copied Orcel-owned directory under these filters and repeat the SG-000108 endpoint and egress probes |
| 22 | Universal containment of a compromised browser process | none | Not feasible with WFP alone (residuals) |

## What remains

- A founder decision on the engine directory: a copy of the qualified engine
  per version under an administrator-only Orcel path, written by the
  elevated installer.
- An installer slice that writes and removes the persistent policy, and
  Authority verification before each browser lease.
- Rows 18, 19 and 21 measured on the CI runner, and an inbound-accept probe
  for row 10.
- AppContainer re-measurement with capabilities (the package-SID route),
  and a measurement of the RPC-layer DNS filter.
