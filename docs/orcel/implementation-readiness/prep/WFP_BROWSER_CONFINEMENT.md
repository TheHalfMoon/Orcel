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

- **OS-enforced for the engine's own sockets; not containment against code
  execution in the engine.** That is the verdict, and the threat model below
  says what it means for each tier.
- **What WFP enforces, measured:** filters at the ALE layers, conditioned on
  the executable's app ID, refuse the engine image's own TCP connections
  (IPv4 and IPv6), UDP binds (so UDP sends, QUIC and direct DNS) and
  listens, except one permitted loopback port, and they leave every other
  program alone. The prototype holds each of these facts in a CI test on an
  elevated runner. Inbound-accept filters are added too, but they are not
  separately measured (row 10).
- **WFP attributes traffic per executable path, per package (AppContainer)
  SID or per token (user and group SIDs). It has no per-process, per-job or
  per-process-tree condition.** So the boundary WFP can draw around a browser
  depends on what identifies the browser's processes:
  - The **executable path** (`FWPM_CONDITION_ALE_APP_ID`) is usable with
    stock engines, one filter set per executable (a directory prefix match
    was accepted but matched nothing, row 23). It covers
    every process started from that path, and none started from any other
    path, including the browser's own children of other images (measured).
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
  - **Persistent hard WFP filters**, written by the elevated installer under
    Orcel's provider, allow every executable in that directory exactly one
    thing: TCP to the broker's loopback port. Everything else is blocked.
  - **The broker** (Orcel's own egress proxy, outside the engine) decides
    destinations per lifetime. The engine is started with a fixed
    `--proxy-server` pointing at it and with the engine policies listed
    under "Options for the two measured gaps".
  - For an uncompromised engine, WFP removes every route around the broker
    that the engine's own sockets could take. That claim waits on row 21
    (the real engine measured under these filters); until then nothing in
    production may say the broker's policy is OS-enforced.
- **This is not containment of a compromised browser process.** Code running
  in the engine runs as the user. It can start or act through processes of
  other images, the DNS Client service and other OS services, none of which
  the app-ID filters cover. Closing that needs a token-level identity for
  the engine: an AppContainer, blocked by engine compatibility, or a
  separate identity, which by founder decision is never the default.

## Threat model

Two tiers, stated separately so that neither claim borrows from the other.

**Tier A: an uncompromised engine, steered by a misled or prompt-injected
agent.** The engine's code is the vendor's and runs as designed; the agent
driving it asks for the wrong things.

- What enforces the boundary: path-scoped WFP filters on the engine image
  (no socket of the engine's own reaches anything but the broker port), a
  fixed broker proxy (no WPAD, no direct mode), and the broker's per-lifetime
  destination decisions.
- What the engine policies add: they stop an uncompromised engine from
  starting other images, launching external protocol handlers or opening
  file and UNC paths, which are the routes around WFP an honest engine
  could be asked to take.
- Status: the filter half is measured with a test executable (rows 1 to
  17). The tier A claim becomes a production claim only after row 21 (the
  real engine, from the Orcel-owned directory, under these filters and
  policies) passes. Row 21 is a gate.

**Tier B: a compromised browser process.** Code execution inside the
engine's browser or network process.

- NOT contained. Such code runs with the user's token and can reach
  processes of other images, the DNS Client service and other OS services
  (file sharing, update and transfer services, COM servers). The app-ID
  filters do not cover any of them, and the engine policies are settings the
  compromised process does not have to honour.
- What still helps: the job object ends the whole tree when the lifetime
  ends, and a foreign image seen in the job is treated as compromise (the
  lifetime is ended and an alert raised). That limits duration; it does not
  prevent egress.
- Containment for tier B needs the strict opt-in tier (a per-lifetime token
  identity, a dedicated account, or a VM), described under "Options for the
  two measured gaps".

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
     `FwpmFilterAdd0`. (The prototype passes a null descriptor, the BFE
     default, so it proves nothing about the virtual account's rights; row
     19 measures them.) Before it issues any browser lease, the Authority
     checks the policy as "Integrity of the policy" describes. If the policy
     is missing or different it refuses, with a typed failure, and never
     launches unconfined.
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
- **Across sublayers, a block does not always win.** Sublayers are evaluated
  from the highest weight down. A filter flagged
  `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` is hard: lower-weight sublayers
  cannot override it. So a hard permit in a sublayer weighted above Orcel's
  can override Orcel's blocks, and so can a callout driver (VPN, antivirus
  and EDR products install them). Orcel's mitigations are in "Integrity of
  the policy". Measured: a lower-weight hard permit did not override Orcel's
  hard blocks (row 25); a higher-weight one did (row 26).
- **Orcel's blocks are hard and its sublayer weight is high**
  (`ORCEL_SUBLAYER_WEIGHT` = `0xF000` in the prototype). A third party can
  still register a higher weight, so weight alone is not a guarantee.
- Every Orcel filter but one has an app-ID condition naming an Orcel-owned
  path, so no other program's traffic matches it. The one exception is the
  broker-port listen guard: it matches every program except the broker, but
  only a listen on that one loopback port (row 24).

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

## Integrity of the policy

Presence of Orcel's filters is not enough: another product's filters can
override them (see "Keys and object layout"). Before each browser lease the
Authority:

1. **Compares filter contents, not a count.** Every filter under Orcel's
   provider must match the expected set exactly: layer, sublayer, action,
   the hard flag, weight and every condition value. Any extra, missing or
   changed filter refuses the lease.
2. **Runs a behaviour probe.** A small canary executable inside the engine
   directory (so the same filters cover it) tries a non-loopback TCP
   connect, a UDP bind and a raw DNS query. All three must fail with the WFP
   refusal; any success, or a different error, refuses the lease. This
   catches an override that a content comparison cannot see (a
   higher-weight third-party permit or a callout) only when it affects the
   canary's own destinations and operations. An override scoped to other
   destinations, ports or images passes the probe unseen, which is why the
   change subscription below is also needed.
3. **Subscribes to filter changes** (`FwpmFilterSubscribeChanges0`) for the
   lifetime of every lease. A change to Orcel's filters, or a new filter at
   the same layers in a higher-weight sublayer, revokes the active leases
   and ends their jobs until the checks pass again.

Plan: measure the probe and the subscription against one third-party
filtering product on a test machine, recording whether its filters or
callouts override Orcel's hard blocks.

## Engine updates

- **The filters must not need rewriting for every engine update,** or each
  update would need a UAC prompt. The approach is a stable engine path with
  an atomic swap: the new version is staged beside the old one and swapped
  in by rename, so the filtered paths do not change. (A directory prefix
  filter would have avoided this, but it matched nothing in CI, row 23.)
- **An update that adds or renames an executable** changes the filter set,
  so it goes through the elevated installer. Until then the Authority's
  listing-versus-filters check refuses leases, so the gap fails closed.
- **A narrow updater** gets write access to the engine directory only. It
  installs only builds whose Authenticode signature names the expected
  publisher, and the Authority re-runs the integrity checks after every
  swap.
- **An update deadline:** if the engine is older than the latest release by
  more than the agreed service-level period, the Authority refuses leases
  until it is updated. Security fixes in the engine matter more under tier
  B than any filter does.
- **Engine choice:** Chrome for Testing is designed to run from any folder.
  Whether Edge runs at all from a copied folder is not measured; that is a
  plan item before Edge can use this design.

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
    not covered. Measured: an other-image child had full access
    (`scoped.child_other_image.*` all allowed), while a same-image child was
    blocked (`scoped.child_same_image.*`). Chromium's own children
    (renderer, GPU, network, utility and crash handler) are the same image,
    so they are covered. Edge ships helper executables (for example its
    identity and notification helpers); each must be covered by the
    enumerated filter set (see "Options for the two measured gaps").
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
  `privateNetworkClientServer` on the CI runner, with a second variant that
  disables the crash handler (the PR #887 failure point). If an engine
  renders there, this replaces app-ID attribution.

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
| `ALE_AUTH_LISTEN_V4` (broker port guard) | block local port = broker port and app ID is not the broker | no other program can listen on the broker port |

All blocks are hard (`FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`).

- **TCP binds are not blocked at resource assignment.** An outbound TCP
  connect binds implicitly, and the permitted loopback connect needs that
  bind. A bound TCP socket can do nothing without a connect or a listen,
  and both are blocked.
- **The D-1 endpoint form should not occur for a confined image.** By
  documented Windows behaviour a UDP socket that only calls `connect()` is
  bound implicitly, and that bind would be refused at resource assignment.
  Not measured: the probes measured explicit binds only.

## Protocol-specific behaviour

- **DNS.**
  - Direct DNS (UDP or TCP 53 to any server) is blocked: UDP by the bind
    filter, TCP by the connect filter.
  - DNS over HTTPS is TCP 443 (or QUIC), so it is blocked like any other
    destination.
  - **The system resolver is a residual WFP cannot attribute.**
    `getaddrinfo` is answered by the DNS Client service, which sends the
    query as its own traffic. Measured: the scoped probe resolved
    `example.com` to two addresses with every filter in place
    (`scoped.dns_system_resolver=resolved-2`). Options are in "Options for
    the two measured gaps". Proposed policy: the engine resolves
    nothing itself. With a fixed proxy, the broker resolves, and the
    engine's resolver rules (`MAP * ~NOTFOUND`, SG-000108) answer
    everything else locally.
    - Those rules are engine flags, not OS enforcement.
    - A WFP RPC-layer filter (`FWPM_LAYER_RPC_UM`) on the DNS Client
      interface is expected not to work: the caller's token there is the
      user's, the same as every other program of the user, so it cannot
      single out the engine. Until it is measured, plan on accepting and
      documenting the residual, plus the engine flags.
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
  - Nothing else may own that port. A hard block at `ALE_AUTH_LISTEN_V4` for
    the port, for every app ID except the broker's, stops another program
    listening there (row 24), and the broker binds with
    `SO_EXCLUSIVEADDRUSE` so no socket can share or take over its address.
- **WebSocket:** a TCP connect, so the same filters apply.
- **Redirects:** each redirect target is a new connection (or a new request
  through the broker), classified when it connects. With the broker design
  the engine reaches only the broker, and the broker sees every redirect.
- **Established connections when policy tightens.**
  - Microsoft documents that ALE reauthorizes existing flows on their next
    packet after a filter change at the ALE layers.
  - Measured on loopback: a TCP connection the scoped probe made before the
    filters existed failed on its next exchange with WSAECONNABORTED
    (`established_after_block=error-10053`). The connection was aborted, not
    left to stall. This was measured on loopback only; a remote flow is not
    measured.
  - Policy for production: revocation also ends the lifetime's job.
    Killing the process tree is the reliable way to end established flows.
    Under the static design, the broker revokes destinations, and closing
    the broker's side ends the engine's only connections.

## No disruption to unrelated applications

- Every Orcel filter but one carries an app-ID condition for an
  Orcel-owned path. The exception is the broker-port listen guard, which
  applies to every program except the broker, and only to a listen on the
  broker's loopback port; no other program's use of any other port is
  affected (`listen_guard.other_image_other_port=allowed`).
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
- **System services acting for the engine** are attributed to the service,
  not the engine:
  - DNS resolution (the DNS Client service);
  - file access to UNC paths, which goes over SMB through the workstation
    service, or over WebDAV through the WebClient service;
  - proxy auto-discovery (WPAD), which the WinHTTP auto-proxy service
    performs.

  The engine policies (no file or UNC URLs, a fixed proxy) keep an
  uncompromised engine off these channels; they do not bind a compromised
  one.
- Both close only with token-level attribution: an AppContainer that the
  engine can run in, or a separate identity.

## Options for the two measured gaps

Neither gap is solved by this PR. Each option below states what it closes
and what still leaks.

### Children of other images (measured: `scoped.child_other_image.*` all allowed)

**1. Directory-wide coverage, built so nothing can be missed (primary).**

- The installer enumerates every PE file in the engine directory (any
  extension, every subfolder) and adds the full filter set for each.
- The Authority, before each lease, lists the directory and compares the
  listing with the filter set. Any PE without its filters, or any filter
  without its PE, refuses the lease.
- Not used: a single `FWP_MATCH_PREFIX` filter on
  `FWPM_CONDITION_ALE_APP_ID` for the directory. BFE accepted one in CI but
  it blocked neither executable inside the directory (row 23), so it is not
  feasible as tested.
- Trade-off: it covers every image inside the directory, and only those.
  A child started from any other path is still unconfined; options 2 and 3
  reduce how that can happen and react when it does.

**2. Engine policies that keep an uncompromised engine from starting other
images or reaching file and UNC paths.** Set as machine policy for the
Orcel engine (or as launch flags where a policy has no flag form):

- `NativeMessagingBlocklist` = `*` (no native messaging hosts);
- no external protocol launches: `AutoLaunchProtocolsFromOrigins` empty and
  external protocol dialogs disabled;
- `DownloadRestrictions` = 3 (no downloads);
- `URLBlocklist` containing `file://*`, which covers UNC paths opened as file
  URLs;
- no extension installs and no web-app (PWA) installs;
- a fixed `--proxy-server` pointing at the broker, so proxy auto-discovery
  (WPAD) is never used;
- host resolver rules that answer every name locally
  (`MAP * ~NOTFOUND`, SG-000108).

Trade-off: these bind only an engine that honours them (tier A). A
compromised process ignores them.

**3. Treat a foreign image as compromise.** The job's completion port
reports every new process (`JOB_OBJECT_MSG_NEW_PROCESS`). Any process in the
job whose image is outside the engine directory ends the whole lifetime's
job and raises an alert.

- What exists: the dispatch job already denies breakaway and kills the tree
  on close. No job limit selects by image, and the all-or-nothing
  child-process policy (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`) would
  also stop the engine's own renderer, GPU and utility processes.
- Trade-off: this reacts after the process starts. Until the job ends, the
  foreign process is unconfined and can send traffic. It limits duration
  and makes the event visible; it does not prevent.

**4. AppContainer for helpers where possible.** A helper started in a
no-capability AppContainer is denied network access by its token, whatever
its path, and so are its own children. Trade-off: it applies only to
helpers Orcel starts itself and that work in a container; the engine starts
most helpers itself. It narrows the gap without closing it.

**5. Strict opt-in tier (never the default).** For users who need tier B
containment:

- an S4U logon of the same user with a per-lifetime group SID, matched by
  `FWPM_CONDITION_ALE_USER_ID`, so the whole tree is attributed whatever
  the image (to be measured; costs are under "Per token");
- a dedicated Windows account for the engine, as an explicit opt-in only
  (founder: never the default);
- a virtual machine (Hyper-V or Windows Sandbox), available only on Windows
  Pro and Enterprise; Windows Home has neither.

### The system resolver (measured: `scoped.dns_system_resolver=resolved-2`)

1. **Block the engine's DNS entirely and resolve through the broker.**
   - The engine runs with a fixed proxy (the broker) and resolver rules that
     answer every name locally (`MAP * ~NOTFOUND`), so it never needs the
     system resolver. The broker resolves the destinations it allows.
   - OS-level part: a WFP RPC-layer filter (`FWPM_LAYER_RPC_UM`) on the DNS
     Client interface. Expected not to work: the caller's token is the
     user's, so it cannot single out the engine. Not measured.
   - What leaks: the resolver rules are engine flags, not OS enforcement.
     An uncompromised engine resolves nothing; a compromised engine can
     still ask the DNS Client service, and query names reach the configured
     DNS server.
2. **Set a per-process DNS policy, if one exists.**
   - Windows has no per-process DNS policy that we know of. The Name
     Resolution Policy Table (NRPT) and per-interface DNS settings are
     machine-wide, and they key on names and interfaces, not processes.
   - What leaks: a machine-wide policy strict enough to stop the engine
     would also change name resolution for every other program, which
     breaks the no-disruption requirement. Not a usable option unless such
     a per-process mechanism is found and measured.
3. **Accept it as a documented residual, because the broker controls
   destinations.**
   - The engine still cannot connect anywhere but the broker (rows 3 to 8),
     so a resolved address is useless to it for connecting.
   - What leaks: the query names themselves, and the answers. Data encoded
     in names reaches the configured DNS server and anything on its path,
     and answers carry data back. DNS tunnelling moves enough data for
     cookies, session tokens and credentials, so this is a real exfiltration
     channel, not a trickle. It is open only to code that is already
     running in the engine (tier B); an uncompromised engine with the
     resolver rules makes no such queries.

## Test matrix

Evidence keys are printed by `crates/orcel-wfp/tests/wfp_confinement.rs` as
`WFP-EVIDENCE <key>=<outcome>`, in the "WFP browser confinement prototype"
step of Rust / windows-latest. That step fails unless every test passes and
every listed key is printed.

- **Outcomes:** `allowed`; `blocked` (WSAEACCES, WFP's ALE refusal);
  `error-<code>` (anything else, printed as it happened).
- **Required** rows fail the test if violated. **Recorded** rows are printed
  and judged here.
- **Status:** rows 1 to 17 were measured in CI run 47122572438, job
  144310194758 (Rust / windows-latest, elevated runner) on commit
  `94c39071`: all three tests passed and every listed key was printed.
  Their blocks were soft then. CI run 47137279181, job 144362743184, on
  commit `b1754219` repeated them with hard blocks (same outcomes, owner-kill
  cleanup in 63 ms) and measured rows 23 to 26. That run failed only
  because the prefix test then required a block; it now records the
  verdict. CI run 47145797726, job 144393338589, on commit `b7f9b085`: the
  five WFP tests and `probe_entry` passed, every listed key was printed, and
  every outcome matched the previous run's (owner-kill cleanup in 68 ms,
  `prefix.verdict=accepted-but-ineffective`). Rows 27 to 31 are planned.

| # | Property | Measured evidence | Verdict |
|---|---|---|---|
| 1 | Filters can be added in a dynamic session (elevated) | `filters_added=9`, `filters_visible_while_open=9` | Feasible |
| 2 | Scoped process reaches the other loopback port before filters (control) | `scoped_before_filters.*` all `allowed` | Control held |
| 3 | No outbound TCP over IPv4 | `scoped.tcp_loopback_other_v4=blocked`, `scoped.tcp_external_v4=blocked` | Feasible |
| 4 | No outbound TCP over IPv6 | `scoped.tcp_loopback_other_v6=blocked`; `scoped.tcp_external_v6=error-10051` (the runner has no IPv6 route, so this row rests on the loopback case) | Feasible |
| 5 | No UDP bind, wildcard included (D-1 form) | `scoped.udp_bind_any_v4=blocked`, `scoped.udp_bind_any_v6=blocked`, `scoped.udp_bind_loopback_v4=blocked` | Feasible |
| 6 | No QUIC-like UDP 443 | `scoped.udp_quic_443=bind-blocked` | Feasible |
| 7 | No direct DNS (UDP and TCP 53) | `scoped.udp_dns_53=bind-blocked`, `scoped.tcp_dns_53=blocked` | Feasible |
| 8 | No DNS over HTTPS | rows 3 (TCP 443 `blocked`) and 6 (QUIC `bind-blocked`) | Feasible |
| 9 | System resolver (DNS Client service) | `scoped.dns_system_resolver=resolved-2` | Not feasible with these filters (options above) |
| 10 | No listen, no inbound | `scoped.tcp_listen_v4=blocked`, `scoped.tcp_listen_v6=blocked`; inbound accept filters added, not separately probed | Feasible (listen); accept not measured, plan: add an inbound probe |
| 11 | Loopback only to the permitted port | `scoped.tcp_loopback_permitted=allowed` (echo round trip); other loopback ports blocked (rows 3-4); `scoped.udp_send_loopback=bind-blocked` | Feasible |
| 12 | Same-image child confined | `scoped.child_same_image.tcp_loopback_other_v4=blocked`, `.tcp_loopback_other_v6=blocked`, `.udp_bind_any_v4=blocked`, `.tcp_listen_v4=blocked`; permitted port `allowed` | Feasible |
| 13 | Other-image child confined | `scoped.child_other_image.*` all `allowed` | Not feasible with path-based filters (options above) |
| 14 | No disruption to an unscoped sibling | `unscoped_sibling.*` all `allowed`; `unscoped_parent.tcp_external_v4=allowed` | Feasible |
| 15 | Session close removes every object | `session_close.filters_left=0`, `session_close.provider=removed`, `session_close.sublayer=removed`; `scoped_after_close.*` all `allowed` | Feasible |
| 16 | Owner killed: dynamic objects removed | `owner_kill.owner_ready=9`, `owner_kill.filters_before=9`, `owner_kill.filters_left=0`, `owner_kill.provider=removed`, `owner_kill.cleanup_ms` = 43 (run 47122572438), 63 (run 47137279181), 68 (run 47145797726 on `b7f9b085`) | Feasible |
| 17 | Established connection after a block is added | `established_connect_before_filters=allowed`, `established_after_block=error-10053` | Feasible on loopback: measured as aborted with 10053; a remote flow is not measured |
| 18 | Policy survives an Authority crash and reboot | not in this prototype | Not measured; feasible by design (persistent flags); plan: an elevated CI test that adds persistent objects, enumerates them from a new process, then deletes them |
| 19 | Policy owned by the Authority / installer, not the user; the Authority can read it | not in this prototype (it passes a null security descriptor) | Not measured; plan: install objects with a descriptor granting the service SID enum and read, then measure that the virtual account can enumerate and read them and cannot add or delete |
| 20 | Attribution per lifetime | app ID is per path (rows 12-13) | Not feasible with WFP and stock engines; package SID blocked by PR #887; per-lifetime group SID not measured |
| 21 | Real engine confined (gate before any production claim) | not in this prototype | Not measured; plan: run Chrome for Testing from a copied Orcel-owned folder under these filters and the engine policies, and repeat the SG-000108 endpoint and egress probes. No production text may claim OS enforcement of the broker's policy before this row passes |
| 22 | Containment of a compromised browser process (tier B) | rows 9 and 13 | Not feasible with WFP alone (threat model, residuals) |
| 23 | One prefix filter covers a directory | `prefix.filter_add=ok`, `prefix.first_in_dir=allowed`, `prefix.second_in_dir=allowed`, `prefix.outside_dir=allowed` (now also `prefix.verdict`, recorded) | Not feasible as tested: accepted but matched nothing; the enumerated per-PE filters are the approach |
| 24 | Only the broker can listen on the broker port | `listen_guard.other_before=allowed`, `listen_guard.other_image=blocked`, `listen_guard.broker_image=allowed`, `listen_guard.other_image_other_port=allowed` | Feasible |
| 25 | Hard blocks hold against a hard permit in a lower-weight sublayer | `arbitration.baseline=blocked`, `arbitration.lower_sublayer_hard_permit=blocked` | Feasible |
| 26 | A hard permit in a higher-weight sublayer (0xFFFF against Orcel's 0xF000) | `arbitration.higher_sublayer_hard_permit=allowed` | Overrides Orcel's blocks; mitigated by the pre-lease canary probe and the filter-change subscription ("Integrity of the policy"), not prevented |
| 27 | No ICMP from the engine image | planned | Plan: a probe that sends an ICMP echo through the ICMP API (`IcmpSendEcho`) under the filters |
| 28 | No LLMNR | planned | Plan: UDP 5355 is covered by the bind block; probe it explicitly, and record whether name resolution reaches LLMNR through the DNS Client service |
| 29 | No mDNS | planned | Plan: UDP 5353, as row 28 |
| 30 | No NetBIOS name service or session | planned | Plan: UDP 137 and TCP 139 probes |
| 31 | No UNC access from the engine | planned, after the engine policies are in place | Plan: with the policies applied, navigate the real engine to a file URL on a UNC path and confirm it is refused; record that SMB traffic, if any, is the workstation service's |

## What remains

- A founder decision on the engine directory: a copy of the qualified engine
  per version under an administrator-only Orcel path, written by the
  elevated installer, with the update path of "Engine updates".
- An installer slice that writes and removes the persistent hard policy,
  and the Authority checks of "Integrity of the policy" before each lease.
- Row 21, the gate, then rows 18, 19, 27 to 31, and an inbound-accept probe
  for row 10.
- AppContainer re-measurement with capabilities, with and without the crash
  handler (the package-SID route).
- A measurement against one third-party filtering product.
- A check of whether Edge runs from a copied folder.
- A founder choice among the options for the two measured gaps (children of
  other images, the system resolver). Neither is solved yet.
