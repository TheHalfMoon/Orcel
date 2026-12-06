# SG-000108 OS-level network confinement of the browser lifetime (Windows)

Status: design and evidence, 2026-12-02, revised the same day after review.
Founder-approved engineering task. This slice changes no production
behaviour.

## Decision in brief

- **No browser lifetime is OS-network-confined today.** The engine's
  network confinement is as SG-000108 Decision 2 describes it:
  - the engine's own network layers, set by flags;
  - checked from outside by the native tests;
  - not enforced by the OS.

  The coverage classification at the end states this row by row.
- **Four user-mode mechanisms were measured.** They are AppContainers
  (lowbox-token and registered-profile), restricted tokens, and job network
  rate control. Only an AppContainer without network capability denies
  network access. Per-destination OS filtering (Windows Filtering Platform,
  firewall rules) and a loopback exemption need administrator rights or a
  system change, so they were not measured.
- **Neither stock engine works inside a no-capability AppContainer, so the
  container cannot confine the engine today.** On CI, Chrome 158 stops at
  once in both container kinds, because its crash handler cannot create its
  named pipe. Edge 158, measured on this PC, fails differently in each
  kind:
  - **Lowbox token, no profile registered:** Edge 158's browser process
    stops at once with a fatal check, because its crash handler cannot
    create its named pipe.
  - **Registered per-user AppContainer profile** (the mechanism
    `orcel-contain` already uses): the browser process keeps running and
    starts its GPU, network and storage processes, but it never renders a
    page. Started by the host with the DevTools pipe, it never reads the
    pipe: a 51-byte `Browser.getVersion` request was still unread after 45
    to 120 seconds, in all six contained runs across four launch variants.
    Outside the container, the same launcher got a reply in under 1 second
    and rendered the test page. The cause inside Edge is not determined.
    See "Edge 158 driven over the DevTools pipe in a registered profile".

  So the contained-engine enforcement slice is not started.
- **The worker cannot start the engine from inside a container.** Node's
  process spawn with stdio pipes never returns inside either container kind.
  So a contained engine must be started by the host, with the debugging
  pipe handed to the worker.
- **This slice adds evidence, not enforcement.** Four native tests hold the
  measured facts:
  - both container kinds refuse a public TCP connection and reach no
    loopback listener;
  - the engine stops in a lowbox container for the stated reason;
  - the engine renders no page in a registered-profile container. On CI,
    Chrome 158 stops there with the same crash-handler failure. Locally,
    Edge 158 keeps running but never services its DevTools pipe.

## Phase 1: the wildcard UDP endpoint

### What CI saw

CI run 46702079027, job 142838066628 (Node / windows-latest, Chrome
158.0.8127.89): the test
`worker_launch::native_tests::a_confined_lifetime_holds_no_network_endpoint_but_loopback`
reported one UDP endpoint, `0.0.0.0:62227`, held by pid 3076, during the
90-second idle poll of a confined lifetime.

The test version on `main` recorded none of the following:
- which process type held it;
- whether pid 3076 was still the same job member when the socket table was
  read;
- in how many polls it was seen.

PR #879 adds that evidence.

A scan of every failed CI run the Actions API returned (100 runs) found the
endpoint failure in that one job only. A previous flake survey of 50 Node /
windows-latest jobs found the same single sighting.

### Local reproduction

- **The native test cannot run here.** Its gating requires a qualified
  engine. This PC has Edge 158.0.4370.45, which is not in
  `QUALIFIED_WORKER_ENGINES`, and no Chrome. The launch is refused typed
  (`Unavailable(UnsupportedEngine)`), as designed.
- **A substitute probe ran instead, without reproducing the sighting.** It
  launched Edge 158 through Playwright with the exact confined argv the host
  builds:
  - the frozen flags, the resolver map and the no-route proxy;
  - the WebRTC policy, QUIC off and the disabled features;
  - a fresh temporary profile, never a real one.

  It polled the OS UDP and TCP tables every second for every descendant
  process. In 14 completed 90-second lifetimes, no process held a
  non-loopback endpoint. This is a different engine family from CI's.

### Two measured facts that change how to read the sighting

- **A connect-only UDP socket looks like a wildcard listener.** A UDP socket
  that only calls `connect()` (no `bind()`, nothing sent) appears in the
  Windows UDP table as `0.0.0.0:<port>`. Node reported the socket's local
  address as `192.168.100.10:54266`, while `Get-NetUDPEndpoint` listed
  `0.0.0.0:54266`. So `0.0.0.0:62227` fits any UDP client socket, including
  one that never sent a datagram (a UDP `connect()` sends no packet).
- **The OS tables do not give the remote address that would name the
  socket's purpose.** `MIB_UDPROW_OWNER_MODULE` (what #879 reads) has no
  remote fields, and `GetExtendedUdpTable` has none in any class. For the
  same connected socket, `Get-NetUDPEndpoint` returned an empty remote
  address and port.
  - The way to get the remote address is to duplicate the holder's socket
    handle (same user) and ask it for its peer.
  - That is planned as the next evidence step, built on #879's evidence
    code once #879 is on `main`.

### Candidate causes, ranked

Which process held the socket is unknown. #879's evidence names the process
type at the next sighting. The ranking uses the evidence above and each
candidate's design:

1. **A connected UDP socket that the engine's network service opens to learn
   the default local address or route.** The engine does this before WebRTC
   network enumeration and in its reachability checks. Such a socket sends
   nothing and is short-lived, which fits a single sighting in an idle poll.
   - The IPv6 forms would appear as `[::]`.
   - Only an IPv4 form fits `0.0.0.0`.
2. **The Node worker process.** It is a job member (`worker_process.rs`
   assigns it), and the endpoint test counts it. Node's resolver would leave
   exactly this kind of socket: `dns.resolve*` and `dns.Resolver` send their
   queries over connected UDP sockets of their own.
   - The worker's source uses no `dns`, `dgram` or HTTP client API.
   - Playwright's only DNS use is `dns.promises.lookup`, which goes through
     the system resolver (`getaddrinfo`, served by the DNS Client service,
     not a socket in the calling process). It is used only by Playwright's
     HTTP and connect paths, which the worker does not call: it launches
     the engine over pipes.
   - So no source path leads the worker to open a UDP socket while idle. It
     stays a candidate until #879's evidence names the holder.
3. **A pid reused by a process outside the job.** The old test read the
   job's pid list and then the socket table. If a member exited in between,
   and its pid was reused by a process holding a UDP socket, the endpoint
   would be attributed to the job. #879's same-member check and creation
   times rule this in or out.
4. **A DNS query socket from the engine's built-in resolver, for a name
   resolved outside the host resolver rules.** This would send a DNS query
   to the system resolver, so it would be a real leak. No evidence points to
   it: the rules apply to the network context's resolver, and
   `MAP * ~NOTFOUND` answers every unmapped name without a query.
5. **Renderer processes are unlikely holders.** By the engine's own design,
   its sandbox gives renderers a lockdown token that cannot open sockets.
   This was not measured here.
6. **Edge-only features do not apply to this sighting.** The engine was
   Chrome. Media Router, mDNS and the WebRTC mDNS responder are already
   disabled by flag.

Whether anything was sent cannot be determined after the fact. Packet
capture on Windows needs elevation.

## Phase 2: user-mode OS enforcement on Windows

### How it was measured

- **Where:** this PC, Windows 11 Home 10.0.26300, running non-elevated from
  an administrator account. Nothing was elevated, and no firewall or system
  setting was changed.
- **Registry change:** the registered-profile runs created per-user
  AppContainer profiles, which write per-user registry mappings, and deleted
  them afterwards.
- **What ran inside each mechanism:** a Node socket script. Its targets:
  - TEST-NET-1 (`192.0.2.1`, never routed);
  - an RFC 1918 address outside the local subnets (`10.255.255.1`);
  - TCP and UDP listeners opened outside the container, on loopback and on
    the host's own address.

### 1. AppContainer

There are three ways to start a process in a container:

- **`CreateProcess` without a profile fails.** `CreateProcess` with
  `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and a derived SID, but no
  registered profile, fails with `ERROR_FILE_NOT_FOUND` from an unpackaged
  parent. The OS looks the profile up.
- **A lowbox token needs no profile.** A token is made from the caller's own
  token with `NtCreateLowBoxToken`: the derived SID, an explicit capability
  list, and the container's named-object directory created by the caller.
  - It starts with `CreateProcessAsUserW` and needs no privilege.
  - Everything it creates is a kernel object that ends with its handles.
- **A registered profile:** `CreateAppContainerProfile`, then
  `CreateProcess` with the security-capabilities attribute. This is the
  per-user mechanism `orcel-contain` already uses. It writes per-user
  registry mappings and a package folder, and `DeleteAppContainerProfile`
  removes them.

Network results, lowbox token:

| Probe from inside | No capability | `internetClient` only | Outside (control) |
|---|---|---|---|
| TCP to `192.0.2.1:443` | refused at once (`EACCES`) | allowed (times out) | allowed (times out) |
| TCP to `10.255.255.1:443` | refused at once (`EACCES`) | allowed (times out) | allowed (times out) |
| TCP to a loopback listener outside | dropped (times out, never accepted) | dropped | connected |
| TCP to the host's own address | dropped | dropped | connected |
| UDP to loopback and own-address listeners | API reports sent; 0 received | 0 received | 2 of 2 received |
| UDP burst of 3000 to `192.0.2.1` (IPv4 "Output Requests" delta) | +19 (noise only) | +3017 | +3021 |
| Bind UDP `0.0.0.0` / listen on TCP | allowed (local only) | allowed | allowed |

How to read the table:

- **No capability:** every outbound attempt measured was refused or dropped
  by the OS. A UDP send still returns success to the program, but the
  datagram never leaves the host.
- **`internetClient` only:** loopback and the host's own address stay
  blocked, but internet egress is open. That includes RFC 1918 ranges outside
  the local subnets, because Windows decides "private network" from the
  local subnets and configured intranet ranges, not from RFC 1918.
- **Registered profile:** the same socket checks run there as a native test
  (first results come from CI). Network isolation keys on the container SID
  and its capabilities, so the same result is expected, but it is not yet
  measured on this PC.

**Node inside a container.** Node starts in both kinds and runs scripts,
even though this PC's `node.exe` grants nothing to ALL APPLICATION PACKAGES:
the creating process opens the image. The socket tests report whether the
runner's `node.exe` names that group, and fail with that fact if Node cannot
run the probe.

Node cannot start a child process with stdio pipes in either kind. libuv
creates a named pipe for each pipe, the creation is denied, and the spawn
never returns. Playwright starts the engine over exactly such pipes
(`--remote-debugging-pipe`), so the worker cannot launch a contained engine
itself.

**Edge 158 inside a container.** It was started directly with `--headless`,
a temporary profile the container may write, and `--dump-dom` of a
`data:` page:

- **Lowbox:** the browser process stops at once with `STATUS_BREAKPOINT`.
  The cause is `crashpad_client_win.cc:357 Check failed: CreateNamedPipe:
  Access is denied`. Neither `--disable-crash-reporter` nor
  `--disable-crashpad-for-testing` avoided it.
- **Registered profile:** no fatal check. It was still running after
  60 seconds and had not printed the page.
  - It logged non-fatal failures: its crash handler did not launch, it
    could not read the DNS configuration, it could not create its disk
    caches, and it failed to create its own nested AppContainer profile
    for a sandboxed service.
  - A probe stopped it after the run.

The difference between the two kinds is measured, not explained. A
plausible cause is the per-container named-pipe namespace that a registered
profile provides.

### Edge 158 driven over the DevTools pipe in a registered profile

Measured 2026-12-02 on the same PC (Edge 158.0.4370.45), non-elevated, as
the design below would launch it.

**How it was launched.** A launcher outside the container did the following:
- created a per-run AppContainer profile exactly as `orcel-contain` does:
  `CreateAppContainerProfile` with no capabilities and the same display
  name and description;
- granted the container one temporary run folder only;
- started `msedge.exe` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`,
  inside a kill-on-close job, with an explicit inherited-handle list.

The engine was started with:
- `--headless --remote-debugging-pipe`;
- a throwaway `--user-data-dir` in the run folder;
- the DevTools pipe on fds 3 and 4, passed the way Node's spawn passes them
  for Playwright.

No resolver map and no proxy were set, so the OS, not the flags, met any
network attempt. Over the pipe the launcher sent `Browser.getVersion`.
Then it opened a local `file://` test page, which tries the following
network attempts:
- a fetch to a loopback TCP listener outside the container;
- a fetch to `192.0.2.1`;
- a fetch to a unique `*.example.com` name (DNS);
- WebRTC STUN to a loopback UDP listener and to `192.0.2.1`.

After each run the launcher:
- read the DOM and took a screenshot;
- read every job process's token;
- killed the job and deleted the profile.

The run then confirmed that neither the profile's package folder nor its
registry mapping remained.

**Control, the same launcher with no container:**
- **Pipe and page:** `Browser.getVersion` was answered in 0.7 s. The page
  rendered (DOM text and a screenshot over the pipe) and finished its
  probes in 27 s.
- **Network attempts:**
  - the loopback TCP fetch succeeded, and the listener counted 1
    connection;
  - STUN reached the loopback UDP listener (6 datagrams);
  - the `192.0.2.1` fetch timed out;
  - the unique name failed to resolve.
- **The engine's own sandbox:** renderers ran in the engine's own
  AppContainer at untrusted integrity. The GPU and storage processes ran on
  restricted tokens. The network service was unrestricted.
- **Engine traffic outside the page:** without the confinement flags, the
  network service held an established TCP connection to a Microsoft
  address on port 443.

**Contained, six runs, four launch variants:**
- **The plain launch** (three runs).
- **Explicit pipe handles:** `--remote-debugging-io-pipes` instead of
  fds 3 and 4.
- **`--disable-features=RendererAppContainer`.**
- **`--no-sandbox`:** a diagnostic only, never a launch option.

| Question | Result |
|---|---|
| Does the page render? | No. `Browser.getVersion` got no reply in 45 to 120 s in every run. The launcher peeked at the engine's read end, and all 51 request bytes were still unread: the browser process never reads the DevTools pipe. No page was opened, so there is no DOM or screenshot. |
| Does the engine start? | The browser process stays running (exit code `STILL_ACTIVE`). It starts its crash handler, GPU, network and storage processes, and every one carries the run's container SID. The browser and network service run at Low integrity. The GPU process is restricted. The storage process is restricted, at untrusted integrity. |
| Do its sandboxed renderers start? | Not in the plain launch: no renderer process appears. Renderers do start with `RendererAppContainer` disabled (restricted, untrusted integrity, the run's container SID) or with `--no-sandbox`. In both cases the pipe still stayed unread. |
| What do its network attempts meet? | The page never ran, so its probes were never made. The engine logged `Failed to read DnsConfig` every 10 to 20 s: it cannot read the system's DNS configuration. In every run, no TCP connection appeared for any job process, and the loopback listeners counted 0 connections and 0 datagrams. The browser process bound UDP `0.0.0.0:5353` (mDNS, local only) in two runs. |
| IP output counters | These are not attributable. A 60-second idle baseline on this PC showed +3324 IPv4 and +21126 IPv6 out requests. The contained runs (45 to 128 s) showed +409 to +2742 IPv4 and +4628 to +41565 IPv6, within the machine's own background traffic. The DNS client cache had no entry for any probe name, but neither did the control's, because the engine resolves with its own resolver. So the cache is not a usable observation either. |
| Clean-up | Each run's profile was deleted (`hr=0x0`). The listing after each run showed no `orcel.sg108.pipeprobe*` package folder and no registry mapping. One early run hit a sharing violation (`0x80070020`) because the profile was deleted before the job's processes had exited. That profile was then deleted by hand, and its empty folder removed. The launcher now waits for the job to empty and retries the delete. |

**Why it does not render.** The browser process never starts servicing the
DevTools pipe: the request stays unread with or without the engine's own
sandbox, and with either way of passing the pipe. The headless `--dump-dom`
run in the previous section also never printed a page. So the engine does
not reach a working state in this container.

The contained startup log shows these failures:
- an 8 to 13-second stall before the UI thread runs;
- `Failed to read DnsConfig`;
- disk caches and on-demand component updates failing with access denied
  (error 5);
- no renderer while the engine's own renderer AppContainer is enabled.

None of these names the blocking step, and Edge's release build emits no
verbose log (`--v=1` added nothing). The exact cause inside Edge is not
determined.

**Consequence:**
- The contained-engine design below cannot be built on Edge 158 as it
  stands, and the fail-closed enforcement slice is not started.
- Chrome was not available on this PC. On CI (Chrome 158.0.8127.89, Node /
  windows-latest, run 46794038198) it does worse in a registered profile:
  the browser process stops with `STATUS_BREAKPOINT`, because its crash
  handler's `CreateNamedPipe` is denied, the same failure as in a lowbox
  container. So neither stock engine works in either container kind.
- `the_engine_does_not_render_in_a_registered_profile_container` holds this.
  The engine must render no page in 60 seconds, and it must either still be
  running or have stopped with the crash-handler failure. A future engine
  that renders in the container fails the test, and this design is then
  reconsidered with a pipe-driven native test.

### 2. Restricted tokens

Socket creation is not gated by restricting SIDs in practice: the socket
driver's device grants Everyone and RESTRICTED.

- A restricted token whose restricting SIDs were the user, the logon SID,
  Users and Authenticated Users, plus Everyone or RESTRICTED, connected to
  loopback and to the host's own address, and sent UDP normally.
- Without Everyone, Node could not load (`STATUS_ACCESS_DENIED`).

Not a network control.

### 3. Job object network rate control

`JobObjectNetRateControlInformation` can be set without privilege. With a
maximum bandwidth of 1, the probe's sends were mostly refused at the socket
with `ENOBUFS`. But IPv4 "Output Requests" still rose by 3027 for the
3000-datagram burst. It paces traffic and does not deny it.

Not enforcement.

### Not measured (excluded by the task's constraints)

- **WFP filters and firewall rules** need administrator rights. Their
  conditions are per application path, per user or per package, so they
  cannot target one engine lifetime without also affecting the person's own
  copy of the same browser.
- **A loopback exemption** for a container is a system change.

## Design for a contained engine (blocked: Edge 158 does not render contained)

These rules are kept for an engine that renders in a registered-profile
container. Edge 158 does not (see the pipe measurement above):

- **The host starts the engine.** It runs in a per-lifetime registered
  profile with no network capability, inside the lifetime's job.
- **The control channel stays a pipe.** The host creates the debugging-pipe
  handles and hands the other ends to the worker. No loopback port and no
  loopback exemption are needed. The worker attaches Playwright to those
  pipes instead of launching the engine.
- **Egress comes through the host.** With no capability the engine cannot
  reach the admitted destinations itself.
  - The worker's route stack already sees every routed request.
  - The host would fetch admitted destinations on the engine's behalf, so
    only host code opens connections, and only to the pinned addresses.
  - Requests the route stack does not see (preconnect, keepalive after
    unload, internal fetches) then fail at the OS instead of relying on
    the flags.
- **Fail closed.** If the profile cannot be created or the engine cannot be
  started in it, the launch is refused. A per-launch probe from inside the
  container must be refused before the first navigation. Nothing falls back
  to flag-only.
- **Keep every protection.** The flag layers, the policy gate, the job
  object and the managed-policy precondition all stay.
- **Clean up.** The profile is deleted at teardown, and the leftover sweep
  removes any profile a crashed lifetime left behind.

Because Edge 158 does not work in a registered profile, the remaining paths
need a founder decision:

- scoped WFP filters installed by the elevated Authority service
  (SG-000132);
- or a dedicated network-less identity for the engine.

## What this slice adds

`crates/orcel-browser-host/src/os_network_native_tests.rs`: Windows test
builds only. Four native tests run by `npm run browser-launcher:native`;
`EXPECTED_TESTS` goes from 38 to 42.

Each test runs its process in a kill-on-close job, logs its stdout and
stderr to the test's own temporary folder, and removes that folder on drop.
If job assignment fails, the suspended process is terminated.

- `a_lowbox_container_refuses_public_tcp_and_reaches_no_loopback_listener`
- `a_registered_profile_container_refuses_public_tcp_and_reaches_no_loopback_listener`

  Both run the same check:
  - a control run outside the container must reach a loopback TCP listener
    and a loopback UDP listener;
  - inside the container, a TCP connection to `192.0.2.1:443` must be
    refused with `EACCES`;
  - neither listener may be reached, over TCP or UDP.

  UDP to public addresses is not asserted: the counter measurement above is
  too noisy for CI.
- `the_engine_stops_in_a_lowbox_container_because_its_crash_handler_pipe_is_denied`:
  - the engine must exit with `STATUS_BREAKPOINT`;
  - its stderr must contain the crash handler's `CreateNamedPipe: Access is
    denied`.
- `the_engine_does_not_render_in_a_registered_profile_container`:
  - the engine must not print the page within 60 seconds (the wait the
    pipe measurement used);
  - it must either still be running (Edge 158) or have exited with
    `STATUS_BREAKPOINT` and the crash-handler failure (Chrome 158).

These tests spawn processes:
- `icacls` with fixed arguments, to grant the container its own temporary
  folder;
- `icacls <node.exe>`, read-only, to report whether node.exe's access list
  names ALL APPLICATION PACKAGES (evidence only);
- `node.exe` once outside a container, as the control;
- `node.exe` and the engine inside a container, through `CreateProcessW` /
  `CreateProcessAsUserW`.

So the SG-000085 qualification test's process-spawn tripwire admits
`os_network_native_tests.rs` by a recorded rule change. The same hardened
check now guards every recorded admission there: the Unix supervisor and
cleanup slices, the Linux verifier tests, the persistent-profile junction
tests, and this module. A file is admitted only while all of these hold:
- its declaring file declares it once, privately, as its cfg line, then
  the optional `#[path]`, then `mod`, each at the start of a line (so a
  commented-out cfg does not count);
- the declaring file names the module, and its `#[path]` file when there
  is one, exactly once;
- no other source pulls the file in with `#[path` or `include!`;
- the admitted file is matched by its path relative to `src/`, not by its
  base name.

Unit tests show that each of these tricks fails the check. A file name
assembled at compile time (`concat!`, or a macro that expands to `#[path]`)
is not recognised.

## Coverage classification (Windows browser lifetime)

| Protection | Enforced by | OS-enforced? |
|---|---|---|
| Admitted names resolve only to their pin on 443; others to nothing | engine flag (`--host-resolver-rules`) | No |
| IP literals and unmapped names go to a no-route proxy | engine flag (`--proxy-server`, bypass list) | No |
| WebRTC limited to proxied transport | engine flag | No |
| QUIC off | engine flag | No (WebTransport to admitted names is accepted residual #300) |
| Media Router, Edge account integration, WebRTC mDNS off | engine flag (`--disable-features`) | No |
| SharedWorker removed | engine flag | No |
| Per-request policy (scheme, origin, host, downloads, WebSocket) | worker route stack | No (user-mode code) |
| Managed browser policy refused before launch | host precondition | Not a network control |
| Process containment and teardown | job object | Yes, for process lifetime, not network |
| No non-loopback endpoint while idle | native test (OS socket tables) | Checked from outside, not enforced |
| Debugging channel | `--remote-debugging-pipe` (no port) | No network port exists |

No row of this table is OS-enforced network confinement. That remains open
until an engine is shown to render in the container (Edge 158 does not),
or until a founder decision on the elevated paths.
