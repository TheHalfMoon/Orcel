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
- **Whether the engine can work inside an AppContainer is still open.** The
  two container kinds behave differently:
  - **Lowbox token, no profile registered:** Edge 158's browser process
    stops at once with a fatal check, because its crash handler cannot
    create its named pipe.
  - **Registered per-user AppContainer profile** (the mechanism
    `orcel-contain` already uses): Edge 158 does not stop that way and was
    still running after 60 seconds. It did not print the page it was given
    within those 60 seconds.

  Whether it loads pages, how its own sandbox behaves, and what its network
  attempts meet are the next measurements.
- **The worker cannot start the engine from inside a container.** Node's
  process spawn with stdio pipes never returns inside either container kind.
  So a contained engine must be started by the host, with the debugging
  pipe handed to the worker.
- **This slice adds evidence, not enforcement.** Four native tests hold the
  measured facts:
  - both container kinds refuse a public TCP connection and reach no
    loopback listener;
  - the engine stops in a lowbox container for the stated reason;
  - the engine keeps running in a registered-profile container.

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

**Limits of these results:**
- One engine (Edge 158) on one PC, with `--dump-dom` rather than the
  worker's pipe-driven launch.
- With a registered profile, it is not yet known:
  - whether the engine renders a page;
  - whether its renderer sandbox starts;
  - what its network service does.
- The difference between the two kinds is measured, not explained. A
  plausible cause is the per-container named-pipe namespace that a
  registered profile provides.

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

## Design for a contained engine (if the next measurements hold)

These rules apply if the engine turns out to work in a registered-profile
container:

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

If the engine cannot work in a registered profile, the remaining paths need
a founder decision:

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
- `the_engine_keeps_running_in_a_registered_profile_container`:
  - the engine must not report that failure;
  - it must still be running after 20 seconds.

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
until a contained engine is shown to work, or until a founder decision on
the elevated paths.
