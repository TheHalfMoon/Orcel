# SG-000108 OS-level network confinement of the browser lifetime (Windows)

Status: design and evidence, 2026-12-02. Founder-approved engineering task.
No production behaviour changes in this slice.

## Decision in brief

- **The engine cannot be OS-confined in user mode today.** Every Windows
  mechanism that denies network access per process was measured. The only
  one that works without elevation or a system change is an AppContainer
  with no network capability, and the installed engine (Edge 158) cannot
  start inside one. Per-destination OS filtering (Windows Filtering
  Platform, firewall rules, a loopback exemption) needs administrator rights
  or a system change, which this task excludes.
- **So nothing in the shipped launch path changes.** The engine's network
  confinement stays as SG-000108 Decision 2 describes it: the engine's own
  network layers, set by flags, checked from outside by the native tests,
  and not enforced by the OS. The coverage classification below states that
  precisely.
- **This slice adds evidence, not enforcement.** Two native tests hold the
  two facts the decision rests on: a no-capability AppContainer refuses
  every socket, and the engine cannot start in one. If a future engine can
  start there, the second test fails, and the decision is revisited.
- **Genuine OS enforcement needs a founder decision.** The options are
  listed under "Paths to OS enforcement". Each needs elevation, a system
  change or a different engine.

## Phase 1: the wildcard UDP endpoint

### What CI saw

CI run 46702079027, job 142838066628 (Node / windows-latest, Chrome
158.0.8127.89): the test
`worker_launch::native_tests::a_confined_lifetime_holds_no_network_endpoint_but_loopback`
reported one UDP endpoint, `0.0.0.0:62227`, held by pid 3076, during the
90-second idle poll of a confined lifetime. The test version on `main` did
not record which process type held it, whether pid 3076 was still the same
job member when the socket table was read, or in how many polls it was
seen. PR #879 adds that evidence.

A scan of every failed CI run the Actions API returned (100 runs) found the
endpoint failure in that one job only. A previous flake survey of 50 Node /
windows-latest jobs found the same single sighting.

### Local reproduction

- **The native test cannot run here.** Its gating requires a qualified
  engine. This PC has Edge 158.0.4370.45, which is not in
  `QUALIFIED_WORKER_ENGINES`, and no Chrome. The launch is refused typed
  (`Unavailable(UnsupportedEngine)`), as designed. Qualifying an engine is
  separate work, so the test was not forced.
- **A substitute probe ran instead.** It launched Edge 158 through
  Playwright with the exact confined argv the host builds (frozen flags,
  resolver map, no-route proxy, WebRTC policy, QUIC off, the disabled
  features, a fresh temporary profile, never a real one). It then polled the
  OS UDP and TCP tables every second for every descendant process for
  90 seconds. Nine lifetimes completed and none held a non-loopback
  endpoint. Further lifetimes did not complete because the machine was
  saturated by parallel builds. This is not a reproduction, and it is a
  different engine family from CI's.

### A measured fact that changes how to read the sighting

A UDP socket that only calls `connect()` (no `bind()`, nothing sent)
appears in the Windows UDP table as `0.0.0.0:<port>`, owned by its
process. Measured on this PC: Node reported the socket's local address as
`192.168.100.10:54266`, while `Get-NetUDPEndpoint` listed `0.0.0.0:54266`.

So `0.0.0.0:62227` is not evidence of a listener. It fits any UDP client
socket, including one that never sent a datagram. A UDP `connect()` sends
no packet.

### Candidate causes, ranked

Which process type held the socket is unknown. #879's evidence will name
it at the next sighting. The ranking uses the evidence above and the
engine's process model:

1. **A connected UDP socket opened by the network service to learn the
   default local address or route.** This is what the engine does before
   WebRTC network enumeration, and in its reachability checks. It sends
   nothing and is short-lived, which fits a single sighting during an idle
   poll. The IPv6 forms would appear as `[::]`. Only an IPv4 form fits
   `0.0.0.0`.
2. **A pid reused by a process outside the job.** The old test read the
   job's pid list and then the socket table. If a member exited in between
   and its pid was reused by a process holding a UDP socket, the endpoint
   would be attributed to the job. That window is short, but CI runners are
   busy, and the old test could not tell. #879's same-member check and
   creation times rule this in or out.
3. **A DNS query socket from the engine's built-in resolver for a name
   resolved outside the host resolver rules.** This would send a DNS query
   to the system resolver, so it would be a real leak. No evidence points
   to it. The rules apply to the network context's resolver, and
   `MAP * ~NOTFOUND` answers every unmapped name without a query.
4. **Renderer processes are unlikely holders.** By the engine's own design,
   its sandbox gives renderers a lockdown token that cannot open sockets.
   This was not measured here.
5. **Edge-only features are ruled out for this sighting.** The engine was
   Chrome. Media Router, mDNS and the WebRTC mDNS responder are already
   disabled by flag.

Whether anything was sent cannot be determined after the fact. Packet
capture on Windows needs elevation, which this task excludes. That
question is one reason to want OS enforcement, which would make it moot.

## Phase 2: user-mode OS enforcement on Windows

All measurements ran on this PC (Windows 11 Home 10.0.26300) as a standard
user, with no elevation and no registry, firewall or system setting
changed. The probes ran a Node socket script inside each mechanism. They
used three targets: TEST-NET-1 (`192.0.2.1`, never routed), an RFC 1918
address outside the local subnets (`10.255.255.1`), and TCP and UDP
listeners opened outside the container on loopback and on the host's own
address.

### AppContainer created in user mode, with no profile registration

- **Registered profiles change the registry.** `CreateAppContainerProfile`
  writes per-user registry mappings and a package folder, so it is excluded.
- **`CreateProcess` without a profile fails.** `CreateProcess` with
  `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and a derived SID fails with
  `ERROR_FILE_NOT_FOUND` from an unpackaged parent. The OS looks up the
  profile.
- **A lowbox token works.** A token made from the caller's own token with
  `NtCreateLowBoxToken` (the derived SID, an explicit capability list, and
  the container's named-object directory created by the caller) starts with
  `CreateProcessAsUserW`. No privilege is needed. Everything it creates is a
  kernel object that ends with its handles.

| Probe from inside | No capability | `internetClient` only | Outside (control) |
|---|---|---|---|
| TCP to `192.0.2.1:443` | refused at once (`EACCES`) | allowed (times out) | allowed (times out) |
| TCP to `10.255.255.1:443` | refused at once (`EACCES`) | allowed (times out) | allowed (times out) |
| TCP to a loopback listener outside | dropped (times out, never accepted) | dropped | connected |
| TCP to the host's own address | dropped | dropped | connected |
| UDP to loopback and own-address listeners | API reports sent; 0 received | 0 received | 2 of 2 received |
| UDP burst of 3000 to `192.0.2.1` (IPv4 "Output Requests" delta) | +19 (noise only) | +3017 | +3021 |
| Bind UDP `0.0.0.0` / listen on TCP | allowed (local only) | allowed | allowed |

Reading:

- **No capability:** the OS refuses or drops every outbound attempt. A UDP
  send still returns success to the program, but the datagram never leaves
  the host. That is OS enforcement.
- **`internetClient` only:** loopback and the host's own address stay
  blocked, but internet egress is open, including RFC 1918 ranges outside
  the local subnets. So it does not confine the destinations SG-000075
  cares about. Windows decides "private network" from the local subnets
  and configured intranet ranges, not from RFC 1918.

### The engine inside that container

Edge 158 started directly in a no-capability lowbox, with a temporary
profile the container may write. Its browser process stops at once:
`crashpad_client_win.cc:357 Check failed: CreateNamedPipe: Access is
denied`. An AppContainer may not create named pipes outside its own
namespace, and neither `--disable-crash-reporter` nor
`--disable-crashpad-for-testing` avoided it.

Past the crash handler, the engine's own inter-process channels are also
named pipes created by the browser process. No engine flag changes either
of these.

**Conclusion:** the stock engine cannot run in an AppContainer or in an
LPAC, which is stricter.

### The worker inside that container

Node starts in a no-capability lowbox and runs scripts. But it cannot start
a child process with stdio pipes: libuv creates a named pipe for each, the
creation is denied, and the spawn never returns. Playwright starts the
engine over exactly such pipes (`--remote-debugging-pipe`), so the worker
cannot launch the engine from inside a container.

A design where the host starts the engine and hands the pipe ends to a
contained worker would still leave the engine itself unconfined. It would
also mean attaching Playwright to an existing pipe through internal APIs.
This is recorded as possible future work for the SG-000108 "worker
compromise" residual. It is not network confinement of the browser.

### Restricted tokens

Socket creation is not gated by restricting SIDs in practice. The socket
driver's device grants Everyone and RESTRICTED. A restricted token whose
restricting SIDs include those two (the user, the logon SID, Users,
Authenticated Users, plus Everyone or RESTRICTED) opened loopback and
own-address connections and sent UDP normally. Without Everyone, Node
could not even load (`STATUS_ACCESS_DENIED`). Not a network control.

### Job object network limits

`JobObjectNetRateControlInformation` can be set without privilege. With a
maximum bandwidth of 1, the probe's sends were mostly refused with
`ENOBUFS` at the socket. But IPv4 "Output Requests" still rose by 3027 for
the 3000-datagram burst. It paces traffic and does not deny it. Not
enforcement.

### Excluded by the task's constraints

- **WFP filters and firewall rules** need administrator rights. They are
  per-application-path, per-user or per-package conditions, so they cannot
  target one engine lifetime without also affecting the person's own copy
  of the same browser.
- **A loopback exemption** for a container is a system change.
- **Win32 app isolation and MSIX packaging** need installation.

## Paths to OS enforcement (founder decisions)

1. **Scoped WFP filters from the elevated Authority service (SG-000132).**
   The founder already installs it elevated. It could add per-lifetime
   filters that permit only the admitted pins on port 443 and deny
   everything else, and remove them when the lifetime ends.
   - Open questions: how a filter identifies only the Orcel engine (a
     dedicated engine copy at an Orcel-owned path, or a dedicated local
     account), and how a filter left behind is cleaned up after a crash.
   - It needs elevation, so it is the founder's call.
2. **The engine under a dedicated network-less identity.** For example, a
   local account with a WFP user condition. This needs account creation and
   elevation.
3. **An engine that runs in an AppContainer, with host-mediated egress.**
   The engine would have no network at all, and the host would fetch the
   admitted destinations on its behalf. This is not possible with the stock
   engines, for the named-pipe reason above.

Rules any of these must follow:

- **Fail closed.** If the filter, container or identity cannot be applied
  and verified for a lifetime, the launch is refused. There is never a
  fallback to flag-only.
- **Verify at launch.** A per-launch probe from inside the confinement must
  fail before the first navigation.
- **Keep the control channel a pipe.** It is already
  `--remote-debugging-pipe` (SG-000108 Decision 1), so no loopback port or
  loopback exemption is needed.
- **Keep every protection.** The flag layers, the policy gate, the job
  object and the managed-policy precondition all stay.

## What this slice adds

`crates/orcel-browser-host/src/os_network_native_tests.rs`: Windows test
builds only. Two native tests run by `npm run browser-launcher:native`;
`EXPECTED_TESTS` rises from 38 to 40.

- `a_container_without_network_capability_refuses_every_socket`:
  - A control run outside any container must reach a loopback TCP listener
    and a loopback UDP listener.
  - The same probe in a no-capability lowbox must be refused a TCP
    connection to `192.0.2.1:443` with `EACCES`.
  - It must reach neither listener, over TCP or UDP.
- `the_engine_cannot_start_in_a_container_without_network_capability`:
  - The discovered engine, with a temporary profile, must exit with a
    failure inside a no-capability lowbox within 60 seconds.
  - If it keeps running or completes a page, the test fails, so the
    decision above is revisited.

Each container is created in user mode: a lowbox token from the test
process's own token, and the container's named-object directory, both
kernel objects. The engine runs in a kill-on-close job. The test grants the
container access to its own temporary folder, and deletes that folder.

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
until a founder decision under "Paths to OS enforcement".
