# orcel-app-api/1

Status: implemented in CR-01 (read-only slice), with the #375 and #381 follow-ups. Read-only except `task.stop` (F4 slice 5, founder decision of 2026-11-13, #446). Code: `crates/orceld/src/app_api.rs`. Tests: `crates/orceld/src/app_api/tests.rs`.

`orcel-app-api/1` is the local, per-user interface, read-only except `task.stop`, through which the Control Room and other local clients of the same user read `orceld` state. `orceld` remains the only authority. Nothing in this protocol submits work, or answers, mints or forwards an approval. The one state change it allows is `task.stop`, which can only end a report task of the current daemon run (section 4). Approvals stay with the OS presence surfaces (XP-09, XP-10); the UI only displays what is waiting.

## 1. Endpoint

| OS | Endpoint | Access control |
|---|---|---|
| Windows | named pipe `\\.\pipe\orcel-<user SID>-app` | protected DACL `D:P(A;;GA;;;<user SID>)`: the current user only, nothing inherited, no Everyone, Authenticated Users, Users, Administrators or SYSTEM entry. An explicit mandatory label `S:(ML;;NWNR;;;ME)` (#375 item 2), so a Low-integrity process of the same user cannot open the pipe for reading or for writing. `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the daemon never joins a pipe another server created first. `PIPE_REJECT_REMOTE_CLIENTS`. |
| macOS | Unix socket `<DARWIN_USER_TEMP_DIR>/orcel/app-api.sock`, in the per-user `/var/folders/<xx>/<id>/T/` that `confstr(_CS_DARWIN_USER_TEMP_DIR)` names (never `TMPDIR`). If the system names none: `<state root>/run/app-api.sock`, state root `$HOME/Library/Application Support/Orcel` | socket mode 0600 inside a directory that `orcel_platform::paths::ensure_private_dir` (XP-01) holds at 0700, owned by the user, not a symlink, with no ancestor another user can modify; a lock file beside it (see below) |
| Linux | Unix socket `$XDG_RUNTIME_DIR/orcel/app-api.sock` when `XDG_RUNTIME_DIR` is an absolute path (normally `/run/user/<uid>`, the directory XP-17's `orceld.socket` uses too). Otherwise `<state root>/run/app-api.sock`, state root `$XDG_STATE_HOME/orcel` or `$HOME/.local/state/orcel` | as macOS |

- No TCP or UDP listener exists, loopback included.
- `ORCEL_APP_API_INSTANCE=<suffix>` (1-32 of `a-z`, `0-9`, `-`) appends `-<suffix>` to the pipe name or socket file name, for tests and side-by-side installs.
- `ORCEL_APP_API=off` disables the endpoint (rollback). A missing state root, an unsafe location, or a name another live server holds never stops `orceld`: the reason goes to stderr and the request loop runs unchanged.
- One `orceld` holds the endpoint at a time. A second instance (for example a one-shot `orcel` CLI call, or another per-connection instance of XP-17's `orceld.socket`) finds it held and retries every 5 seconds, so a long-lived daemon takes it over once the other exits.
- **A held endpoint is visible (#375 item 1).** The first time an `orceld` finds the endpoint held, it writes one stderr line, `orceld app api: waiting for <endpoint>: <reason>; retrying every 5 s`, and publishes an `app_api.endpoint_in_use` event. Later attempts only count. Once it takes the endpoint, its `status.get` reports the wait in `endpoint_wait`. On Windows the reason names the holder: the server process of the existing pipe, and whether it runs as this account (another `orceld`) or as another account (a squatted name). It reads these by opening the pipe as an identification-only client.
- **Short socket path (#381).** A Unix socket address holds about 100 bytes: `sun_path` is 104 bytes on macOS and 108 on Linux, NUL included. A path below a long home does not fit. So the socket lives in the short per-user runtime directory whenever the OS has one, whatever `HOME` is. `orceld` and the client derive the location the same way:
  - macOS: from `confstr(_CS_DARWIN_USER_TEMP_DIR)`. The client runs `/usr/bin/getconf DARWIN_USER_TEMP_DIR`.
  - Linux: from `XDG_RUNTIME_DIR`. A value that is not absolute, or that has `.` or `..` components, is ignored.
  - Either way the runtime directory must be this user's private directory, as the XDG spec requires: a real directory (not a symlink), owned by the user, with no group or other access. Otherwise (for example `XDG_RUNTIME_DIR=/tmp`, where another user could pre-create `orcel` and keep the endpoint off) `orceld` uses the state-root location instead (#398 item 3).

  The directory is created and checked through XP-01's `ensure_private_dir`. There is no `chdir` and no relative bind. The CR-01 state-root location applies only when there is no runtime directory. There, a path over 100 bytes is still refused, never truncated: stderr gets one line with the length and the fix.
- The backlog card placed the Linux socket in `$XDG_RUNTIME_DIR/orcel`. CR-01 moved it to the XP-01 state root, and #381 moved it back, under the same ownership and mode checks.

### Single instance (Unix, #375 item 3)

Before `orceld` inspects, removes or binds the socket, it takes an exclusive advisory lock on `app-api<suffix>.lock` in the same private directory (`flock`, non-blocking). It holds the lock for as long as it serves the socket.

- A second `orceld` that finds the lock held is told "another orceld of this user holds the lock" and leaves the socket alone. Two instances that both see a stale socket therefore can never unlink each other's live one.
- The lock belongs to the open file, so the kernel releases it however the holder exits.
- The lock file itself is never removed. Unlinking a lock file would let two processes lock two different inodes.
- A lock path that is not this user's regular file is refused and left in place.
- On exit, the holder removes its socket (with the dev/inode check below) before it releases the lock.
- **Upkeep (#398 item 1).** Runtime directories are cleaned: the XDG spec allows removing files in `XDG_RUNTIME_DIR` that were not touched for 6 hours, and macOS's dirhelper purges files under `DARWIN_USER_TEMP_DIR` after about 3 days without access. While it serves, `orceld` sets the access and modification times of the socket and the lock file to now every hour (`utimensat`, no link followed). Every 5 seconds it also checks that both paths still name the socket it bound and the file it locked. If either was removed or replaced, it removes its socket (if the path still names it), releases the lock, logs `orceld app api: <reason>; binding <endpoint> again`, publishes `app_api.endpoint_lost`, and takes the lock and binds again. It never serves an endpoint clients cannot reach while a second `orceld` binds beside it. A path replaced by something that is not its own is left in place.

On Windows, `FILE_FLAG_FIRST_PIPE_INSTANCE` already admits one server per name. The server always keeps a listening instance, so the name is never free between clients.

### Stale sockets (Unix)

Before binding, the socket path is inspected without following links:

| Found | Action |
|---|---|
| nothing | bind |
| a symbolic link | refuse; the link is left in place |
| anything but a socket | refuse; it is left in place |
| a socket owned by another uid | refuse; it is left in place |
| a socket of this user that a live server answers on | do not bind; retry later |
| a socket of this user that nothing answers on | remove it, then bind |

All of this runs under the lock. The parent directory is private (0700, this user), so no other user can swap the entry between the check and the removal. The live-server probe stays: a server that does not take the lock keeps its socket. After binding, the socket is set to 0600 and checked again. On a clean exit `orceld` removes the socket only if the path still names the inode it bound.

## 2. Peer admission

Every accepted connection is identified from the kernel before any byte is read from it. A refused peer is dropped without a read or a write, and the reason goes to stderr.

- **macOS and Linux.** `orcel_platform::peer::unix_peer_credentials` (XP-03) reads the peer's uid and binds it to its process instance (pid and start generation). The uid must equal `orceld`'s effective uid.
  - Linux: the identity must come from `SO_PEERPIDFD` (`source = "linux-so-peerpidfd"`, Linux 6.5+). The `linux-so-peercred` fallback of older kernels can mistake a pid-reusing process for the peer, so it is refused (#367 item 2). On such kernels the app API admits no client.
  - macOS: `LOCAL_PEERTOKEN` audit token, cross-checked with `getpeereid` and the pid version.
- **Windows.** The pipe client's pid (`GetNamedPipeClientProcessId`) must be non-zero. The client's session (`GetNamedPipeClientSessionId`) must equal `orceld`'s. Its token user must equal `orceld`'s (`EqualSid`), which checks a second time what the DACL already enforces. Its start generation is read (`orcel_platform::process::start_generation`). The pipe must still be connected after these reads: while the client's handle is open, its pid cannot have been reused.
- **Gone peers (#367 item 1).** `PlatformError::ProcessGone`, including the pid-0 sentinel, means "refuse this connection" and nothing else. The app API never cleans up, revokes or records anything about a process because of it.
- **Binding.** The connection keeps the instance it was admitted as. Before each request the instance is read again, and if the peer has exited or its pid now names another process, the connection is closed without an answer. A subscription reads no more requests, so while it streams the instance is read again at least once a second, with or without events: the stream waits for events at most one second at a time and sends a heartbeat only after 15 seconds without a write (#375 item 5, #398 item 2). If it changed, the stream ends without a snapshot.
- **Unreadable peers (#375 item 6).** On Windows, if `OpenProcess` fails on the client pid, the connection is refused whatever the cause, and the logged reason names the cause. Only `ERROR_INVALID_PARAMETER` (no such process) counts as gone. `ERROR_ACCESS_DENIED` and other errors count as an unavailable identity.

**Trust level.** Any live process of the same user, in the same session on Windows, is admitted. The protocol is read-only except `task.stop`, so the user's own processes may read daemon status, report tasks and the approval history, including the remote provider, device and connection ids of remote requests. Those processes can already read the same records from the user's private state root and through `orcel approvals`; on Windows the `ME` label keeps Low-integrity processes out; Unix has no equivalent, and a same-user process is admitted unless a platform sandbox blocks it. A process of another user cannot reach the endpoint: the Unix directory refuses it with EACCES before the socket is reachable, and the Windows DACL refuses it at open.

**Code identity.** The backlog card also proposed importing Cua's code-signature checks: a macOS SecCode requirement and a Windows Authenticode publisher. Those checks are not in this slice, for two reasons. First, development and CI builds of the Control Room are unsigned, so a signer requirement would refuse them. Second, on Linux, same-user ptrace makes binary identity unprovable anyway (S-27). The first method that changes state or carries authority must add a first-party code requirement before it ships.

**Exception, founder decision of 2026-11-13 (#446).** `task.stop` may ship with the peer identity above and no first-party code requirement, because it can only reduce authority: it moves one task of the current orceld run to a final state and never approves, writes, retries or resumes anything. This exception covers that method only. Any other method that changes state or carries authority still needs the first-party code requirement. When signing exists, `task.stop` adds the publisher check. The founder accepted the residual: another program running as the same user can stop the user's in-flight report tasks (denial of progress only; it could already end `orceld` itself). The exception rests on no confined process (a contained child, the browser engine) being able to reach the endpoint yet not signal `orceld`. **Gate:** Before SG-000115 is activated, the Unix browser engine (on Linux it runs in new user and PID namespaces but no new mount namespace, `orcel-browser-host/src/unix_supervise.rs`) must be shown unable to reach orceld's app API socket (`$XDG_RUNTIME_DIR/orcel/app-api.sock`, or the macOS per-user temp directory's), or `task.stop`'s exception to the first-party code rule (`ORCEL_APP_API_1.md` section 2, founder decision of 2026-11-13, #446) is judged again. The exception rests on no confined process being able to reach the endpoint yet not signal orceld (recorded in `prep/SG-000115.md` category B). Every `task.stop` attempt, accepted or refused, is written to orceld's audit log (`audit.jsonl`) with the task id, the outcome (`SUCCESS` or the refusal code) and the caller's pid, start generation and executable path as the kernel identified the peer, or why the executable could not be read. Each attempt is also written to orceld's audit chain (`audit-chain.jsonl`): a `dispatch` record before the stop runs and an outcome record after, each with the caller's pid, start generation and executable name and digest, or a digest of the reason when the executable path could not be read. When the chain is busy or broken, the failure is logged and the stop still goes ahead: a stop only takes authority away. The chain holds the start generation as a decimal string (`"start_generation": "133981234567890123"`), because canonical JSON takes integers only up to 2^53 - 1 and a Windows start generation is larger; chain records written before this change hold it as a JSON number, and both verify. The plain log keeps it as a number. `capabilities.get` and `status.get` keep `read_only: true`, which means that nothing reachable through this API grants, approves or writes.

## 3. Framing

- UTF-8 JSON, one object per line, terminated by `\n` (a preceding `\r` is ignored).
- At most **65,536 bytes per frame, newline included**, in both directions. An over-long frame gets an error frame with code `FRAME_TOO_LARGE`, and then the connection is closed. The server never buffers more than one frame of unread input.
- Every frame carries `"v": "orcel-app-api/1"`.

Request:

```json
{"v":"orcel-app-api/1","id":"r1","method":"status.get","params":{}}
```

- `id`: a number, a string of at most 128 characters, or absent or null. It is echoed back.
- `params`: an object, or absent or null.

Response:

```json
{"v":"orcel-app-api/1","id":"r1","ok":true,"result":{}}
{"v":"orcel-app-api/1","id":"r1","ok":false,"error":{"code":"UNKNOWN_METHOD","message":"..."}}
```

A connection may carry any number of requests, one at a time, until it subscribes. A connection idle for 60 seconds is closed.

## 4. Methods

| Method | Params | Result |
|---|---|---|
| `status.get` | none | `name`, `version`, `app_api`, `read_only: true`, `internal_protocol_version`, `os`, `arch`, `pid`, `mode`, `policy_revision`, `started_at_ms`, `uptime_ms`, `endpoint`, `endpoint_wait` (null, or `{since_ms, reason, attempts}` when this daemon found the endpoint held before taking it), `events {epoch, head_seq, oldest_seq, ring_capacity}`, `clients {active, max}`, and `peer {pid, source}` as the server identified the caller |
| `capabilities.get` | none | `os`, `read_only: true`, `methods`, `reserved_methods`, `capabilities: [{id, state: "available" \| "unavailable", reason}]` |
| `events.subscribe` | `after_seq` (integer ≥ 0, default 0), `epoch` (string; required when `after_seq` > 0, #375 item 4) | see section 5 |
| `task.list` | none | `max_tasks` (64) and `tasks`, newest first: `[{task_id, kind: "report", title, state, workspace_id, created_at_ms, updated_at_ms, owner}]` (SG-000126). `owner` is `this_session` (started by this daemon run), `other_session` (started by another `orceld` that is still running, read from the report task journal) or `earlier_run` (an exited run's: restored at start, or read from the journal when its `orceld` exited later). Every task this daemon run holds (its own and those restored at start) is listed; the journal's other tasks fill the remaining room up to `max_tasks` |
| `task.get` | `task_id` (string) | one task: the `task.list` fields (`owner` included) plus `folder`, `sources [{path, sha256, bytes}]`, `proposal` and `report` (`{name, destination, sha256, bytes}` or null), `check` (the independent checker's record or null) and `steps [{step_id, kind, outcome, at_ms}]` (at most 32). `UNKNOWN_TASK` when neither this daemon run, another running `orceld`, nor the earlier runs its journal kept has such a task |
| `approval.history` | `limit` (integer 1-50; absent or null means 20) | `max_entries` (50), `ledger` (`verified`; `busy` when the ledger couldn't be read just now, because another writer held it, its lock file couldn't be opened or a read failed; `unverifiable` when it failed verification; in the last two the answer is the last verified view) and `entries`, newest first: `[{id, decision, approval_class, presence_outcome, workspace_id, digest, is_revoke, requested_at_ms, decided_at_ms, expires_at_ms, consumed, origin}]`. `origin` is `{"kind":"local"}`, `{"kind":"remote","provider","device","connection"}`, or null for records written before origins were recorded. `decision` is `Approved`, `Denied` or `Unavailable`; `approval_class` is `SOFT` or `STRONG`; `presence_outcome` is the broker's outcome name (for example `soft-approved`, `verified-strong`, `denied`, `unavailable`). `METHOD_UNAVAILABLE` when this user has no private location for the history |
| `task.stop` | `task_id` (string; no other parameter) | `{task_id, state: "stopped"}`. F4 slice 5: moves one `observed`, `proposed` or `approval_denied` task of the current daemon run to the final state `stopped`, in that task's own workspace (this API has no workspace scope, so there is no foreign-workspace case). It never approves, writes, retries, resumes or deletes anything. Idempotent: stopping a stopped task answers the same. Refused: an unknown id, a task of another running session or of an earlier run (`TARGET_STALE`, the same answer for each); a `committing` task, which finishes or fails on its own, and any other finished task (`INVALID_REQUEST`, naming its state). Publishes `task.updated` with a `stop`/`stopped` step |
| `clients.list` | none | `max_clients` (32), `registry` (`ok`, or `unavailable` when this user has no private folder for session records or it couldn't be read), `truncated`, and `clients`, newest first: `[{pid, started_at_ms, transport, workspace_id, client: {name, version, verified: false}}]`. `transport` is `stdio`, `loopback_http`, `tunnel` or `unknown`. `name` and `version` are what the client said about itself, or null |

The capability rows report what this build of `orceld` can serve on this OS. Rows for providers that are Windows-only in this build carry their reason. `approval.presence` reflects whether the broker found a platform presence surface at startup. Readiness beyond that is checked per request on the existing kernel path.

The reserved read-only method `devices.list` answers `METHOD_UNAVAILABLE` in this revision. Every name not in the table answers `UNKNOWN_METHOD`, including anything that would submit, approve, mint, cancel or write (for example `task.submit`, `task.cancel`, `approval.grant`, `stop.request`).

**Stop during an open approval prompt.** A commit asks for approval in the operating system's own prompt (on Windows a message box). If `task.stop` ends the task while that prompt is open, the prompt stays on screen until it is answered: closing it would be platform-specific UI work, and the founder's decision leaves it. Answering it then does nothing. A denial leaves the task `stopped`. An approval is consumed and stays spent, but the commit is refused (`report/commit` answers `TARGET_STALE`, "the task was stopped"), the task records an `approval`/`approved_after_stop` step, nothing is written, and the commit's journal intent is closed as `abandoned` with outcome `stopped`. A restart therefore finds no pending commit or approval for the task, and shows it `stopped`. This is how the spec's "invalidates any pending approval" is met.

Error codes: `INVALID_REQUEST`, `UNSUPPORTED_VERSION`, `UNKNOWN_METHOD`, `METHOD_UNAVAILABLE`, `UNKNOWN_TASK`, `TARGET_STALE`, `FRAME_TOO_LARGE`, `BUSY`, `INTERNAL`.

**Approval history.** `approval.history` reads the approval ledger through `orcel_approval::ApprovalHistoryReader`, which holds no presence surface and has no way to issue, consume or revoke an approval; the app API still never reaches the broker or dispatch. It verifies the ledger as the broker does. When the ledger is busy or fails to verify, it answers the last view it verified (possibly empty) and says so in `ledger` (`busy` or `unverifiable`); a client must not treat a missing entry as proof that no decision was made, except as of the read and only when `ledger` is `verified`. A client should treat any other or unknown `ledger` value as not verified. An entry names ids, states, times and the request's origin, never the action, target or content that was approved; its digest can confirm a guess about what was approved, as the CLI's history can. The reader waits at most 100 ms for the ledger's lock and holds it only while re-reading the ledger (the whole ledger when it fails to verify); the only file it can create is the lock file the broker also uses. The same history is what `orcel approvals` shows.

**Connected clients.** Each local MCP session starts its own `orceld`, and only one serves this API, so `clients.list` reads records the others leave in the private `sessions` folder of the state root. A session's `orceld` writes its record when the session sends `session.hello` on its stdio channel, a request that never reaches policy or dispatch, and deletes it when it exits; a hello from a remote connection is refused. A record counts only while the process it names is the same process instance (pid and start time), so a crashed session or a reused pid isn't listed; `clients.list` changes nothing, and a session's `orceld` clears records of ended sessions when it starts. A client's name and version are self-reported and unverified: any local program can claim any name, and a same-user process can write a record for one of its own processes. They are bounded (64 and 32 characters) and stripped of control, line and direction characters, and grant nothing; nothing reads a record as permission. A record holds no folder path, arguments or session id. An empty list says no session recorded itself, not that none is running: an older client sends no hello.

**Tasks (SG-000126).** `task.list` and `task.get` read the report tasks of the current daemon run (a bounded registry of 64) and, since SG-000120 RJ-02, the newest 32 tasks of exited runs from the report task journal (`report-tasks.jsonl` in the private state root, or `ORCEL_REPORT_JOURNAL_PATH`; `orcel uninstall --purge-data` removes it). The journal never keeps a task's free-text planner title, so a task of an earlier run shows an empty `title`. A task of an earlier run is read-only: it cannot be previewed or committed again, and a task its exited run left `observed`, `proposed` or `committing` is shown `failed` with a final `run`/`orceld_run_ended` step. A commit an exited run left pending is reconciled when the next orceld starts, with a `reconcile` step: `nothing_written`, `verified` (the independent checker passed) or `unknown` (shown `failed`; nothing is retried or removed). Several `orceld` processes run at once, one per MCP session, and only one serves this API; it also shows the tasks of the other `orceld` processes that are still running (`owner: "other_session"`), from the newest snapshot each one wrote to the journal after its last step, with the state that snapshot records (not marked `failed`) and an empty `title` (titles are never journaled). It reads the journal without the writer lock and never writes it; a torn last line, a line over 64 KiB and a journal over 16 MiB are skipped. These tasks are shown only and never join this daemon run's registry: its `report/preview` and `report/commit` answer `TARGET_STALE` and its `report/resume_summary` refuses them, exactly as for an unknown id, and on a duplicate id this run's own copy wins. The tasks of a session whose `orceld` exits while the endpoint holder runs stay listed, read-only, as `earlier_run`: an `observed` or `proposed` task is shown `failed` with a final `run`/`orceld_run_ended` step, and a task left `committing` (a commit the exited run left open) is shown `committing`, unchanged, until the next `orceld` start reconciles that commit; they are read from the journal in the same way and never join the holder's registry either. The holder notices an exit within about two seconds. Earlier runs' tasks are listed at most 32 in all, counting those restored at start, the most recently updated first; any `orceld` that starts later restores them into its own registry. No entry carries a session fingerprint, run id or process id. States: `observed`, `proposed`, `approval_denied`, `committing`, `verified`, `verification_failed`, `stale`, `failed`, `stopped`. The closed (final) states are `verified`, `verification_failed`, `stale`, `failed` and `stopped`; a `stopped` task of an exited run is restored `stopped`. Records carry paths, sizes, hashes, states and step outcomes, never file content. Tasks are started, previewed and committed only on `orceld`'s local stdio channel (`report/start`, `report/preview`, `report/commit`), never through this API. They are stopped only through this API (`task.stop`): a `report/stop` request on the stdio channel is refused (`CAPABILITY_DENIED`), and no MCP tool stops a task.

## 5. Events

`orceld` publishes events into a bounded ring of 1,024 events. Each event has a sequence number `seq`, which grows by one per event within an `epoch`. The epoch names one daemon run, so `seq` restarts at 1 after a restart.

```json
{"seq":42,"epoch":"1a2b-17f...","run_id":null,"step_id":null,"kind":"request.completed","at_ms":1760000000000,"data":{}}
```

Kinds in this revision:

- `daemon.started` carries `{pid, mode}`.
- `request.completed` carries `{request_id, capability, operation, ok, failure_code}`. It records the shape and outcome of each request on `orceld`'s stdio channel, never its arguments or result.
- `app_api.endpoint_in_use` carries `{reason}`. This daemon found the endpoint held before it took it (section 1).
- `snapshot` is described below.

- `task.updated` carries `{task_kind: "report", state, step, outcome}` with `run_id` set to the task id and `step_id` to the step (`s1`, `s2`, ...). One is published per task step (SG-000126).

`data` larger than 16 KiB is replaced by `{"truncated": true, "bytes": n}`. `run_id` and `step_id` are null for every other event kind.

**Subscribing.** A cursor names a position in one daemon run. So when `after_seq` > 0, the request must carry the `epoch` that cursor belongs to. Without it the request is refused with `INVALID_REQUEST`, and the connection stays open (#375 item 4). A subscription from the start (`after_seq: 0`) may omit it. After `events.subscribe`, the server first answers `{"ok":true,"result":{"epoch","head_seq","after_seq"}}`. It then streams, with the request's `id`:

- `{"v","id","event":{...}}` for every event with `seq > after_seq`, in order;
- `{"v","id","heartbeat":{"head_seq"}}` after 15 seconds without events.

From then on the connection only streams; client input is no longer read.

**Snapshot and resubscribe.** The server sends one `snapshot` event and then closes the connection when any of these holds:

- `after_seq` is older than the ring's oldest event (`reason: "gap"`);
- `after_seq` is ahead of this epoch's head (`reason: "gap"`);
- `epoch` is given and differs from the current one, for example after a daemon restart (`reason: "epoch"`);
- the subscriber falls behind while streaming (`reason: "gap"`).

The snapshot's `data` holds `reason`, `head_seq`, `oldest_seq`, a `status` object (as `status.get`, without `peer`) and `resubscribe: {after_seq, epoch}`. The client refreshes its view from the snapshot and status, then subscribes again with `resubscribe`. Silent gaps are not possible: either every event after the cursor arrives in order, or a snapshot says the cursor cannot be served.

## 6. Bounds and backpressure

| Bound | Value |
|---|---|
| frame | 65,536 bytes |
| concurrent clients | 8; the next one gets a `BUSY` error frame and is closed |
| event ring | 1,024 events, shared by all subscribers |
| events per subscriber | 1,000 per second |
| write timeout | 5 s; a client that does not read is disconnected |
| idle request connection | 60 s |

Publishing never waits for a client. It holds the ring lock only to append. Each subscriber reads the ring at its own cursor on its own thread. A slow subscriber's cursor falls behind the ring and gets a snapshot, or it hits the write timeout and is dropped. Neither the request loop nor other clients wait for it.

## 7. Client obligations

- On Windows, open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so the server can identify the client but never act as it. The pipe name is predictable and the pipe namespace is shared, so a client that acts on what it reads should confirm that the server process runs as its own user (`GetNamedPipeServerProcessId`, then compare token users). On Unix the private directory already guarantees this.
- Never treat any field as an approval or authorization. A Control Room shows "waiting for approval on this device" and leaves the decision to the OS dialog.

## 8. Tests

`cargo test -p orceld app_api` runs on Windows, macOS and Linux in CI:

- **Contract over the OS transport.** Status, capabilities and refused methods round-trip. A frame at exactly 64 KiB is served and a larger one is refused. A subscription resumes from a cursor. A gap gets a snapshot, and so does a restart (another epoch, or a cursor past the head). A slow client is dropped while 20,000 events are published without waiting. A client over the limit gets `BUSY`.
- **Peer admission.** A peer that has exited before admission is refused: a re-executed helper process connects and exits. Other-uid, other-session, other-account, pid 0, `ProcessGone` and `linux-so-peercred` peers are refused through synthetic seams. Creating a real peer of another uid needs root.
- **Short location (#381).** These tests use a `HOME`, and on Linux an `XDG_STATE_HOME`, longer than a socket address. The location still comes from the runtime directory:
  - synthetic resolution cases;
  - a real bind, serve and removal at the production location on macOS (`confstr`) and Linux (`XDG_RUNTIME_DIR`);
  - the CR-02 suite, which starts the real `orceld` with a 120-byte home on both OSes and connects.
- **Single instance (#375 item 3).**
  - Six threads race, 40 times, to replace one stale socket. Exactly one binds, and the socket left is the winner's and answers. A late contender changes nothing. With the lock disabled, this test fails.
  - A second process (the test binary, re-executed) is told the endpoint is in use, and the live socket keeps its inode.
  - On every OS, the CR-02 suite starts a second real `orceld` for the same endpoint. It logs its reason once, and the first keeps serving across its retries. Once the first exits, the second takes over and reports `endpoint_wait`.
- **Unix location.** A symlinked socket path, a non-socket file, a directory others can reach, and a socket owned by another user (synthetic seam) are each refused and left in place. A stale socket of ours is replaced. A live socket is kept. The socket mode is 0600 and the directory mode is 0700.
- **Windows pipe.**
  - The pipe's DACL, read back with `GetSecurityInfo`, is protected and has exactly one ACE, for the current user's SID.
  - Its label, read back the same way, is the single ACE `(ML;;NWNR;;;ME)`.
  - A thread impersonating a Low-integrity copy of the test process's own token cannot open the pipe for reading, writing or both (`ERROR_ACCESS_DENIED`). The same opens from the process's own token succeed. This runs on the hosted runners.
  - A second server cannot take the name, and its reason names the holder as this account.
- **Endpoint wait, stream re-check, epoch.**
  - The first held attempt is noted once, and `endpoint_wait` reports it.
  - A subscription whose peer's start generation no longer matches ends at its first idle wake-up, without a heartbeat.
  - A cursor without its epoch gets `INVALID_REQUEST`.
  - `OpenProcess` failures map as in section 2.
- **Connected clients.** A registry-less daemon answers `unavailable`; a live hello is listed with its cleaned name and `verified: false`; a dead record is left in place by the read; a parameter is refused. `live_sessions` tests cover the record filter (dead, forged, oversized, linked or foreign entries), the bound, refused second and remote hellos, and a failed write.
- **Task stop (F4 slice 5).** Over the OS transport, a finished task and malformed parameters are refused and an unknown id answers `TARGET_STALE`; another running session's task answers `TARGET_STALE` and keeps its state. The acceptance test stops a task through `task.stop` while its approval prompt is open and then approves: the commit is refused, nothing is written, the approval stays spent, and after a restart (the run's journal lines naming an exited process) the task is `stopped` as an earlier run's, no commit intent is left open, nothing is asked and a second stop answers `TARGET_STALE`. Every attempt (accepted, repeated, unknown id, extra parameter, no task id) leaves one audit record with its outcome and the caller's pid, start generation and executable; a caller whose executable can't be read is recorded with the reason, and reads leave no record. Task changes journal their snapshots in the order they were made, so a preview or denial racing a stop can't journal its older state after the stop's. `report_task` tests cover each open state, a denial after a stop, a stop refused while a commit writes, and a stop during a preview.
- **Another user.** On the Linux and macOS CI legs, `ORCEL_APP_API_OTHER_USER_TEST=1` runs a connect as `nobody` through `sudo`. It must fail with EACCES, and the server must see no connection.

## 9. Reference client (CR-02)

`apps/orcel-control-room` is the headless Control Room client. Its protocol layer, client and conformance suite are adapted from Agent-Native AgentKit (`docs/orcel/control_room_agentkit_provenance.json`). It renders nothing, and the UI is CR-03.

- It sends only `status.get`, `capabilities.get` and `events.subscribe`, and refuses every other method name before writing.
- Every `events.subscribe` it sends carries `epoch`, so a cursor from an earlier daemon run always gets an `epoch` snapshot rather than the new run's events (#375 item 4). The server requires `epoch` when `after_seq` > 0, and the conformance suite checks that.
- It rejects any frame field this section does not define, and it rejects a sequence gap before advancing its cursor (AgentKit invariant 22).
- It finds the endpoint as section 1 describes (#381). On Unix, before connecting, it refuses an endpoint whose directory or socket is not this user's, or whose path is over 100 bytes.
- On Windows it refuses to connect by default: libuv cannot request `SECURITY_IDENTIFICATION` or read the server's account (section 7), so a pipe another account created first cannot be told apart. The production connector has no opt-in at all (#398 item 4). The tests connect through `src/tests/unverified-pipe.ts`, which the production build (`npm run build`, `tsconfig.build.json`) does not compile; a static test checks that. The CR-03 Tauri bridge must open the pipe from Rust with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and compare the token user of `GetNamedPipeServerProcessId` with its own.
- **Line queue (#381 item 3).** A consumer that lags never makes the client queue more than 256 frames. Bytes are decoded one line at a time, only while there is room. The socket stays paused while read bytes wait undecoded, and resumes once they are decoded and the queue is down to 64.
- `npm --prefix apps/orcel-control-room test` runs its contract tests and the conformance suite against the real `orceld` on all three OSes in CI.
