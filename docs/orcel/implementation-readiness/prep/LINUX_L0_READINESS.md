# Linux L0 readiness: the audit and plan for Linux as Orcel's third platform

**Status: PREPARATION ONLY (L0).** This packet changes no code. It activates no grain, grants no authority and claims no Linux release. It records four things about current `main` on Linux: what already works, what is shared Unix code with macOS, what is refused, and what is missing. It then gives a milestone plan (L0 to L5) with finite acceptance criteria. Anything this audit could not prove from a file, a test or a CI job is marked **UNVERIFIED**. A fact from outside this repository is marked **(ext)** and was not checked here. Unsupported capabilities stay fail-closed. Windows work comes first and macOS second. Nothing proposed here touches a Windows or macOS code path without a pinned non-regression test for that OS.

Audit base: `origin/main` at `bf3547fa` (merge of #893). Branch: `docs/linux-l0-readiness`. All paths are relative to the repository root. `ci.yml` means `.github/workflows/ci.yml` and `release.yml` means `.github/workflows/release.yml`. Line numbers are at the audit base.

Founder direction, recorded here as the input to this packet and not as a grant: the founder's scope approval of 2026-12-02 approved Linux as Orcel's third platform. Windows comes first, then macOS, then Linux. Zero mandatory cost. The 3-second manual-intervention pause stays. Approvals stay in operating-system dialogs and never in Orcel's own UI. Remote sessions get no lease coverage: a remote action with consequences always asks (founder decision of 2026-11-23). Monitoring or a proxy is not network enforcement. The release mapping is not settled in the repository. This packet uses the current proposal, **Linux = v0.5.0**, which founder decision F-1 confirms or changes.

Related records: `prep/MACOS_M0_READINESS.md` (the model for this packet), `prep/CROSS_PLATFORM_DEV_BUILDS.md`, `prep/SG-000115.md` (browser launch on macOS and Linux, inert engineering), `prep/SG-000135_ORCEL_BROWSER.md` (Orcel Browser), `docs/orcel/implementation-readiness/CROSS_PLATFORM_ARCHITECTURE.md`, `docs/orcel/implementation-readiness/SECURITY_INTEGRATION.md` (S-04, S-06, S-07, S-23, S-25 and the XP-10 manual check), `distribution/linux/README.md` (XP-17).

## 1. Scope and non-goals

**In scope (L0):**
- An inventory of Linux on current `main`, with file and line evidence. Each item is classed as Linux-native, Unix-shared with macOS, refused, or missing.
- A per-capability status table (section 3).
- Option analyses that need a decision before code: approvals (section 5), browser network confinement (section 6), install and packaging (section 7), the supported floor (section 8).
- Milestones L0 to L5, mirroring macOS M0 to M5, with acceptance criteria (section 9).
- Founder decisions (section 10), a CI plan on free GitHub-hosted Ubuntu runners (section 11), and risks (section 12).

**Non-goals:**
- No code, no CI change, no activation, no grain and no release in this PR.
- No new paid service, signing certificate, store account or self-hosted runner. Anything that costs money is out.
- No in-app approval, grant or consent surface on Linux, now or later.
- No Wayland input or capture route that drives the desktop without the person's own system consent (section 5).
- No lease that covers remote actions.
- No attack walk-throughs. Residual risks are named and point to their records.
- No distributions other than the floor in section 8. No architectures other than x86_64 until F-11.
- No WSL as evidence of Linux desktop behaviour. The founder's rule is CI only, no WSL. A real Linux desktop is F-9.

## 2. Executive summary

Linux is further along than macOS was at its M0 on the kernel side, and behind it on the product side. Linux has had deb, rpm and tarball packages since XP-17, a hardened systemd user socket, polkit STRONG approvals and Landlock plus seccomp containment. But the `orcel` CLI does not install or run on Linux. No desktop action reaches the native host through `orceld`. The browser does not launch. No Linux approval has ever been answered by a person on a real desktop.

**Already native on Linux, with native tests on hosted Ubuntu runners:**
- `orceld` is started once per connection by a per-user systemd socket unit. The socket is 0600 in the 0700 `$XDG_RUNTIME_DIR/orcel`, with hardening directives proven by `systemd-analyze security` (`distribution/linux/orceld.socket:30-37`, `distribution/linux/orceld@.service:18-40`, `ci.yml:1881-1957`).
- Peer identity uses `SO_PEERCRED` plus `SO_PEERPIDFD` on kernel 6.5 and later (`crates/orcel-platform/src/peer.rs:10-23`). CI proves that another user cannot reach the app API socket (`ci.yml:408-413`).
- SOFT approvals use a pinned GTK4 helper process. STRONG approvals use polkit `auth_self` through the pinned `/usr/bin/pkcheck` (`crates/orcel-approval/src/linux.rs:4-50`, `distribution/linux/ai.orcel.approve.policy:33-37`). Both fail closed headless in debug and release (`ci.yml:393-405`), and the real helper denies on timeout under Xvfb (`ci.yml:1126`).
- Secrets go to the Secret Service over a local session bus only, with no plaintext fallback (`crates/orceld/src/secret_store.rs:888-889`, `:1082-1110`, `ci.yml:447-458`).
- The contained tier uses Landlock (ABI 3 or later) plus a seccomp filter that denies every socket (`apps/orcel-contain/src/linux.rs:1-24`).
- The Safe tier puts children in a delegated cgroup and ends the tree with `cgroup.kill` (`crates/orcel-provider-process/src/unix.rs:13-54`, `ci.yml:261-270`).
- Clipboard works on X11 and on Wayland compositors with a data-control protocol; GNOME's Wayland session, the floor desktop, has none (ext), so row 13 is PARTIAL (`crates/orcel-provider-clipboard/src/unix.rs:8-20`, `ci.yml:275-300`).
- The native host observes, captures, acts and sends bounded input on X11 through AT-SPI, and observes on Wayland (`apps/orcel-native-host/src/worker.rs:280-320`). Conformance runs under Xvfb/Openbox and headless Sway (`ci.yml:731-750`).
- deb, rpm and tarball are built, checksummed, attested and drafted by `release.yml:83-141`. CI installs them on Ubuntu 24.04 and Fedora 41 (`ci.yml:1998-2000`).

**Deliberately refused or Windows-only today (fail-closed):**
- `host_platform()` is `UnsupportedPlatform` on Linux, so `orcel install`, `verify`, `uninstall`, `mcp stdio` and `remote` refuse (`crates/orcel-lifecycle/src/lib.rs:145`, `:163-170`, `crates/orcel-lifecycle/src/mcp.rs:44`, `crates/orcel-lifecycle/src/remote.rs:207`). The packages do not carry `orcel` (`crates/orcel-lifecycle/src/linux.rs:29-31`).
- The Full User lease key and runtime session are Windows-only (`crates/orcel-policy/src/full_control_store.rs:203-208`, `:589-594`). So no desktop action or Full User tool runs on Linux.
- The authority service (SG-000132) is a Windows service. On Linux every entry point answers `unsupported` (`crates/orcel-authority/src/lib.rs:1-37`).
- Remote dispatch: the workstation state is `Unknown` off Windows, so remote dispatch never runs (`crates/orceld/src/workstation.rs:1-6`, `:63-66`).
- Browser: the worker launcher is a stub off Windows (`crates/orcel-browser-host/src/worker_launch.rs:1682-1683`, `:4537-4545`). `orceld`'s live browser module is Windows-only (`crates/orceld/src/sg000039_main.rs:156-160`). The SG-000115 Unix modules are test-only (`crates/orcel-browser-host/src/lib.rs:44-60`).
- The 3-second takeover source for Visible browser sessions is Windows-only (`crates/orceld/src/human_input.rs:1-46`).
- Network fetch has no native transport off Windows (`crates/orcel-provider-network/src/lib.rs:170`, `:492-510`).
- Tunnel supervision is Windows-only (`crates/orcel-lifecycle/src/per_os.rs:63-72`, `crates/orcel-lifecycle/src/lifecycle.rs:916-921`).
- The Tauri Control Room shell builds on Windows only (`ci.yml:1380-1382`).

**Matrix summary (section 3, 25 rows):** 7 IMPLEMENTED, 9 PARTIAL, 8 FAIL-CLOSED, 1 NOT STARTED. **Parity is claimed for none.** No Linux approval, desktop action or install has run on a real Linux desktop.

**Findings that need action before Linux authority grows** (none is reachable in a release build today):
1. **Approval surface.** Linux SOFT approvals are drawn by Orcel's own GTK4 helper (`apps/orcel-approval-helper-linux/src/main.rs:1-19`). Windows uses a system-modal `MessageBoxW`, and macOS uses the system-drawn `CFUserNotification`. Linux has no generic system yes/no dialog. The helper is a separate pinned, non-dumpable process, not the app or a webview. But it is Orcel-drawn, and the founder's rule says approvals stay in OS dialogs. This needs F-3 before any Linux authority is activated (section 5).
2. **`RestrictNamespaces=yes` vs browser confinement.** The packaged `orceld@.service` sets `RestrictNamespaces=yes` (`distribution/linux/orceld@.service:37`). It is inherited by every process `orceld` starts (`distribution/linux/README.md:103`). The browser confinement options that are genuine enforcement on Linux (PID namespace, B6b/B8 in `prep/SG-000115.md:239`, `:245-248`; network namespace, section 6) need namespaces. A browser host started by `orceld` under that unit could not create them. Activation needs a design that keeps `orceld`'s own restriction (F-7).
3. **No Linux command allowlist.** On macOS only the commands named in `per_os::MACOS_COMMANDS` run (`crates/orcel-lifecycle/src/per_os.rs:114-145`, `:234`). On Linux `unsupported_command` returns `None` for every command (`per_os.rs:126`). Today nothing reaches further, because `host_platform()` refuses. Before `host_platform()` returns a Linux platform, a `LINUX_COMMANDS` allowlist must exist, so that later commands stay refused until a grain admits them (LNX-L1-02).
4. **Root steps in the tarball and package flows.** The tarball's STRONG approvals need an administrator to run `sudo install` for the polkit action (`distribution/linux/README.md:150-153`). The deb and rpm are installed with `sudo apt`/`sudo dnf` (`README.md:33-35`). Orcel itself never elevates. But the rule is "no root unless an OS dialog grants it", so the documented flow needs a decision on routes such as a software centre or `pkexec`, where polkit's own agent asks (F-6, section 7).
5. **`orcel` lookup of `orceld` differs from Windows and macOS.** Linux runs the pinned `orceld` beside `orcel`, else `/usr/lib/orcel/orceld`, under an owner-and-mode rule. It does not use a hash-verified install (`crates/orcel-lifecycle/src/commands.rs:85-109`, `crates/orcel-lifecycle/src/orceld_path.rs:1-15`). For the root-owned package path that is the distribution's integrity model. For a tarball under `$HOME` it is weaker than the macOS rule. L1 decides it explicitly (LNX-L1-03).

## 3. Per-capability status (Linux)

**Status vocabulary:**
- **IMPLEMENTED**: Linux-native code on the production path, and a native test runs it on a hosted Ubuntu runner or in a pinned container. It is not a parity claim, and no Linux row has been run by a person on a real desktop.
- **PARTIAL**: some native code works; a required part is refused, missing, test-only or untested by a person.
- **FAIL-CLOSED**: no Linux implementation on the production path; the code refuses with a typed error.
- **NOT STARTED**: nothing exists for Linux.

"Shared" says whether the Linux code is the same Unix code that macOS runs: **U** = Unix-shared, **L** = Linux-only, **P** = portable (the same on every OS), **W** = Windows-only today.

| # | Capability | Linux status | Evidence on `main` | Native-tested (where) | Shared | Gap to close |
|---|---|---|---|---|---|---|
| 1 | Daemon, socket activation, lifecycle | PARTIAL | Per-user `orceld.socket` (`Accept=yes`, 0600 socket, 0700 dir) starts `orceld@.service` per connection (`distribution/linux/orceld.socket:30-37`, `orceld@.service:18-40`). XDG layout (`crates/orcel-lifecycle/src/linux.rs:1-22`). Lifecycle lock on Linux and macOS (`crates/orcel-lifecycle/src/unix_lock.rs:133`). `orcel install` refuses: `UnsupportedPlatform` (`crates/orcel-lifecycle/src/lib.rs:145`, `:163-170`) | CI: deb and tarball under a real systemd user manager (`ci.yml:1881-1936`, `:1985`); containers (`ci.yml:1998-2000`) | L (units), U (lock) | `LinuxPlatform` in `orcel-lifecycle` (LNX-L1-01) |
| 2 | Local IPC and peer identity | IMPLEMENTED | App API at `$XDG_RUNTIME_DIR/orcel/app-api.sock` (`crates/orceld/src/app_api.rs:1725-1747`); `SO_PEERCRED` + `SO_PEERPIDFD` (`crates/orcel-platform/src/peer.rs:10-23`, `:126-160`); start generation bound to `boot_id` (`crates/orcel-platform/src/process.rs:13-14`, `:95-106`) | CI: `cr01_other_user_cannot_reach_the_socket` as `nobody` (`ci.yml:408-413`) | U (socket rules), L (pidfd) | Kernels before 6.5 fall back to a pid-number race (`peer.rs:17-23`); floor decision F-2 |
| 3 | CLI (`orcel`) and MCP | FAIL-CLOSED | `orcel` not packaged (`linux.rs:29-31`); `mcp stdio` and `remote` verify an install (`mcp.rs:44`, `remote.rs:207`) and refuse; per-OS wording exists ("your password (polkit)", `per_os.rs:54-61`). MCP works through the unsigned dev tarball launcher only (`distribution/linux/README.md:187-195`) | CI: dev tarball through a test client, stops at the prompt (`ci.yml:1832`) | U (`per_os`) | LNX-L1-01 to -03; `LINUX_COMMANDS` allowlist (finding 3) |
| 4 | Workspace boundaries, symlink and race defences | IMPLEMENTED | `openat`/`O_NOFOLLOW` mutation code shared with macOS, Linux branches in `crates/orcel-provider-fs/src/mutation.rs` and `src/lib.rs` (14 and 6 `target_os = "linux"` sites); XP-01 private dir, POSIX ACLs covered by mode bits (`crates/orcel-platform/src/paths.rs:566-567`) | CI: `Rust / ubuntu-latest` workspace tests (`ci.yml:25-33`, `:72`) | U | Case-sensitivity is native on ext4/btrfs; case-folded volumes (ext4 `casefold`) UNVERIFIED (LNX-L1-05) |
| 5 | SOFT approval (dialog) | PARTIAL | GTK4 helper from a pinned path, cleared environment, nonce and digest bound answer, non-dumpable, Deny default, 120 s timeout (`crates/orcel-approval/src/linux.rs:4-50`, `apps/orcel-approval-helper-linux/src/main.rs:1-19`); only an active, local X11/Wayland logind session with a verified display (`linux.rs:35-43`) | CI: headless fail-closed in debug and release with donor bypass variables set (`ci.yml:393-405`); real helper denies on timeout under Xvfb (`ci.yml:1126`). HW: XP-10 manual check **NOT RUN** (`SECURITY_INTEGRATION.md:79-92`) | L | F-3 (Orcel-drawn vs OS-drawn, finding 1); F-9 HW run |
| 6 | STRONG approval (OS authentication) | PARTIAL | polkit `CheckAuthorization` through root-owned `/usr/bin/pkcheck`, subject `pid,start-time,uid`, `auth_self`, `allow_any=no`, `allow_inactive=no` (`crates/orcel-approval/src/linux.rs:23-32`, `:97`, `distribution/linux/ai.orcel.approve.policy:33-37`); selected per OS (`crates/orcel-approval/src/lib.rs:600-601`) | CI: fail-closed only (`ci.yml:393-405`); `pkaction` reads the installed action (`SECURITY_INTEGRATION.md:38`). HW: NOT RUN | L | F-9; under the socket unit polkit may find no session (`SECURITY_INTEGRATION.md:38`): UNVERIFIED on a desktop |
| 7 | Scoped permissions and Full Control (Full User) lease | FAIL-CLOSED | Key creation and runtime session refuse off Windows (`crates/orcel-policy/src/full_control_store.rs:203-208`, `:589-594`); macOS M2-01 has the same gap | none | W | LNX-L2-01 (authority-bearing, F-10) |
| 8 | Authority service (SG-000132) | FAIL-CLOSED | Windows service as `NT SERVICE\OrcelAuthority`; on Linux "every service or client entry point answers `unsupported`" (`crates/orcel-authority/src/lib.rs:1-37`); lease, core and audit logic is platform independent and tested on every OS (`lib.rs:12-23`) | CI: platform-independent rules on `ubuntu-latest` | P (core), W (service) | F-10: a systemd system service, installed through an OS dialog |
| 9 | Desktop observation (X11 and Wayland) | PARTIAL | Native host serves `atspi-x11` and `atspi-wayland` (`apps/orcel-native-host/src/protocol.rs:85-109`); `orceld` uses it only through a pinned `ORCEL_COMPUTER_HOST_BIN` (`crates/orceld/src/uia.rs:97-103`); the host is not in the packages (`distribution/linux/nfpm.yaml` contents list) | CI: Xvfb/Openbox and headless Sway conformance (`ci.yml:627-640`, `:731-750`) | L (backends), P (protocol) | Packaging the host (LNX-L3-01); every action is gated by the missing lease (row 7) |
| 10 | Actions and raw input (X11 XTest, Wayland) | PARTIAL | X11: bounded input with a human-input tick from MIT-SCREEN-SAVER (`apps/orcel-native-host/src/input.rs:698-736`); keyboard needs a uinput virtual master keyboard, absent under Xvfb (`input.rs:46-50`). Wayland: raw input and cursor unavailable by design, "the portal and libei routes ask the user, which this host never does" (`apps/orcel-native-host/src/worker.rs:298-309`, `SECURITY_INTEGRATION.md:160`) | CI: X11 pointer input against fixtures; refusals on Wayland | L | F-8 (Wayland stance); lease (row 7) |
| 11 | Screen capture | PARTIAL | X11 exact-window capture with occlusion refusal; Wayland unavailable because whole-output capture would include other windows (`apps/orcel-native-host/src/worker.rs:280-286`, `:310-314`) | CI: XP-07 probe under Xvfb (`ci.yml:631-640`) | L | F-8 (portal ScreenCast or stay unavailable) |
| 12 | 3-second manual-intervention pause | PARTIAL | Native host: input refused when the person touched the input after the tick (`input.rs:24-25`, X11 only). Browser takeover gate: 3000 ms quiet (`crates/orcel-browser-session/src/machine.rs:54`, `crates/orceld/src/takeover_gate.rs:44-58`), but its input source reads `GetLastInputInfo` and exists only on Windows (`crates/orceld/src/human_input.rs:1-46`) | CI: pure gate tests on every OS | P (gate), W (source) | LNX-L3-04: X11 source via MIT-SCREEN-SAVER; Wayland source UNVERIFIED (section 4); without a source, Visible mode refuses on Linux |
| 13 | Clipboard | PARTIAL | X11 through short-lived x11rb reads with a deadline; Wayland through wl-clipboard-rs data-control (`crates/orcel-provider-clipboard/src/unix.rs:8-20`) | CI: Xvfb and headless Sway live tests (`ci.yml:275-300`) | U (module), L (backends) | GNOME Mutter, the default session on the Ubuntu 24.04 floor, has no data-control protocol (ext): clipboard there is unavailable or UNVERIFIED (LNX-L3-06) |
| 14 | Remote sessions (SG-000055) | FAIL-CLOSED | Lease management local-only, STRONG to create (`crates/orceld/src/remote_lease.rs:1-6`); workstation `Unknown` off Windows, so no remote dispatch (`crates/orceld/src/workstation.rs:63-66`); remote browser actions are never lease-covered (`crates/orceld/src/browser_remote.rs:5-17`) | CI: portable lease tests | P (policy), W (workstation) | LNX-L2-03: logind active/locked binding; remote coverage stays "ask every time" |
| 15 | Orcel Browser engines | FAIL-CLOSED | Discovery verifies Chrome and Edge packages through `dpkg --verify`/`rpm -V` and root ownership (`crates/orcel-browser-host/src/discovery.rs:619-628`, `:981`); `engine_launch_admitted` refuses only macOS (`crates/orcel-browser-host/src/host.rs:518-528`), but the worker launcher is a stub off Windows (`worker_launch.rs:1682-1683`, `:4537-4545`) and `live_browser` is Windows-only (`crates/orceld/src/sg000039_main.rs:156-160`); engines per `prep/SG-000135_ORCEL_BROWSER.md:16-17` | CI: real Chrome install tree verified, copy refused (`ci.yml:142-155`) | L (discovery), U (SG-000115 A modules) | SG-000115 activation for Linux (F-7); S-07 residual |
| 16 | Browser network confinement | FAIL-CLOSED | Windows' `0.0.0.0:9` no-route proxy reaches loopback on Unix (S-06, `SECURITY_INTEGRATION.md:40`); the loopback sink argv is test-only (`crates/orcel-browser-host/src/unix_confinement.rs:1-21`); B6b PID namespace evidence on the runner (`ci.yml:156-170`, `prep/SG-000115.md:239`) | CI: inert leak tests; B6b evidence line | U (sink), L (namespaces) | Section 6; finding 2 |
| 17 | Network fetch provider | FAIL-CLOSED | `NATIVE_TRANSPORT_AVAILABLE = cfg!(windows)` (`crates/orcel-provider-network/src/lib.rs:170`, `:492-510`) | none | W | LNX-L1-06 (shared with MAC-M1-10) |
| 18 | ChatGPT tunnel | FAIL-CLOSED | Supervisor and `start`/`stop` Windows-only (`per_os.rs:63-72`, `lifecycle.rs:916-921`); `orcel-mcp-host` verifies an install and refuses; Linux allowlist unchanged (`crates/orcel-tunnel/src/lib.rs:252`) | none | W | LNX-L2-04 (systemd user unit for the client) |
| 19 | Credentials (Secret Service, libsecret protocol) | IMPLEMENTED | `zbus-secret-service-keyring-store`, encrypted session, local `unix:` bus only, `PROVIDER_UNAVAILABLE` and nothing written otherwise (`crates/orceld/src/secret_store.rs:888-889`, `:1082-1110`, `SECURITY_INTEGRATION.md:57`) | CI: headless gnome-keyring round trip and no-keyring refusal (`ci.yml:447-458`) | L | Unkeyed envelope (same-user forgery, as macOS); a locked collection with no prompter can block until the D-Bus timeout (`SECURITY_INTEGRATION.md:57`); KWallet's Secret Service UNVERIFIED |
| 20 | Audit chain | IMPLEMENTED | Hash chain `audit-chain.jsonl`; a chain that does not verify refuses dispatch (`crates/orcel-audit/src/lib.rs:5-17`); anchors are `unanchored` without the authority service (`crates/orcel-audit/src/anchor.rs:1-13`) | CI: workspace tests on `ubuntu-latest` | P | External anchor needs the Linux authority service (F-10) |
| 21 | Crash recovery | IMPLEMENTED | fsynced journal plus parent directory fsync on Unix (`crates/orcel-journal/src/lib.rs:124-135`); owner liveness by `/proc` start time and `boot_id` (`crates/orcel-platform/src/process.rs:95-106`); `KillMode=control-group` ends a connection's tree (`orceld@.service:27`) | CI: workspace tests | U (journal), L (`/proc`) | Kill-and-restart journey under the socket unit (LNX-L1-07) |
| 22 | Constrained processes and contained tier | IMPLEMENTED | Landlock ABI 3 or later + seccomp (sockets, `io_uring`, process creation, ptrace denied), no namespaces (`apps/orcel-contain/src/linux.rs:1-24`, `:333-343`); refuses without Landlock (`SECURITY_INTEGRATION.md:59`); Safe tier cgroup kill (`crates/orcel-provider-process/src/unix.rs:13-54`) | CI: `Contained tier / ubuntu-latest` (`ci.yml:856-862`, kernel and LSM printed at `:886-890`); cgroup step (`ci.yml:261-270`) | L | Full User shells absent (row 7) |
| 23 | Install, uninstall, packaging | PARTIAL | deb, rpm, tarball; no maintainer scripts, no system service, no setuid (`distribution/linux/README.md:1-6`, `:26-72`); glibc 2.39 floor checked (`README.md:159-175`) | CI: install, systemd, tamper report, uninstall (`ci.yml:1881-1998`); Fedora 41 container (`ci.yml:2000`) | L | The CLI install flow (row 3); finding 4 |
| 24 | Control Room | NOT STARTED | Headless TypeScript client runs on Linux; the Tauri shell job is Windows-only (`ci.yml:1380-1382`) | CI: `Control Room client` job against real `orceld` on `ubuntu-latest` (`ci.yml:1339-1353`) | P (client) | L4, after Windows and macOS |
| 25 | Release provenance and SBOM | IMPLEMENTED | Linux assets with `SHA256SUMS-linux.txt` and build-provenance attestations; publishing stays in the `release` environment (`release.yml:83-141`, `:220-261`) | Release workflow on `ubuntu-24.04` | L | No rebuild-for-identical-bytes check on Linux (`distribution/linux/README.md:165-168`) |

**Counts:** IMPLEMENTED 7 (rows 2, 4, 19, 20, 21, 22, 25); PARTIAL 9 (rows 1, 5, 6, 9, 10, 11, 12, 13, 23); FAIL-CLOSED 8 (rows 3, 7, 8, 14, 15, 16, 17, 18; rows 3, 15 and 16 have native parts that are tested but not reachable); NOT STARTED 1 (row 24). **Parity YES: 0. Run by a person on a real Linux desktop: 0.**

### What is Unix-shared with macOS

The work on these is done once and qualified per OS. A change in them must keep both Unix OSes green:
- the XP-01 private directory and owner/mode rules (`crates/orcel-platform/src/paths.rs:425-571`), the lifecycle lock (`crates/orcel-lifecycle/src/unix_lock.rs`), and `orceld_path` (`crates/orcel-lifecycle/src/orceld_path.rs:1-15`);
- the install tree rules in `crates/orcel-lifecycle/src/unix_install.rs:1-30` ("its owner and mode rules on every Unix"). `MacosPlatform` itself is macOS-only (`unix_install.rs:358-361`);
- `per_os` wording (`crates/orcel-lifecycle/src/per_os.rs:16-61`);
- workspace mutation through `openat` (`crates/orcel-provider-fs/src/mutation.rs`), the journal's parent fsync, and the clipboard module;
- the SG-000115 A modules (`unix_policy`, `unix_supervise`, `unix_profile`, `unix_confinement`, `unix_cleanup`; `crates/orcel-browser-host/src/lib.rs:44-60`);
- the app API socket's Unix branch (`crates/orceld/src/app_api.rs:1725-1747`).

## 4. Linux platform gap analysis

The minimum kernel and library versions below come from upstream documentation (ext), not from this repository. L1 checks them at run time and fails closed below them.

| Capability | Linux mechanism | Minimum (ext) | Permission model | Orcel has / needs |
|---|---|---|---|---|
| Daemon | systemd user socket + template service | systemd with user managers | none | Has the units. Needs `orcel install` to write and enable them for a tarball install. A package installs units but enables nothing (`README.md:28-29`) |
| Peer identity | `SO_PEERCRED`, `SO_PEERPIDFD`, `/proc/<pid>/stat` start time, `boot_id` | `SO_PEERPIDFD` 6.5 | none | Has. Needs the floor decision so that the pid-race fallback never runs on a supported system |
| SOFT prompt | No system-drawn generic dialog exists. Options are in section 5 | GTK 4.14 on the floor (`README.md:163`) | logind active local session | Has the GTK4 helper; F-3 |
| STRONG | polkit `CheckAuthorization`, `auth_self`; the person's polkit agent draws the prompt | polkit with a running agent | the desktop's own agent; none on SSH or CI | Has |
| Observation | AT-SPI over the session bus | at-spi2-core | accessibility bus must be on; no consent prompt | Has in the host |
| X11 input | XTest; a uinput virtual keyboard for background keys | — | Any X client can inject: X11 has no isolation between clients of one user (ext) | Has for the pointer. The keyboard route needs `/dev/uinput` access, which is root or group based (ext) and must never be granted by Orcel |
| Wayland input | `xdg-desktop-portal` RemoteDesktop + libei. The portal's own system dialog asks the person (ext) | portal 1.x with a RemoteDesktop backend (GNOME, KDE; ext) | per-session consent in the system portal dialog | Refused by design today (`worker.rs:298-300`); F-8 |
| Wayland capture | `xdg-desktop-portal` ScreenCast (system dialog, window or monitor choice by the person; ext) | portal ScreenCast v4 or later (ext) | per-session consent | Refused today; F-8 |
| Human-input clock | X11: MIT-SCREEN-SAVER `ms_since_user_input`. Wayland: `ext-idle-notify-v1` on wlroots and KDE; GNOME offers `org.gnome.Mutter.IdleMonitor` on D-Bus (ext; neither checked here) | per compositor | none | Has X11 (`input.rs:698-736`). Wayland source UNVERIFIED. With no source, raw input and Visible browser sessions stay refused |
| Secrets | Secret Service over the session bus (gnome-keyring, KeePassXC; KWallet's provider UNVERIFIED) | — | the collection's own unlock prompt | Has |
| Containment | Landlock (fs ABI 3 = 6.2; TCP net rules ABI 4 = 6.7), seccomp-bpf, cgroup v2 delegation, user/PID/net namespaces | see left | unprivileged, except that namespaces may be restricted by AppArmor on Ubuntu 24.04 (`README.md:118-120`) | Has fs Landlock and seccomp. Net and namespaces: section 6 |
| Network fetch | a pinned Rust HTTPS stack (shared with macOS MAC-M1-10) | — | none | Missing |
| Full User lease | key from `getrandom`; session bound to the logind session id and the audit session (`crates/orcel-platform/src/session.rs:91-143` already reads both) | — | none | Missing; authority-bearing |
| Workstation state | logind `Active`, `LockedHint`, `Remote` for the bound session (ext) | systemd-logind | none | Missing (`workstation.rs:63-66`) |
| Authority service | systemd system service with a dedicated system user, state in a root-owned 0700 directory, a D-Bus or Unix socket API with `SO_PEERCRED` | — | installing it needs root, through an OS dialog | Missing (F-10) |

**The 3-second pause on Linux, stated precisely.** Two mechanisms exist and both must hold on Linux before the matching capability opens:
1. **Raw desktop input** (native host): input is refused when the person touched the keyboard or pointer after the kernel read the tick (`apps/orcel-native-host/src/input.rs:24-25`). On X11 this works today. On Wayland raw input is unavailable, so the rule is never weakened.
2. **Visible browser sessions** (takeover gate): any person's input in the session's window puts its pages in `HUMAN_OVERRIDE`. The agent acts again only after 3000 ms with no input, and after a new observation (`crates/orcel-browser-session/src/machine.rs:54`, `crates/orceld/src/takeover_gate.rs:44-58`). The gate is portable. The input source is Windows-only (`crates/orceld/src/human_input.rs:44-46`). A Shadow session has no window and needs no source (`human_input.rs:43-44`). On Linux, Visible mode stays refused until a source exists for the session's display server.

## 5. Approvals on Linux: keeping them in OS dialogs

The founder's rule: no Orcel UI may approve, grant or imitate an approval prompt. Approvals happen in an operating-system dialog, and the app only shows a read-only "Needs you" notice with a Review button that brings up the OS prompt.

Today on Linux:
- **STRONG** satisfies the rule. polkit's authentication agent is the desktop's own system component (GNOME Shell, KDE's polkit agent), and it asks for the person's password or fingerprint (`distribution/linux/ai.orcel.approve.policy:33-37`). Its message is static, because polkit takes `--detail` only from root (`crates/orcel-approval/src/linux.rs:28-31`). So the full request is shown first in the SOFT helper.
- **SOFT** is a separate GTK4 process that Orcel ships (`apps/orcel-approval-helper-linux/src/main.rs:1-19`). It is not the Control Room or a webview. It is pinned, non-dumpable, gets a cleared environment and is bound to the request digest. It is still Orcel-drawn. Same-user residuals are recorded in S-04 (`SECURITY_INTEGRATION.md:38`): a same-user process can show the dialog on a compositor it controls, or click Approve through XTest on X11. Neither can supply the polkit password.

Options for F-3, from strongest to weakest:
- **(a) polkit for every approval.** Every SOFT approval also goes through polkit `auth_self`. The GTK helper must then become display-only or Deny-only: it shows the request and can refuse it, but has no Approve button, so no Orcel-drawn control is a decisive approving step. Today its Approve button is one (`apps/orcel-approval-helper-linux/src/main.rs:10-12`; the session gate that decides where it is shown is `crates/orcel-approval/src/linux.rs:35-43`). Every approval then needs the password or fingerprint, so prompt fatigue is real. It does not fully match the rule either: the polkit prompt is static and cannot show the request (`crates/orcel-approval/src/linux.rs:28-31`), so the person relies on the Orcel-drawn display to know what they are confirming, and a same-user process that controls the display (S-04) can show something else. (a) makes the OS agent the only approving step, not the only surface involved.
- **(b) Keep the GTK helper for SOFT, polkit for STRONG.** This is the status quo. It is documented as the Linux counterpart of Windows' `MessageBoxW`, and has the S-04 residuals. The helper's Approve button is an approval drawn by Orcel code.
- **(c) A portal dialog.** `xdg-desktop-portal` has no generic confirmation interface (ext), so this is not available. It is recorded only so that it is not proposed again.

**Recommendation: (a), with the helper display-only or Deny-only, for anything authority-bearing on Linux (Full User lease, remote lease, emergency revoke, browser Full Access grants), and (b) only for workspace-scoped SOFT approvals, if the founder accepts the residual.** Under either option the app never shows an Approve or Grant button: approval and consent prompts are not design surfaces, and orceld raises them through the operating system (`docs/orcel/design-handoff/CONTRACT.md:53`). Linux text says "Linux will ask you to confirm" and points to the polkit agent.

## 6. Browser network confinement on Linux: genuine enforcement options

The rule: monitoring and an application proxy are not enforcement. Enforcement means the kernel denies the engine any route the policy does not admit. Today Windows' design relies on a no-route proxy that, on Unix, reaches loopback (S-06). The inert Unix argv points the proxy at a host-owned loopback sink instead (`crates/orcel-browser-host/src/unix_confinement.rs:12-21`). That alone is still a proxy setting the engine could ignore, so it is not enforcement.

| Option | What the kernel enforces | Privilege | Fit | Verdict |
|---|---|---|---|---|
| **N1. Network namespace** (`unshare(CLONE_NEWNET)` inside an unprivileged user namespace, as B6b already does for PID, `prep/SG-000115.md:239`) | The engine's namespace has only its own loopback. No external route exists. The host passes the sink connection in as an inherited Unix socket, and a forwarder inside the namespace is the only path out | Unprivileged where user namespaces are allowed. Ubuntu 24.04 can restrict them through AppArmor (ext; `README.md:118-120`). The hosted runner allowed them (`SG-000115.md:239`) | Genuine enforcement for TCP and UDP (WebRTC and QUIC have no route). Conflicts with `RestrictNamespaces=yes` (finding 2) | **Recommended primary.** Refuse the launch where the namespace cannot be created. Never fall back to an unconfined launch (`SG-000115.md:248`) |
| **N2. Landlock network rules** (ABI 4, kernel 6.7 or later: `LANDLOCK_ACCESS_NET_CONNECT_TCP`, `BIND_TCP`) | TCP connect and bind are limited to listed ports | Unprivileged | TCP ports only: no address match and no UDP (ext). Chromium's own sandbox and Landlock stack, but this is UNVERIFIED with a real engine | **Defence in depth** on top of N1, never alone |
| **N3. nftables with cgroup v2 match** (`socket cgroupv2`) | Packets from the engine's cgroup are filtered by address and port | Root (`CAP_NET_ADMIN` in the initial namespace): a system rule set installed through an OS dialog | Strong and address-aware. But it is a persistent system rule that another root actor can change, and it needs F-6's privileged route | **Alternative** where N1 is impossible, only with founder approval |
| **N4. systemd `IPAddressDeny=`/`IPAddressAllow=`** (cgroup BPF) | Per-unit address filter | Not available in a user manager (`README.md:126-128`); a system unit is root-installed | Same privilege issue as N3 | Not for the user unit |
| **N5. seccomp deny-sockets** (as `orcel-contain`, `apps/orcel-contain/src/linux.rs:13-17`) | No sockets at all | Unprivileged | Chromium needs sockets for its own IPC and for the sink | Not usable for an engine; stays for helpers |
| Proxy or sink only, monitoring, `--host-resolver-rules` | nothing; the engine is asked to behave | — | — | **Not enforcement.** Kept only as policy expression and leak detection |

Activation acceptance (category B, needs F-7) must show with a real engine:
- a listener on another loopback port and a public IP literal both receive zero bytes;
- a WebRTC UDP probe gets no route;
- the engine cannot reach `$XDG_RUNTIME_DIR/orcel/app-api.sock` (`prep/SG-000115.md:81`). A network namespace does not hide filesystem sockets, so this needs a mount namespace or a Landlock rule over the runtime directory: UNVERIFIED which;
- the launch is refused on a host whose AppArmor policy denies the namespace;
- if the browser host runs in a separate user unit (F-7), another same-user process cannot start that unit with arguments or an environment of its choosing. The unit takes no arguments from its instance name or the environment. Its executable and arguments are fixed in a unit file under a root-owned directory (a package install) or in the verified install. The host launches an engine only for a request that `orceld` authenticates over its own channel, and `orceld` sends one only after checking the host's peer identity and executable. A test shows that a start of the unit, or of a changed copy of it, by another same-user process launches no engine and gets no request.

## 7. Install, uninstall and zero-cost packaging

Rules: no root unless an OS dialog grants it, and nothing that costs money. Orcel's own code must never run `sudo`, `su`, `pkexec` or `systemd-run`. No guard enforces that today: a search of `crates/` at the audit base found such calls only in test code (`crates/orceld/src/app_api/tests.rs:1288`, and `crates/orcel-browser-host/src/unix_supervise.rs:1823` and `:2019`, a module compiled only into Unix test builds, `crates/orcel-browser-host/src/lib.rs:44-60`). The names listed in `crates/orcel-policy/src/executable_registry.rs:149-155` are refused for the agent's registered executables, which is a different guard and says nothing about Orcel's own code. LNX-L1-01 adds a test that scans the shipped Linux lifecycle code for process-spawn sites and fails if one of these names appears in one (see LNX-L1-01 for what the scan covers). The names also appear in user-facing messages, for example the `sudo` hints in `crates/orcel-lifecycle/src/unix_lock_rules.rs:60`, `:64`, `:68`, `:124` and `:179`. Those are text, not spawns, and the scan does not count them.

| Option | Root? | Cost | State today | Recommendation |
|---|---|---|---|---|
| **Per-user tarball + `orcel install`** under `$XDG_DATA_HOME/orcel` with user units in `~/.config/systemd/user` | No | Free | Tarball exists; `orcel install` refuses on Linux (row 3) | **Primary L1 path**: mirrors macOS `MacosPlatform` with hash-verified versions. STRONG needs the polkit action, which only root can place (`README.md:150-153`) |
| **deb and rpm from GitHub Releases** | Installing needs root. With a graphical package installer (GNOME Software, KDE Discover via PackageKit) polkit's agent asks, which is an OS dialog (ext) | Free | Built, attested, CI-installed (`release.yml:83-141`) | Keep. Document the graphical route as the default and `sudo apt`/`dnf` as the person's own choice in their own terminal (F-6) |
| One-time polkit action install for tarball users through `pkexec install …` | Yes, granted in polkit's dialog | Free | Not provided | Offer as a documented command the person runs; Orcel never runs it (F-6) |
| Own APT/RPM repository on GitHub Pages | Adding a repository and key needs root (OS dialog route as above) | Free | None | Later (L5), founder publishing decision |
| Fedora COPR, Ubuntu PPA, Flathub, Snap Store | Publishing accounts (free, ext) | Free | None | Not proposed: Flatpak and strict Snap confinement block AT-SPI, polkit and the systemd user units Orcel relies on (ext, UNVERIFIED in detail). A store account is a publishing decision |
| AppImage | No | Free | None; `appimage` is a refused executable name (`executable_registry.rs:227`) | Not proposed: no units, no polkit action, no update integrity beyond the file |

Uninstall: package removal, or `orcel uninstall` for the tarball, removes units and payload. State is kept unless `--purge-data --yes` is given. On macOS, `uninstall --purge-data` keeps the state folder and `lifecycle.lock` (`prep/MACOS_M0_READINESS.md` section 10, checklist item 3). Linux uses the same rule through the shared lock.

## 8. Recommended supported floor

**Recommendation for F-2: x86_64 only; Ubuntu 24.04 LTS (kernel 6.8, glibc 2.39, GTK 4.14) as the floor, with Fedora as a second distribution at the oldest Fedora release still receiving updates; kernel 6.8 or later required for authority-bearing features.**
- glibc 2.39 is the existing, checked floor (`distribution/linux/README.md:37-41`, `:159-175`).
- `SO_PEERPIDFD` (6.5) removes the pid-race fallback (`peer.rs:17-23`). Landlock ABI 3 (6.2) is already required by the contained tier (`SECURITY_INTEGRATION.md:59`). Landlock TCP rules (6.7) are needed for N2. Ubuntu 24.04's 6.8 (ext) covers all three.
- Fedora 41 is the rpm's current test floor but has been past end of life since 2025-12-15 (`distribution/linux/README.md:177-179`). Supporting an end-of-life release contradicts a security floor, so F-2 should move the rpm floor to a supported Fedora.
- Below the floor, each capability reports `unavailable` with its reason. Nothing is silently degraded.
- aarch64 is deferred (F-11). No check runs it today (`README.md:182-185`).

## 9. Milestones L0 to L5

Slice ids are `LNX-Ln-xx`. Each slice is its own PR with exact-head CI on all three OSes (Windows and macOS non-regression included), independent review on the final head, negative tests, and no authority beyond its stated delta. PRs merge one at a time. New jobs go into `ci.yml`, because the workflow set is exactly four governed files (`crates/orcel-lifecycle/tests/release_blocker_sweep.rs:1736`). Grain ids are assigned at activation.

### L0 readiness (this packet)

Acceptance:
1. This file is merged, with every row in section 3 citing a path and a line on `main`.
2. Every founder decision in section 10 has a why, steps, security impact, verification and what it blocks.
3. `git diff --check` is clean, and no code, CI or workflow file changed.

### L1 core (daemon, CLI, install, IPC, evidence)

| Slice | Scope | Acceptance criteria (finite, testable) | Founder |
|---|---|---|---|
| LNX-L1-01 | `LinuxPlatform` in `orcel-lifecycle` (sibling of `MacosPlatform`): XP-17 layout, hash-verified versions under `$XDG_DATA_HOME/orcel`, unit files written and the socket enabled with `systemctl --user`, never root (refuses euid 0) | A `tests/linux_install.rs` on `Rust / ubuntu-latest` (lingering user manager, as `ci.yml:156-165`): install, verify, `orceld` answers `system.status` through the socket, uninstall leaves no unit, socket or payload. Refusals are tested for a tampered file, an unlisted file, a symlink, a hard link, a group-writable `bin/orcel`, a foreign-owned ancestor and root. The `systemctl --user` call (the first spawn in the install flow; `orcel` already spawns `orceld` elsewhere, `crates/orcel-lifecycle/src/ipc.rs:120`, `crates/orcel-lifecycle/src/commands.rs:671`) is tested to run from a pinned absolute path (`/usr/bin/systemctl`, root-owned and writable by nobody else, else refused), never through a `PATH` lookup, with a cleared environment holding only `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`; `XDG_RUNTIME_DIR` must be absolute, owned by this user and mode 0700, or the command refuses before spawning (tests: a fake `systemctl` first on `PATH` is never run; a 0755 or foreign-owned runtime directory is refused; a planted environment variable does not reach the child). A source scan finds no process-spawn site whose program is `sudo`, `su`, `doas`, `pkexec` or `systemd-run`, or a path ending in one of them. The scan covers each `Command::new` call (and any other process-spawn call the crate uses) and the literal program and arguments passed to it. It skips `#[cfg(test)]` modules, files under `tests/`, and string literals that are not passed to a spawn call, such as user-facing messages (`unix_lock_rules.rs:60`, `:64`, `:68`, `:124`, `:179`). The scan has its own negative test: a fixture with a `Command::new("sudo")` outside a test module makes it fail. Windows and macOS install tests unchanged | F-4 to switch `host_platform()` |
| LNX-L1-02 | `per_os::LINUX_COMMANDS` explicit allowlist (finding 3) | A test that every command outside the list refuses on Linux before it reads or creates anything; Windows and macOS messages pinned by exact strings | F-4 |
| LNX-L1-03 | `orcel` finds `orceld` from the verified install on a tarball install, and from `/usr/lib/orcel` on a package install (finding 5) | A test that a sibling `orceld` beside an installed `orcel` is never run; a test that a package `orceld` not owned by root is refused | none |
| LNX-L1-04 | Package the `orcel` CLI and `orcel-mcp-host` in deb, rpm and tarball (closing the gap in `linux.rs:29-31`). Publish a per-file SHA-256 of `ai.orcel.approve.policy` for each release, for the F-6 check: either upload the file as its own release asset, so that `SHA256SUMS-linux.txt` lists it and it carries an attestation, or add a digest file for it to the release assets | `dpkg -c` and `rpm -qlp` file lists match; glibc floor check passes; still no maintainer scripts. The release build fails unless the published policy digest equals the SHA-256 of the copy in the tarball's `doc/`, the deb and the rpm | none |
| LNX-L1-05 | Workspace containment on case-folded ext4 directories (`chattr +F`) | CI creates a casefold ext4 loop image (root only to create it) and requires `is_within` to refuse a case alias of the workspace root and of `.git`. Pass: every alias refused. Fail: any alias admitted, or the image cannot be created (the step fails; it does not record UNVERIFIED and pass) | none |
| LNX-L1-06 | Network fetch transport on Linux and macOS (public HTTPS only, the same policy as WinHTTP) | `sg000040_security.rs` unchanged; live fetch against a fixture; leak tests | Dependency admission (F-12) |
| LNX-L1-07 | Crash recovery under the socket unit | `orceld` killed mid-request; the next connection recovers the journal; audit chain verifies (`ci.yml` step on ubuntu) | none |
| LNX-L1-08 | `orcel mcp stdio` through the installed copy; `orcel doctor` Linux checks (kernel, glibc, polkit action present, agent running, Secret Service reachable) | Test client lists tools and gets `system_status`; Full User tools refuse with `AUTHORITY_UNAVAILABLE`, audited; doctor reports each check as pass, fail or unknown without prompting | F-4 |

### L2 authority (approvals, lease, authority service, remote)

| Slice | Scope | Acceptance criteria | Founder |
|---|---|---|---|
| LNX-L2-01 | Full User lease on Linux: key from `getrandom`, runtime session bound to the logind session id and audit session (`crates/orcel-platform/src/session.rs:91-143`) | No lease consumer exists on Linux yet; these are what the slice's tests must show. CI: a lease is refused without STRONG, and revoke voids it. The new lease code must fail closed, creating and using no lease, in three cases: an unset audit session (`/proc/self/sessionid` = 4294967295, which `session.rs` reports today as `source = "linux-no-audit-session"`), an audit session that logind does not confirm (reported today as `session_verified = false`), and a lingering user manager with no login session (`crates/orcel-platform/src/session.rs:97-143` reads these values; it enforces nothing). Hosted runners cannot create a second logind session, so the test that a different session cannot use the lease must run in CI through `linux_session` with injected values (a lease bound to session A is refused under session B), and on hardware with the founder: a lease granted in the desktop session is refused from a second login (a TTY or SSH session of the same user). HW: founder grants and revokes once | F-10 (activation) |
| LNX-L2-02 | Approval surface per F-3 | CI: headless fail-closed in debug and release with bypass variables set; HW: XP-10 manual check steps 1-5 pass on GNOME (Wayland) and KDE (`SECURITY_INTEGRATION.md:79-92`) | F-3, F-9 |
| LNX-L2-03 | Workstation state from logind (`Active`, `LockedHint`, `Remote`) for SG-000055 | Tests: locked, inactive, remote and switched sessions fail closed; remote browser actions still ask every time (`browser_remote.rs:16-17`) | F-10 |
| LNX-L2-04 | Tunnel client as a systemd user unit, supervised like Windows | CI: unit starts, stops and refuses a changed setup while running; `orcel-mcp-host` allowlist pinned per OS | none for CI |
| LNX-L2-05 | Linux authority service (SG-000132 counterpart): system service, dedicated user, root-owned state, socket API verified by `SO_PEERCRED`; anchors the audit chain | CI: install in a privileged container, client verification, anchor recorded; the person's elevated install only through an OS dialog | F-10 |
| LNX-L2-06 | Emergency revoke on Linux through the installed `orceld` | CI: headless STRONG fails closed, nothing revoked, refusal audited; HW: founder approves and cancels once | F-9 |

### L3 computer use and browser

| Slice | Scope | Acceptance criteria | Founder |
|---|---|---|---|
| LNX-L3-01 | Ship the native host in the packages at a trusted path; `orceld` finds it without `ORCEL_COMPUTER_HOST_BIN` | Trusted-path tests; XP-08 conformance from the installed copy under Xvfb and Sway | none |
| LNX-L3-02 | X11 semantic actions and pointer input through `orceld` under the Linux lease | CI fixtures under Xvfb; HW run on a disposable account | F-10 |
| LNX-L3-03 | Wayland stance per F-8 (stay unavailable, or portal routes with the system dialog) | Refusal tests stay green; if portals are chosen, the HW run shows the portal dialog and a denied portal leaves nothing sent | F-8 |
| LNX-L3-04 | 3-second pause source on Linux: X11 via MIT-SCREEN-SAVER; Wayland per compositor or Visible refused | Gate tests with the Linux source: input within 3000 ms refuses with `HUMAN_TAKEOVER`, resumes only after a new observation; a missing source refuses Visible mode | none |
| LNX-L3-05 | Browser (SG-000115 category B for Linux) with N1 network namespace + N2 Landlock, and the unit design that resolves finding 2 | Section 6 activation acceptance on `ubuntu-latest` with Chrome installed; Edge qualified separately | F-7 |
| LNX-L3-06 | Clipboard on GNOME (no data-control) | HW on GNOME Wayland at the floor: a read and a write either round-trip the exact text or return `PROVIDER_UNAVAILABLE` with a reason naming the missing protocol. Fail: any hang over the read deadline, any other error, any write that changes the clipboard while reporting unavailable, or any XWayland fallback | F-9 |

### L4 Control Room on Linux (after Windows and macOS are stable)

| Slice | Scope | Acceptance criteria | Founder |
|---|---|---|---|
| LNX-L4-01 | Build the SG-000119 Tauri shell for Linux (WebKitGTK), unchanged config: strict CSP, no remote content, no shell or filesystem plugins, no updater, no Approve, no Stop | `ubuntu-latest` build and CSP/capability tests | Opening the Linux leg |
| LNX-L4-02 | Read-only views against the Linux socket; Orca screen reader check | CI: the views have accessible names and roles (automated check). HW: Orca reads the name and state of every view's controls and status fields. Fail: any control or status field Orca cannot name, or any view reachable only by pointer | F-9 |

### L5 qualification (release v0.5.0 if F-1 confirms)

| Slice | Scope | Acceptance criteria | Founder |
|---|---|---|---|
| LNX-L5-01 | Native end-to-end journey with a real MCP client on Linux | HW evidence lines on GNOME and KDE | F-9 |
| LNX-L5-02 | Linux release security review (counterpart of `docs/security/RELEASE_SECURITY_REVIEW.md`) | Independent review record on the final head | none |
| LNX-L5-03 | Packaging per F-6: tarball + `orcel install`, deb and rpm, uninstall on the floor distributions | CI on `ubuntu-24.04`, Ubuntu and Fedora containers; HW install through a graphical package installer | F-6 |
| LNX-L5-04 | Rebuild check for identical bytes of the Linux packages, as Windows has (`README.md:165-168`) | A second independent build on a fresh runner from the same commit. Pass: every file in the deb, rpm and tarball has the same SHA-256. Fail: any digest differs; each difference is listed, and the step stays red until it is fixed or the founder records it as an accepted exception | none |
| LNX-L5-05 | Parity sign-off: every row of section 3 cited again with HW evidence | Updated matrix | Calling Linux supported (F-13) |

## 10. Founder decisions needed

Each decision is asked explicitly. A general go-ahead does not settle any of them.

**F-1. Release mapping: Linux qualifies as v0.5.0.**
- Why: the milestone numbering for Linux is not recorded in the repository. L5 needs a fixed target.
- Steps: confirm v0.5.0, or name another version.
- Security impact: none directly. It freezes the L5 scope.
- Verification: the decision is recorded in this file and the completion ledger.
- Blocks: L5 scope freeze and release notes.

**F-2. Supported floor (section 8).**
- Why: the kernel and distribution versions decide which protections exist (pidfd, Landlock net, namespaces).
- Steps: approve x86_64, Ubuntu 24.04 LTS, a supported Fedora (not 41) and kernel 6.8 or later for authority-bearing features.
- Security impact: it removes the pid-race fallback and end-of-life Fedora from the supported set.
- Verification: a runtime floor check in `orcel doctor`; CI on `ubuntu-24.04` and a pinned Fedora container.
- Blocks: LNX-L1-01, LNX-L1-08, LNX-L5-03.

**F-3. The SOFT approval surface (section 5).**
- Why: the GTK helper is Orcel-drawn, and the rule says approvals stay in OS dialogs.
- Steps: choose (a) polkit for every approval with the helper made display-only or Deny-only, (b) keep the helper for SOFT, or (a) for authority-bearing approvals and (b) for workspace SOFT (recommended).
- Security impact: under (a) the only approving step is the OS agent's password or fingerprint; the helper loses its Approve button, so a same-user click on it can no longer approve. (a) does not remove the S-04 display residual: the polkit prompt is static and cannot show the request (`crates/orcel-approval/src/linux.rs:28-31`), so what the person confirms is still described by the Orcel-drawn display. More password prompts.
- Verification: XP-10 tests per option; the HW run (F-9).
- Blocks: LNX-L2-02 and every authority activation on Linux.

**F-4. Activate the Linux L1 grain.**
- Why: `host_platform()` returning `LinuxPlatform` is an authority delta: lifecycle and MCP commands on Linux.
- Steps: approve after LNX-L1-01 to -03 merge; the activation PR records a SpecGrain and makes the switch with `LINUX_COMMANDS`.
- Security impact: per-user install and MCP on Linux, no Full User, no browser.
- Verification: the L1 acceptance tests on the exact head.
- Blocks: LNX-L1-08, all of L2 to L5.

**F-5. Linux uses the same remote rules: no remote lease coverage, and consequential remote actions ask.**
- Why: recorded so that L2 does not reopen it. This is the founder's 2026-11-23 decision applied to Linux.
- Steps: confirm that it applies unchanged.
- Security impact: keeps every consequential remote action behind an approval.
- Verification: `browser_remote.rs` tests on Linux legs.
- Blocks: LNX-L2-03.

**F-6. Privileged install routes (section 7, finding 4).**
- Why: package installs and the tarball's polkit action need root.
- Steps: approve documenting the graphical package installer (PackageKit, polkit dialog) as the default, and a `pkexec install` command the person runs for the tarball's polkit action. Before running it, the person checks the policy file's SHA-256 against a per-file digest published for that release. That digest does not exist today: `SHA256SUMS-linux.txt` lists the release assets, not the files inside them (`release.yml:83-141`), and the policy file ships inside the tarball's `doc/` folder (`distribution/linux/README.md:150-153`). Publishing it is a deliverable of LNX-L1-04. Orcel never runs either.
- Security impact: root is granted only in polkit's dialog by the person. The installed action must stay exactly `allow_active=auth_self`, `allow_any=no`, `allow_inactive=no` (`distribution/linux/ai.orcel.approve.policy:33-37`). A wider default would let polkit approve without the person.
- Verification: HW install on the floor distributions; the person's digest check against the LNX-L1-04 per-file digest matches; `orcel doctor` reads the installed action with `pkaction --verbose` and fails unless the three defaults are exactly those values; CI keeps refusing root in `orcel`.
- Blocks: LNX-L2-02 for tarball users, LNX-L5-03.

**F-7. Activate SG-000115 for Linux, and choose the network enforcement (section 6).**
- Why: the browser on Linux is new authority, and S-07 (package-database verification) is weaker than Authenticode or codesign.
- Steps: accept or reject the S-07 residual; approve N1 + N2 with refusal where unavailable (or N3 through an OS dialog); approve a separate hardened user unit for the browser host that admits user, PID and network namespaces, while `orceld@.service` keeps `RestrictNamespaces=yes`.
- Security impact: genuine kernel enforcement of the engine's routes; `orceld`'s own restrictions unchanged.
- Verification: the section 6 activation acceptance with a real engine, including the criterion that another same-user process cannot start the browser-host unit with arguments of its choosing.
- Blocks: LNX-L3-05, browser parity.

**F-8. Wayland input and capture.**
- Why: today the host refuses both on Wayland, because portal routes ask the person (`worker.rs:298-300`). The portal's dialog is an OS dialog, which fits the approvals rule.
- Steps: keep them unavailable, or allow the portal RemoteDesktop/ScreenCast routes where the system portal dialog asks every session, never pre-granted.
- Security impact: portal consent is per session and system-drawn. Refusing keeps the current, smaller surface.
- Verification: HW run with grant and deny on GNOME and KDE.
- Blocks: LNX-L3-03, Wayland rows 10 and 11.

**F-9. A real Linux desktop for hardware evidence, at zero cost.**
- Why: CI cannot answer a polkit agent or dialog. XP-10 has never run (`SECURITY_INTEGRATION.md:92`). WSL is excluded by the founder's rule.
- Steps: provide a machine or a bootable Ubuntu 24.04 USB (free) with GNOME, and a KDE session, for founder-present runs per milestone.
- Security impact: none. Agents never answer a prompt.
- Verification: each run records distribution, kernel, desktop, head commit and outcome on its PR.
- Blocks: LNX-L2-02, -06, L3 HW items, L5.

**F-10. Linux authority (Full User lease and authority service).**
- Why: Full User and the external audit anchor need an authority outside the user session, as SG-000132 on Windows.
- Steps: approve the design (systemd system service, dedicated user, root-owned state), then the founder runs the elevated install through an OS dialog.
- Security impact: moves lease signing out of the user's reach; adds a root-installed component.
- Verification: LNX-L2-01 and -05 acceptance; HW grant and revoke.
- Blocks: L2, LNX-L3-02.

**F-11. aarch64.**
- Why: no aarch64 build or check exists (`README.md:182-185`).
- Steps: defer, or add an arm64 leg only if a free hosted arm64 Ubuntu runner is available to this public repository (ext, UNVERIFIED on the day).
- Security impact: the seccomp table is per architecture (S-25), and an unsupported architecture is refused.
- Verification: the full L1 suite on that leg.
- Blocks: nothing in L1 to L5 if deferred.

**F-12. Dependency admission.**
- Why: a Linux and macOS HTTPS transport, and possibly portal or libei crates, are new dependencies (downloads).
- Steps: approve each crate by name and version after licence and audit review.
- Security impact: new code in `orceld`'s address space.
- Verification: `cargo deny`, `cargo audit`, licence gates (`ci.yml:2344`, `:2378`).
- Blocks: LNX-L1-06, LNX-L3-03 if portals are chosen.

**F-13. Release decisions for L5.**
- Why: publishing, an APT/RPM repository on Pages, and calling Linux supported are owner actions.
- Steps: decide each at L5. Agents never approve the `release` environment.
- Security impact: distribution integrity relies on checksums and attestations.
- Verification: `gh attestation verify` on each asset.
- Blocks: v0.5.0 release.

## 11. CI plan (free GitHub-hosted Ubuntu runners only)

Every job runs on GitHub-hosted runners, which are free for this public repository. There is no self-hosted runner and no paid larger runner.

**Already on Ubuntu today:**
- `Rust / ubuntu-latest` (`ci.yml:25-33`), with Linux steps for S-07 Chrome, B6b, cgroup, clipboard, approvals, the app API and secrets (`ci.yml:142-458`);
- `Native host / ubuntu-latest` (`ci.yml:464-470`);
- `Contained tier`, `Document parser`, `Node`, `Control Room client`, `Orcel Agent` (including the network-namespace leg at `ci.yml:1578-1588`), `Licence gates` on `ubuntu-latest`;
- `Approval helper / ubuntu-latest` (`ci.yml:1098-1100`);
- `Linux packages / ubuntu-24.04` (`ci.yml:1789-2027`);
- `Relay container`, `Web`, `Supply chain audit` and `Governance` on `ubuntu-latest`.

**Added by the milestones, all inside `ci.yml`:**
1. L1: a `linux-install` step set in `Rust / ubuntu-latest` (lingering user manager; `tests/linux_install.rs`, `LNX-EVIDENCE` lines required, as `MAC-PKG-EVIDENCE` on macOS). A `Rust / ubuntu-24.04` leg pins the floor beside `ubuntu-latest`, so image drift shows.
2. L1: the packaged `orcel` CLI checked in `Linux packages` (file list, `orcel install` from the tarball, uninstall).
3. L2: the authority service in a privileged container on `ubuntu-latest` (the runner has passwordless `sudo`; the person's install stays an OS-dialog step).
4. L3: browser category B on `ubuntu-latest` with Chrome stable, the namespace and leak probes, and the app API reachability probe.
5. L3: the 3-second pause source tests under Xvfb (X11) and headless Sway.
6. L4: a Linux build of the Tauri shell on `ubuntu-latest` with WebKitGTK.
7. Each Linux job prints `LINUX-EVIDENCE os=<os-release> kernel=<uname -r> lsm=<lsm list> arch=<uname -m>`, as the contain job already prints the kernel and LSMs (`ci.yml:886-890`).

**Hosted runners can prove:** compile, clippy and tests on x86_64; the real systemd user manager, units and hardening scores; peer credentials and other-user refusal (via `sudo -u nobody`); real Secret Service round trips in a headless gnome-keyring; Landlock and seccomp; cgroup delegation; X11 and headless Sway observation, X11 capture and pointer input against fixtures; fail-closed approvals in debug and release; package build, install, tamper report and uninstall; namespace availability on that image.

**Hosted runners cannot prove:** an approval answered by a person (GTK dialog or polkit agent); GNOME or KDE behaviour (no full desktop session); portal dialogs; a real desktop's AppArmor namespace policy; Fedora under systemd (the Fedora leg is a container without a user manager, `README.md:174`); aarch64; a real client (Claude Code, Codex) on Linux; the polkit-under-socket-unit session question (row 6).

**What needs the real Linux desktop (F-9):** the XP-10 manual check on GNOME and KDE; the STRONG path from the socket-activated unit; Full User grant and revoke; X11 input and capture on real hardware; Wayland refusals (or portal flows, per F-8); clipboard on GNOME; package install through the graphical installer; a real MCP client run; browser launch after F-7. Each run records the distribution, kernel, desktop, head commit and outcome on its PR. Agents never answer Orcel's prompt or a polkit agent, and never pre-grant consent.

## 12. Risks

| Id | Risk | Effect | Mitigation |
|---|---|---|---|
| R-01 | Desktop fragmentation: GNOME, KDE, wlroots; X11 vs Wayland; different polkit agents | A capability works on one desktop only | Per-backend availability with typed reasons; HW runs on GNOME and KDE; refuse where unqualified |
| R-02 | X11 has no isolation between clients of one user (ext): any same-user X client can read input or inject | Same-user code can act on the desktop | Documented as the same-user residual (S-04 b); STRONG still needs the polkit password; recommend Wayland sessions |
| R-03 | Ubuntu's AppArmor restriction on unprivileged user namespaces (`README.md:118-120`) | N1 and PID containment unavailable on some hosts | Refuse the browser launch there (`SG-000115.md:248`); N3 only with F-6/F-7 approval |
| R-04 | `RestrictNamespaces=yes` inherited by `orceld`'s children (finding 2) | Browser confinement impossible under the current unit | A separate browser-host unit (F-7); `orceld`'s unit unchanged |
| R-05 | Same-user model (`SECURITY_INTEGRATION.md:38`, `:57`): a same-user process can reach the 0600 socket, forge a Secret Service envelope, or fake a Wayland display | Equal to the Windows and macOS same-user residuals | Never claim isolation from same-user code; F-3 option (a) for authority-bearing approvals |
| R-06 | Polkit agent missing, or a text agent registered by same-user code | STRONG unavailable, or answered off-screen | `allow_active=auth_self` only; doctor reports the agent; recorded residual (S-04) |
| R-07 | Hosted image drift (`ubuntu-latest` moves) | Unexplained red or green runs | `ubuntu-24.04` leg pinned beside `ubuntu-latest`; evidence lines |
| R-08 | End-of-life floor (Fedora 41, `README.md:177-179`) | Supporting an unpatched OS | F-2 moves the floor |
| R-09 | A locked Secret Service collection with no prompter blocks until the D-Bus timeout (`SECURITY_INTEGRATION.md:57`) | A slow failure instead of a fast one | A bounded call deadline in L1 |
| R-10 | Editing shared Unix code regresses macOS (or Windows) | Platform regression | Every slice runs exact-head macOS and Windows CI; macOS strings and evidence lines pinned |
| R-11 | Founder availability for a Linux desktop (F-9) | L2 to L5 stall | Batch HW checks per milestone; never substitute scripted consent for a person |
| R-12 | glibc and GTK drift in the build image (`README.md:163-168`) | Packages that fail on the floor | The existing glibc floor check; LNX-L5-04 rebuild comparison |

## 13. Exact next implementation tasks, prioritised

None needs an activation. Each edits only `cfg(target_os = "linux")` branches, Linux-only CI steps or tests, and merges one PR at a time:
1. LNX-L1-02: `LINUX_COMMANDS` allowlist, inert while `host_platform()` refuses (tests pin Windows and macOS strings).
2. LNX-L1-01: `LinuxPlatform` and `tests/linux_install.rs`, inert until F-4 (the same pattern as MAC-M1-03 before SG-000136).
3. LNX-L1-03: `orceld` resolution from the verified install on a tarball install.
4. LNX-L1-04: package `orcel` and `orcel-mcp-host`.
5. LNX-L1-07: the crash-recovery journey under the socket unit.
6. LNX-L3-04 (X11 half): the takeover-gate input source from MIT-SCREEN-SAVER, behind the existing Windows-only live-browser gate so that nothing runs yet.

Verification for this packet: `git diff --check` on the branch head; no code, CI or workflow file changed.
