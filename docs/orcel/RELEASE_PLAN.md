# Release plan: Windows Foundation (v0.2.x) to v1.0.0

Status record, not an authority. It releases, signs and publishes nothing, and it grants no permission.
First written 2026-12-02; refreshed 2026-12-04 against `main` at `08f52ac4` (#904). Merge commits were
checked with `git log origin/main`, and open pull requests with `gh pr list` and `gh pr view`, on
2026-12-04. The per-component view stays in `COMPLETION_LEDGER.md`, the five-class view and the restart
checkpoint in `RELEASE_READINESS.md`, and the grain view in `EXECUTION_FRONTIER.md`. Where they disagree
with this file, they are the record and this file is corrected.

**Source of the milestones.** On 2026-12-02 the founder approved the full engineering scope and five
milestones. On 2026-12-03 the founder set their versions (section 1). Both decisions are recorded first in
this file; no other public file holds them. The Master Plan itself is kept in the owner's private
documents, so every requirement below is cited from the public readiness documents that derive from it.
Where a requirement has no public source, the row says so.

**Rules for this file.**

- **Scope is frozen per release.** A capability is in a release only if it is a row of that release's
  list below. Adding, removing or moving a row needs a founder decision, recorded here with its date.
  Engineering may finish rows early; it may not add rows.
- **Evidence or "not verified".** A status needs a merged PR (with its merge commit), a CI run or job, or
  a named test. An open PR is cited as open, never as done. Anything else says "not verified".
- **Statuses:** qualified (merged, exact-head CI, independent review, no open work in scope; a known
  limitation outside the acceptance may be recorded); implemented-not-qualified (merged, but a founder
  run, a real client or a qualification step is missing); incomplete (part of the capability is not
  built or not merged); not-started.
- **Classes:** **blocker** (a known defect that must be fixed, or accepted in writing by the founder,
  before the release); **mandatory incomplete** (in scope and not done); **nonblocking** (in scope, done
  enough to release, with a recorded remainder); **future** (a later release).
- **No attack walk-throughs.** This repository is public. Defects are named by effect and by the PR or
  prep file that holds the engineering detail.

## 1. Versions (founder decision 2026-12-03)

| Milestone | Version | Notes |
|---|---|---|
| Windows Foundation | `v0.2.x` (first tag `v0.2.0`) | Matches the workspace version `0.2.0` (`Cargo.toml:28`); never tagged or published |
| Qualified Windows Browser | `v0.3.0` | The milestone first named "Browser and Advanced Computer Use" (section 3) |
| macOS | `v0.4.0` | M2 to M5 |
| Linux | `v0.5.0` | |
| Complete | `v1.0.0` | The complete Master Plan |

**Never overwrite `v0.1.0`.** Tag `v0.1.0` is published as "Orcel legacy archive - v0.1.0 (original
Cotra build)" from `5feff3f1` (2026-10-01); it is the only tag and the only release (`git ls-remote --tags
origin`, `gh release list`, checked 2026-12-02). `README.md` already tells users that it is the Cotra-era
archive. The release workflow builds only from a `v*` tag and refuses a tag that differs from the
workspace version (`.github/workflows/release.yml`, the version check in each build job), so a `v0.2.0`
tag matches today.

**Engineering left from this decision (automatable):** the website (`apps/web/package.json`) and the Tauri
Control Room (`apps/orcel-control-room/src-tauri/tauri.conf.json`) still say `0.1.0`; bring them to `0.2.0`
in the release PR. Whether anything reads them at install time is not verified.

## 2. Windows Foundation [v0.2.x]: acceptance matrix

Windows 11 x64 only. CI evidence on `main`: run 47291271681 at `091cfa85` (#885) succeeded. At `08f52ac4` (#904)
the Review gate run 47304978749 succeeded; the CI push run 47304506391 was still queued at this commit (not
verified). Run 46764355996 at
`91203a1a` passed `Release qualification / windows-latest`, `Authority service artifact / windows-latest`
and `Authority install E2E / windows-latest`.

| # | Capability | Requirement and source | Status | Evidence | Remaining work | Class |
|---|---|---|---|---|---|---|
| W-1 | Native computer use | Desktop observation and input through orceld under a lease, every action approved (`COMPLETION_LEDGER.md`, rows "Desktop observation" and "Desktop input") | incomplete | SG-000128 slices 1, 1b, 2, 3a (#520 to #523); desktop input through the Full Control dispatcher in a service-made job (#823, #826 to #828). **Open, approved by independent fresh-context review (record posted on the PR / in the private ledger):** #903 (`f250127c`) makes `uia.input/execute` act as a UI Automation pattern on the approved element, on the installed-service route only; #888 (`6697eb53`) adds the 3 s hold (W-9) | Merge #903 and #888 (D-7, D-8). Founder decision on the no-service click route (FA-9) and on the 3 s hold for semantic actions (FA-10). SG-000128 slice 3b on a disposable machine (FA-7). Founder runs through the installed service (FA-3) | mandatory incomplete |
| W-2 | SG132 authority service | The Windows service holds the key, epoch, revocation and audit anchors out of the user's reach; enrollment, grants, Full Access leases (`COMPLETION_LEDGER.md`, "Orcel authority Windows service"; `prep/SG132_INSTALL_RUNBOOK.md`) | implemented-not-qualified | #808, #809, #816, #823 to #828, #831 to #833, #844; #897 (`45910ed6`): a key or store refused as not private voids every lease; #904 (`08f52ac4`): standing approvals bound to real folders. Install E2E on a disposable runner: runs 44318446161 and 46764355996 | The founder's elevated install (FA-1), Windows Hello enrollment against a real TPM, first grant and revoke (FA-2), and the UNVERIFIED (founder run) rows of slices 3 to 10 (FA-3). Retiring the older user-readable `authority.key` store after the first real grant | mandatory incomplete |
| W-3 | Scoped user permissions | Workspace roots; leases bound to scope, time and client; `fc_*` tools covered only inside a lease's roots; standing approvals only with the indicator (`COMPLETION_LEDGER.md`, "Full Control dispatcher"; `prep/SG132_SLICE10.md`) | implemented-not-qualified | fc tool surface #829, #831 to #833. **Git restored** in operation classes by #885 (`091cfa85`), under the founder decision of 2026-12-02: a files-only lease covers Git reads; every Git change asks on the Windows dialog; a standing approval never covers Git; merge and destructive classes are not offered until Git runs OS-confined. Standing approvals #844, refused with `INDICATOR_UNAVAILABLE` until WP1-12; #904 holds covered runs to the service's recorded folders and ends covered jobs on revoke and expiry | The indicator WP1-12 is not started (its visual design belongs to the Design session). Founder decisions FA-11 (`run` under a file-writing lease) and FA-12 (indicator loss and covered jobs). The `fc_*` tools, including `fc_git_*`, through a real MCP client with a granted lease (FA-3). Close the stale #847 (FA-13) | mandatory incomplete |
| W-4 | Reliable remote sessions | Remote callers (relay and ChatGPT tunnel) only under a finite STRONG remote-session lease, isolated per session (`COMPLETION_LEDGER.md`, "Multi-client isolation"; `README.md`, ChatGPT tunnel section) | implemented-not-qualified | Remote leases and origin stamping #667, #684; MC-01 #723 to #732 with three real orcelds on three OSes; tunnel setup refuses changes to a running tunnel #860. **D-5 fixed:** #889 (`419fef44`) serializes every create, renewal, revoke and pin of the remote-session lease store under one lock | MC suite for concurrent approval-ledger appends, which needs a person (`COMPLETION_LEDGER.md`, "Multi-client isolation"). Residual: the store has an unkeyed checksum and lives outside the authority service (`prep/OB09_REMOTE_BROWSER_FULL.md`, section "Not done") | mandatory incomplete |
| W-5 | Supported real browser interaction | A real installed Edge or Chrome driven under approval, with the Session Broker, Shadow and Visible modes and receipts (`COMPLETION_LEDGER.md`, "Browser interaction" and "Orcel Browser") | implemented-not-qualified | SG-000108 closed; SG-000122 forms #755 to #769, closeout #770; Edge 157 #771; Chromium 157 #819 and 158 #863; SG-000135 #800 to #843 under scripted consent; the founder's PC drove the form journey on Edge 157. Job snapshot fix #879 (`61d11f35`, D-9). **Network enforcement:** founder decision 2026-12-03 makes the Windows Filtering Platform (WFP) the preferred OS-level enforcement; #899 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger), `48f9e5e1`) is a test-only prototype with CI evidence; #887 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) records that stock engines do not run in a no-capability AppContainer | **D-1** (blocker, cause unknown). WFP: merge #899, then a real-engine run under the filters is a gate before any claim (automatable on the elevated CI runner); the production filters need the elevated installer (a later founder install). WFP enforces the engine's own sockets; it is not containment of a compromised engine. Live browser tools exist only in `live-browser-dev` builds; the release-build live browser (F4 slice 7) needs a founder decision (FA-15). Founder browser runs (FA-6). Navigation timeouts #438 and #584 (D-6) | blocker |
| W-6 | Verified ChatGPT tunnel | ChatGPT through the OpenAI Secure MCP Tunnel reaches the 26-tool core profile under a tunnel lease (`README.md`, ChatGPT tunnel section) | implemented-not-qualified | Tunnel setup, launch pin and supervisor #860; `fix395_tunnel_remote` tests; a repository fixture stands in for the tunnel client in CI | No real ChatGPT run: it needs the owner's OpenAI account and tunnel credentials (FA-5). The `browser_full` tunnel profile is development builds only and also unverified (`prep/OB09_REMOTE_BROWSER_FULL.md`) | mandatory incomplete |
| W-7 | Secure credential handling | Secrets in per-OS protected storage; the tunnel key never printed or logged; Orcel never fills, reads or types a password; credential-like content hidden in prompts (`EXECUTION_FRONTIER.md`, XP-19; `README.md`; `COMPLETION_LEDGER.md`) | implemented-not-qualified | XP-19 #379, #413; credential warning #691; OB-07b #820 to #822; #897 voids leases when the key store is not private | OB-07b's sign-in procedure as a founder run (FA-6). Residuals: the remote-session store's unkeyed checksum (W-4); the older `authority.key` store (W-2) | mandatory incomplete |
| W-8 | Human takeover | A person can stop, take over and get authority back at any time (`COMPLETION_LEDGER.md`, "Stop, pause, resume, human takeover") | incomplete | Stop desktop control and `revoke all` #702, #710; grant and revoke race #701; `task.stop` #640; lease jobs end on revoke, Stop, lock and sign-out #823, #826; browser takeover OB-06 #817; revokes never refused because the audit chain is busy (#890, `625cea55`) | Pause and resume are not built. Stop through the installed service ending an in-flight worker is unverified (FA-3). The desktop 3 s rule (W-9) | mandatory incomplete |
| W-9 | Manual input pauses conflicting agent input for at least 3 s (founder rule) | "Human input on an agent-owned page pauses that resource, waits 3000 ms after the last human event" (`.specgrain/specs/SG-000135.json`; `prep/SG-000135_ORCEL_BROWSER.md`) | incomplete | **Browser, enforced on `main`:** `QUIET_MS = 3_000` (`crates/orcel-browser-session/src/machine.rs`); orceld's takeover gate holds every page of the session and each input restarts the period (`crates/orceld/src/takeover_gate.rs`, tests `ob06_every_input_restarts_the_quiet_period` and `after_the_quiet_the_page_must_be_observed_before_a_write`). **Desktop:** #888 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger), `6697eb53`) holds raw input and window actions for 3000 ms after the person's last input on Windows, and raises the macOS and Linux native host from 250 ms to 3000 ms; a test in each host pins the value to `machine.rs` | Merge #888. A real human-input run on the desktop and the browser's G run (FA-4); no test uses real human input yet. Whether the hold also applies to semantic actions (#903's hook) is a founder decision (FA-10). Shadow sessions have no input source by design | mandatory incomplete |
| W-10 | Audit and execution evidence | A hash-chained audit record before every dispatch, service anchors, evidence receipts per browser action (`COMPLETION_LEDGER.md`, "Hash-chained audit") | implemented-not-qualified | WP1-03 #813; receipts #818; #853, #857, #874, #878; fair writers #880 (`f8d35e46`); #890 (`625cea55`): a moving deadline while the line of writers moves, and records that take authority away are never refused; `orceld audit-verify`. **Open, approved by independent fresh-context review (record posted on the PR / in the private ledger):** #886 (`c8153f01`) bounds opens, renames and deletes that wait on an oplock (D-2); #891 (caller start generation as a decimal string); #896 (`audit-verify` reports `DISPATCHED_UNRECORDED` lines) | **D-2** until #886 merges; after #886 the plain `audit.jsonl` writes and readers stay unbounded (recorded residual). Anchors need the installed service (FA-1). OB-05 has had no live browser run (FA-6) | blocker |
| W-11 | Crash recovery | Interrupted work is journaled, reconciled and never re-dispatched (`COMPLETION_LEDGER.md`, "Crash recovery") | qualified | SG-000120 #456 to #464; #639; #720; #630 (orceld killed during an Agent run) | None in scope. Known limitation outside the acceptance: no CI run shows the app a real interrupted report | nonblocking |
| W-12 | Install and uninstall | Verified install, update, rollback and uninstall of Orcel and of the authority service (`COMPLETION_LEDGER.md`, installer rows) | implemented-not-qualified | Release qualification on Windows CI (run 46764355996); #654, #659, #661, #665; authority install E2E (W-2) | A founder-present install, upgrade and uninstall on a disposable machine (FA-7). The filesystem race residuals must be decided again before any release build, and signing (FA-15) | mandatory incomplete |
| W-13 | A published, verifiable release | A `v0.2.0` tag, a draft built by `release.yml`, approved in the `release` environment, then published (`COMPLETION_LEDGER.md`, release workflow row) | not-started | The workflow exists and is separated (#673); version decided 2026-12-03 (section 1); the review gate runs on a trusted `workflow_run` since #898 (`bd34135d`) | Every row above; the `0.1.0` strings in section 1; the review-gate App (FA-8); the founder's approval in the `release` environment and the publish (FA-16) | mandatory incomplete |

**Counts (13 rows).** By status: qualified 1, implemented-not-qualified 8, incomplete 3, not-started 1.
By class: **blocker 2** (W-5 through D-1, W-10 through D-2), **mandatory incomplete 10**, **nonblocking 1**
(W-11), **future 0**.

Changes from the 2026-12-02 version: W-4 is no longer a blocker (D-5 fixed by #889); W-5 is now a blocker,
because D-1 was already classed as one and sits in W-5 (the earlier version left that inconsistent).

**Out of this release (class future)**, recorded so they are not mistaken for gaps:

| Item | Why | Release |
|---|---|---|
| Git merge and destructive classes | Not offered until Git runs OS-confined (`EXECUTION_FRONTIER.md`, founder items) | v1.0.0 |
| SG-000096 Full User shell (T04, T05) | Blocked (`EXECUTION_FRONTIER.md`) | v1.0.0 |
| A planner model | No model has qualified (`RELEASE_READINESS.md`) | v1.0.0 |
| Engine selection and reporting (#884, #894, both open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) | WPB-01a and WPB-01b belong to the Browser milestone | v0.3.0 |
| macOS and Linux | Later milestones | v0.4.0, v0.5.0 |
| The Tauri Control Room's distribution | Needs the WebView2 SDK licence text first (`COMPLETION_LEDGER.md`); whether it ships in Windows Foundation is not decided | not decided |

## 3. Later releases: scope lists

### Qualified Windows Browser [v0.3.0]

The founder named this milestone "qualified Windows Browser" on 2026-12-03. The rows below are the scope
recorded on 2026-12-02 for "Browser and Advanced Computer Use"; whether the "advanced computer use" row
stays in this milestone is **not determined**.

| Scope item | Source | Already done | Left |
|---|---|---|---|
| Four engines under one Session Broker and one authorization system | Founder directive of 2026-11-17 (`.specgrain/specs/SG-000135.json`; `prep/SG-000135_ORCEL_BROWSER.md`). The engine map in #882 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) reads it as the BrowserOS chassis plus four engines; the founder is to confirm that reading | Chromium-family engines through the worker (A10 #771, #819, #863); W2-03 Stagehand outline, inert (#797) | Confirmation of the grouping. Obscura not vendored (WPB-02); agent-browser parity (WPB-03); OB-10 BrowserOS packaging not started (`CAPABILITY_SOURCE_DISPOSITION.md` in #902, B.2) |
| Adaptive routing | WPB-01 and WPB-04 (`prep/UNIFIED_INTEGRATION_SPEC.md`) | Open, approved by independent fresh-context review (record posted on the PR / in the private ledger): #884 (WPB-01a, choose and report a qualified engine), #894 (WPB-01b, the engine on the audit chain) | Merge #884 and #894; WPB-01c and WPB-04 |
| Network enforcement | Founder decision 2026-12-03: WFP preferred; separate Windows account not the default | #899 prototype and #887 measurements (both open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) | Real-engine run under the filters (gate); Orcel-owned engine directory; persistent filters from the elevated installer; authority check of the policy before each lease |
| Parallel sessions | OB-01 (`prep/SG-000135_ORCEL_BROWSER.md`) | Broker with session map, budgets and emergency stop #803 (scripted consent) | `browser_structured` has no budgets or receipts; founder runs |
| Shadow mode | OB-04 and SH-2 (`.specgrain/specs/SG-000135.json`) | #807, #842 under scripted consent | OB-04's Shadow run with human input (founder) |
| Advanced computer use | `prep/UNIFIED_INTEGRATION_SPEC.md` (executors and indicator); W2-01 and W2-02 | W2-01 HCU semantic refs and W2-02 Agent S planner, inert (#795, #798) | orceld refuses `view: "ref_tree"` until a grain amendment; W2-02 is in no shipped entry point. Further content **not determined** in a public file |

The wider gap list for this milestone is part B.2 and section C.2 of
`prep/CAPABILITY_SOURCE_DISPOSITION.md` (#902, open): most imported browser code (uploads, the dialog log,
the Stagehand outline, WebMCP execution, crawl and map) is merged but refused or unwired; there is no page
PDF and no consented logged-in attach.

### macOS [v0.4.0]: M2 to M5

| Scope item | Source | Already done | Left |
|---|---|---|---|
| M1 core (prerequisite) | `prep/MACOS_M0_READINESS.md` | SG-000136 activated #870; follow-ups to #875 | Real-Mac run (FA-18) |
| M2 authority | `prep/MACOS_M0_READINESS.md`, M2 | #883 (`acc33e67`): the Full User lease in the library, inert; #897 voids leases on a not-private refusal | Activation; approval UX parity; Keychain; permission report; approvals 7 and 8 |
| M3 computer use | `prep/MACOS_M0_READINESS.md`, M3 | XP-06 and XP-11 passed on a real Mac (#425); #888 (open) raises the native host's quiet period to 3 s | Direct-capture consent and XP-07/XP-12 delivery on the Mac; SG-000115 activation |
| M4 Tauri Control Room on macOS | `prep/MACOS_M0_READINESS.md`, M4 | Windows SG-000119 closed #790 | Approval 12 |
| M5 qualification and packaging | `prep/MACOS_M0_READINESS.md`, M5 | Unsigned developer tarball and per-user install in CI | Approvals 2 to 4 (FA-17), 13; hardware evidence for every row |

### Linux [v0.5.0]

| Scope item | Source | Already done | Left |
|---|---|---|---|
| Packages, install, uninstall | `COMPLETION_LEDGER.md`; `RELEASE_READINESS.md` | deb, rpm and tarball install, systemd units, tamper detection and uninstall on CI; glibc 2.39 floor #859 | `orcel install` refuses on Linux; the L0 to L5 plan is #895 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) |
| Approvals on a real desktop (XP-10) | `EXECUTION_FRONTIER.md` | polkit approvals #364 | Real GNOME and KDE sessions with a person |
| Browser launch (SG-000115) | `EXECUTION_FRONTIER.md` | Inert slices A1 to B9b | Activation and residuals |
| Authority service and executors | WPX-01, WPX-03 (`prep/UNIFIED_INTEGRATION_SPEC.md`) | Nothing merged | All |
| A Linux app | `COMPLETION_LEDGER.md` | Not started | Founder decision |

### v1.0.0: the complete Master Plan

The plan is private; its public outline is the release sequence (`implementation-readiness/ROADMAP.md`)
and the F5 to F8 increments, not started (`EXECUTION_FRONTIER.md`). Public items beyond the four releases:
a qualified AI model; multi-device (F6); founder-hosted AI and voice (F7); sandboxes (S track, SG-000124
prepared only); Git merge and destructive classes once Git runs confined; the SG-000096 Full User shell;
signed distribution (founder decision under the zero-cost rule). The rest can only be read from the
private plan: **not determined here**.

## 4. Founder action list (hardware acceptance packet)

One consolidated list. Each item says why it needs the founder, the exact steps, the security impact,
how it is verified and what it blocks, and who can do it: **Founder** (only the owner may), or
**Automatable** (an engineering agent may do it; it is listed so the order is clear).

Agents never install, elevate, answer a UAC, Windows Hello, Touch ID or Orcel prompt, approve a release
deployment, change a repository setting, or publish. No step below turns off UAC, Windows Hello,
SmartScreen, Gatekeeper or any other protection; where a step touches one, it raises it or uses the
system's own per-item flow. No secret appears here: placeholders in `<...>` are the founder's own values.

Runbook steps are cited by section of `prep/SG132_INSTALL_RUNBOOK.md` (the runbook), not by line. The long
Stage and Uninstall command lines are not copied: the runbook's copy is pinned to the installer by
`crates/orcel-authority/tests/install_script.rs`, and a second copy here would not be.

| Id | Action | Who | Blocks |
|---|---|---|---|
| FA-1 | Elevated install of the SG132 authority service | Founder | W-2, W-3, W-10 anchors; the release |
| FA-2 | Windows Hello enrollment, first grant, revoke, browser lease (user-presence runs) | Founder | W-2, W-3, W-8; the release |
| FA-3 | Installed-service and real-client runs (slices 3 to 10, `fc_*` and Git classes) | Founder | W-1, W-3, W-8, W-10 |
| FA-4 | Real human-input 3 s runs (desktop and browser) | Founder | W-9, W-8 |
| FA-5 | Real ChatGPT tunnel qualification | Founder | W-6 |
| FA-6 | Browser founder runs (forms, OB-01, OB-03, OB-04, OB-05, OB-07b, SH-2) | Founder | W-5, W-7, W-10 |
| FA-7 | Disposable-machine runs (SG-000128 slice 3b; install, upgrade, uninstall) | Founder | W-1, W-12 |
| FA-8 | Review Authority GitHub App setup (#901) | Founder | W-13; the provider-independent review gate |
| FA-9 | Decision: the no-service click route (#903) | Founder | W-1 |
| FA-10 | Decision: the 3 s hold for semantic actions (#903 hook) | Founder | W-1, W-9 |
| FA-11 | Decision: `run` under a file-writing lease (#904, slice 10 residual 10) | Founder | W-3 (standing approvals) |
| FA-12 | Decision: whether indicator loss ends covered jobs | Founder | W-3 (standing approvals) |
| FA-13 | Decision: older PRs #785, #342, #328 and the stale #847 | Founder | None in the matrix (repository hygiene) |
| FA-14 | Decision: merge #811 (People First v5 identity) | Founder | The release's visible identity |
| FA-15 | Release decisions: residuals, release-build browser, signing, unfixed blockers | Founder | W-5, W-12, W-13 |
| FA-16 | Tag, approve the `release` deployment, publish | Founder | W-13 |
| FA-17 | macOS approvals 2 to 4 | Founder | macOS [v0.4.0] |
| FA-18 | A real Mac run | Founder | macOS [v0.4.0] |
| EA-1 | Merge the approved PRs, one at a time (section 5) | Automatable | D-2, D-7, D-8 and the rows they name |
| EA-2 | WFP real-engine run on the elevated CI runner | Automatable | W-5 (WFP claim) |
| EA-3 | D-1 diagnostic runs until classified | Automatable | W-5 (D-1) |
| EA-4 | Version strings `0.1.0` to `0.2.0` in the release PR | Automatable | W-13 |

### FA-1. Elevated install of the SG132 authority service

- **Why the founder:** it changes the machine as an administrator; only the owner may elevate and read
  the UAC prompt (runbook, introduction and "The rules this procedure enforces").
- **Prerequisites** (runbook, "Before you start"): User Account Control at "Always notify" (this raises
  protection; enrollment and reset are refused otherwise); your own administrator account; `gh` signed in;
  a second device for reading the commit, the job log and Microsoft's TPM root.
- **Steps** (runbook, "The procedure"). On every UAC prompt: Show more details, check the program location
  and the whole command line against the runbook's table, else No (runbook, "How every elevated step is
  started, and the check on every UAC prompt").
  1. Prove the commit and find its two CI jobs, on the second device (runbook, step 1):
     ```powershell
     gh api repos/TheHalfMoon/Orcel/commits/<commit> --jq '.parents[].sha'
     gh api repos/TheHalfMoon/Orcel/compare/<reviewed-head>...<commit> --jq '.files | length'
     gh api repos/TheHalfMoon/Orcel/branches/main --jq '.commit.sha'
     gh run list --repo TheHalfMoon/Orcel --workflow ci.yml --branch main --event push --commit <commit>
     ```
     `Authority service artifact / windows-latest` and `Authority install E2E / windows-latest` must have
     passed; copy the three `AUTHORITY-ARTIFACT <sha256>  <file>` lines, and check the
     `authority-install-e2e-report` result is `pass`.
  2. Download (runbook, step 2):
     ```powershell
     gh run download <run-id> --repo TheHalfMoon/Orcel --name orcel-authority-windows-x64 --dir <download-folder>
     ```
  3. Verify provenance and hashes (runbook, step 3):
     ```powershell
     foreach ($n in 'orcel-authority.exe', 'orceld.exe', 'orcel.exe') {
       gh attestation verify (Join-Path '<download-folder>' $n) --repo TheHalfMoon/Orcel --signer-workflow TheHalfMoon/Orcel/.github/workflows/ci.yml --source-ref refs/heads/main --source-digest <commit> --deny-self-hosted-runners
       Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path '<download-folder>' $n)
     }
     ```
  4. Stage, elevated: the runbook's **Stage** line (runbook, step 4), with your folder and the three hashes.
     The window must end with `STAGED: exactly the three files, each with its SHA-256`.
  5. Check the staging folder's ACL against the expected output (runbook, step 5).
  6. Preview, not elevated (runbook, step 6):
     ```powershell
     & 'C:\Program Files\OrcelStaging\orcel-authority.exe' install --dry-run --authority-sha256 <authority-sha256> --orceld-sha256 <orceld-sha256> --orcel-sha256 <orcel-sha256>
     ```
  7. Install, elevated (runbook, step 7):
     ```powershell
     Start-Process -Verb RunAs -FilePath 'C:\Program Files\OrcelStaging\orcel-authority.exe' -ArgumentList 'install --authority-sha256 <authority-sha256> --orceld-sha256 <orceld-sha256> --orcel-sha256 <orcel-sha256> --pause'
     ```
  8. Check, not elevated (runbook, step 8):
     ```powershell
     Get-Service OrcelAuthority
     & "$env:ProgramFiles\Orcel\orceld.exe" authority-status
     Get-ChildItem C:\ProgramData\Orcel\authority
     Get-Content C:\ProgramData\Orcel\authority-public\lease-signing-key.json
     Get-WinEvent -LogName Application -MaxEvents 20 | Where-Object ProviderName -eq Orcel
     ```
- **Security impact:** adds a service running as `NT SERVICE\OrcelAuthority` that holds the lease key; the
  install changes exactly the items in the runbook's "What the install changes on the PC" and rolls every
  change back on failure. The binaries are not code-signed, so UAC shows "Unknown publisher"; the path, the
  command line and the staged hashes identify them. Never elevate from an elevated terminal or from
  Explorer's "Run as administrator".
- **Verification:** `Installed.` and `The service OrcelAuthority is running.`; the service Running and
  Automatic; `authority-status` reports `"mode":"service"`; the state folder refuses your account.
- **Blocks:** W-2, W-3, the W-10 anchors, and FA-2, FA-3, FA-6 (Full Access runs); so the release.

### FA-2. Windows Hello enrollment, first grant, revoke and a browser lease

- **Why the founder:** Windows Hello and the Orcel Authority box are the human gate; an agent answering
  them would be manufactured consent.
- **Prerequisites:** FA-1; Windows Hello set up (PIN or fingerprint recommended over face).
- **Steps** (runbook, "After install: enroll, then a first grant (slice 2)"):
  1. Check the pinned TPM root, not elevated: thumbprint `D4FFDB19BA590FFFAA34DB5F4B568706A2978436`,
     SHA-256 `870c7a35ceab3d59979f2c6a524042d404cb71518004350925fb2ced79a999da`; compare both with
     Microsoft's published certificate on the second device. `orcel authority status` must say
     `enrollment available true` and `UAC always notify on secure desktop true`.
  2. Enroll, elevated:
     ```powershell
     Start-Process -Verb RunAs -FilePath 'C:\Program Files\Orcel\orcel.exe' -ArgumentList 'authority enroll --pause'
     ```
     Choose Yes in the Orcel Authority box only if its one-time code and key fingerprint match the window.
  3. First grant, not elevated: `& "$env:ProgramFiles\Orcel\orcel.exe" full-control grant`; lock (Win+L)
     and unlock within 5 minutes; Yes; Windows Hello. Then `orcel full-control status` and
     `orceld authority-status`.
  4. Revoke: `& "$env:ProgramFiles\Orcel\orcel.exe" full-control revoke`; status lists no active lease and
     the epoch is higher.
  5. Browser Full Access for a local session:
     `& "$env:ProgramFiles\Orcel\orcel.exe" browser grant --session <bs-...> --client-ref <cl-...> --origin https://<site>`.
     A remote (`cl-remote-...`) reference must be refused (founder decision 2026-11-23: no remote lease
     coverage).
  6. Event Viewer, Application, source Orcel: events 4102, 4104, 4101.
- **Security impact:** a lease lets an agent act without a per-action prompt inside its scope and time
  (file writes in its folders; Git reads under a files-only lease); every Git change, program run and
  desktop action still asks. Refuse any box whose code you did not just start (runbook, "The one-time code
  is a link, not a secret").
- **Verification:** the outputs above. The first real enrollment is also the first parse of real
  attestation output, so a "cannot be attested" refusal is a finding to report, not to work around.
- **Blocks:** W-2, W-3, W-8 and FA-3; so the release.

### FA-3. Installed-service and real-client runs

- **Why the founder:** each needs the installed service and a person answering prompts.
- **Prerequisites:** FA-1, FA-2; a disposable workspace folder that is a Git repository.
- **Steps:** the "UNVERIFIED (founder run)" rows and sections of `prep/SG132_SLICE3.md` to `prep/SG132_SLICE10.md`
  (handle duplication into a real orceld, Stop ending an in-flight worker, job UI limits on a service-made
  job, a desktop outcome in the service's audit, audit anchors), and the `fc_*` tools through a real MCP
  client with a lease granted to its reference (`prep/SG132_SLICE9.md`, section 6, "Not done; next steps"). For Git (#885): under a
  files-only lease, `fc_git_status`, `fc_git_diff` and `fc_git_log` run without a prompt; `fc_git_stage`,
  `fc_git_commit` and `fc_git_branch_create` each raise the Windows dialog, and denying one leaves the
  repository unchanged. If FA-11 and FA-12 are answered and WP1-12 exists, the standing-approval rows of
  slice 10.
- **Security impact:** a granted lease is live authority on this PC; use the disposable folder and revoke
  at the end.
- **Verification:** each row's expected result in its prep file; `orceld audit-verify` intact with
  anchors.
- **Blocks:** W-1, W-3, W-8, W-10 qualification.

### FA-4. Real human-input 3 s runs

- **Why the founder:** the rule is about a real person's input; no test uses real human input, and
  synthetic input is what the hold is built to tell apart from the person.
- **Prerequisites:** #888 merged (desktop); FA-1 and FA-2 for a desktop lease; a `live-browser-dev` build
  for the browser.
- **Steps:**
  1. Desktop: grant a lease, start an agent desktop input task on a disposable window (for example
     Notepad with a new file), and type or move the mouse while it runs. The agent must hold with
     `user_active` while you act and for 3 s after, then continue only after observing again; an action
     you interrupted mid-way reports `outcome_unknown` and is not repeated.
  2. Browser: OB-06's G run (`prep/OB06_HUMAN_TAKEOVER.md`, section 7): edit a Visible session's page while
     the agent runs; it must wait three quiet seconds, observe again and keep your edits.
- **Security impact:** none beyond the lease; the hold only refuses agent input.
- **Verification:** `user_active` or `HUMAN_TAKEOVER` while you act and for 3 s after, in the tool result
  and in the audit chain.
- **Blocks:** W-9 and W-8 qualification.

### FA-5. Real ChatGPT tunnel qualification

- **Why the founder:** it needs the owner's OpenAI account, tunnel id and runtime key, and the owner's
  STRONG approval at the PC (`docs/canonical/CURRENT.md`; `prep/OB09_REMOTE_BROWSER_FULL.md`).
- **Prerequisites:** an installed Orcel with a workspace; the official OpenAI tunnel client and a tunnel id
  and runtime key, created as OpenAI documents.
- **Steps** (`README.md`, sections "Configure" and "Connect ChatGPT"):
  1. `orcel tunnel setup --client C:\path\to\tunnel-client.exe --tunnel-id tunnel_<id>` (the key is asked
     without echo, or `--key-file <path>`).
  2. `orcel start`.
  3. In ChatGPT, connect to the Secure MCP Tunnel as OpenAI documents.
  4. `orcel tunnel allow` (Windows Hello; at most 15 minutes; `--scopes`, `--workspaces`, `--minutes`,
     `--read-mode` narrow it).
  5. From ChatGPT: list tools (26 core tools expected), run a read, then a report task whose commit you
     approve on the PC, and one you deny.
  6. `orcel tunnel revoke`; a ChatGPT call must then fail with `REMOTE_SESSION_INACTIVE`.
  7. Optional, development builds only: repeat with `--profile browser_full`; every consequential page
     action asks on the PC.
- **Security impact:** the tunnel exposes the core profile to that ChatGPT account for the lease's
  lifetime; the runtime key is stored only in the protected local folder and never printed. Do not paste
  the key into any chat or issue.
- **Verification:** the tool count; the approved file present and verified, the denied one absent; the
  revoke refusing; `orcel doctor` passing. Keep the transcript private.
- **Blocks:** W-6.

### FA-6. Browser founder runs

- **Why the founder:** a person must answer the prompts; the E2E consent is a test-only feature.
- **Prerequisites:** a `live-browser-dev` build on Windows; FA-2 for Full Access runs.
- **Steps:** the founder-present run in `prep/SG-000122.md` (section "Founder-present run"); OB-01 and
  OB-03 with real dialogs; OB-04's Shadow run (`prep/OB04_MODES_PROFILES.md`); OB-05 receipts on a live
  run; OB-07b's sign-in procedure (`prep/OB07B_VAULT_AUTOFILL.md`; Orcel never types the password); SH-2
  (`prep/SH2_MODE_SWITCH.md`).
- **Security impact:** use an Orcel-managed profile, never a personal one; no real purchases or posts.
- **Verification:** each prep file's expected results; receipts verify with
  `orceld audit-verify --receipts`.
- **Blocks:** W-5, W-7, W-10 (OB-05) qualification.

### FA-7. Disposable-machine runs

- **Why the founder:** a STRONG Windows Hello lease on a disposable machine, never the live desktop, and a
  person through install, upgrade and uninstall.
- **Prerequisites:** an isolated Windows VM or spare PC; a release candidate from a manual CI run
  (artifact `orcel-release-candidate-<sha>`).
- **Steps:** SG-000128 slice 3b acting through the scoped read; then `.\orcel.exe install`, `orcel doctor`,
  `orcel update --source <folder> --check`, `orcel update --source <folder>`, `orcel rollback`,
  `orcel uninstall` (`README.md`, sections "Install", "Update" and "Uninstall").
- **Security impact:** the lease drives real input on that machine only.
- **Verification:** slice 3b's acceptance; `orcel doctor` passing after each step; uninstall lists what it
  kept.
- **Blocks:** W-1, W-12.

### FA-8. Review Authority GitHub App setup (#901)

- **Why the founder:** it creates a GitHub App, an environment, a secret and a ruleset change; these are
  repository settings only the owner changes. #898 (`bd34135d`) already replaced the blocked
  `pull_request_target` gate with a trusted `workflow_run` gate; #901 makes the gate's result a check run
  from a dedicated App, so the ruleset no longer depends on who posted a commit status.
- **Steps** (`docs/governance/2026-12-04-review-authority-app.md` on #901's branch):
  1. Register the App with Checks: read and write and Metadata: read, no webhook, installable on this
     account only. Create the `review-authority` environment with the single branch rule `main` and no
     reviewers, before storing any key. Install the App on Orcel only, then store the key and the client id
     in the environment.
  2. Merge #901 (the existing status still satisfies the ruleset); run qualification Q1: the App's check run
     appears on a PR head.
  3. In ruleset 24456712, replace `Alibaba OCR Delegation` with `Orcel review gate` pinned to the App's
     `integration_id` (the PUT body is in the packet); set `REVIEW_GATE_APP_REQUIRED=true`; run
     qualification Q2, the live negative control, from your own admin account.
  4. A follow-up PR (automatable) removes the `pending` job and the commit status step.
- **Security impact:** the App key can only be used from a main-only environment and only writes checks;
  the gate stops depending on any one review provider.
- **Verification:** Q1 and Q2 as the packet describes.
- **Blocks:** the provider-independent review gate; not any capability row. Merging continues on the
  existing status until then.

### FA-9. Decision: the no-service click route (#903)

- **Why the founder:** it decides whether a path without the authority service may act at all.
- **Question:** #903 makes `uia.input/execute` act only when the authority service is installed (a service
  lease, a service-made job, a per-action approval). Without the service, the deprecated in-process route
  still actuates nothing and now refuses before the prompt. Keep it that way (recommended by #903), or
  build a no-service route?
- **Security impact:** keeping it means no desktop click without the service; building one adds an
  authority path outside the service.
- **Verification:** the answer recorded in `prep/SG132_SLICE7.md` and here.
- **Blocks:** W-1's final shape (not #903's merge).

### FA-10. Decision: the 3 s hold for semantic actions

- **Question:** #888 holds raw input and window actions; #903 adds a marked no-op hook for semantic
  actions (Invoke, Toggle, Select, ExpandCollapse). Should the 3 s hold apply to them too?
- **Security impact:** applying it means a person's input also pauses semantic actions; not applying it
  lets a semantic action land while the person is active.
- **Verification:** the answer recorded in #903's follow-up and in `ORCEL_COMPUTER_HOST_2.md` section 6.1.
- **Blocks:** W-1, W-9.

### FA-11. Decision: `run` under a file-writing lease

- **Question** (#904): may a standing approval cover `run` under a lease that also writes files? Detail:
  `prep/SG132_SLICE10.md`, residual 10.
- **Security impact:** refusing is stricter but leaves standing approvals with nothing to cover today;
  allowing keeps them useful with the residual that file explains.
- **Verification:** the answer recorded in `prep/SG132_SLICE10.md`.
- **Blocks:** standing approvals in W-3 (inert until WP1-12 either way).

### FA-12. Decision: whether indicator loss ends covered jobs

- **Question:** today a lost indicator heartbeat refuses new covered dispatches and `DispatchActive`
  rechecks it, while `sweep_jobs` ends a covered job only when its standing approval ends (#904). Should a
  lost indicator also end jobs already running under a standing approval?
- **Security impact:** ending them makes the indicator a live condition of covered work; not ending them
  lets running work finish unseen.
- **Verification:** the answer recorded in `prep/SG132_SLICE10.md`; WP1-12 implements it.
- **Blocks:** standing approvals in W-3.

### FA-13. Decision: older PRs #785, #342, #328 and the stale #847

- **Question:** #785 (unified platform plan, 2026-11-16), #342 (website release wording, 2026-10-17) and
  #328 (Hala research, 2026-10-13) are open and far behind `main`. #847 is superseded: #885 carries its Git
  item and #904 salvaged the rest. Close, refresh or keep each?
- **Security impact:** none.
- **Verification:** each PR's state.
- **Blocks:** nothing in the matrix.

### FA-14. Decision: merge #811 (People First v5 identity)

- **Why the founder:** the identity was approved on 2026-11-18, but #811 is still open, and
  `RELEASE_READINESS.md` records that integration waits on it and on the Design System package.
- **Question:** merge #811 before the Windows Foundation release, or ship without it?
- **Security impact:** none.
- **Verification:** #811 merged, or the decision recorded in `RELEASE_READINESS.md`.
- **Blocks:** the release's visible identity.

### FA-15. Release decisions

- **Why the founder:** each accepts a risk or changes what ships (`RELEASE_READINESS.md`, section 4).
- **Items:** (a) the filesystem race residuals, accepted for development builds only and to be decided again
  before any release build; (b) F4 slice 7, the live browser in release builds
  (`prep/F4_SLICE7_RELEASE_BROWSER.md`); without it W-5 cannot ship in a release build; (c) signing: ship
  unsigned with checksums and attestations as `README.md` describes, or not; (d) a blocker not fixed in
  time (D-1, D-2): fix or accept in writing.
- **Security impact:** each is a stated residual; accepting one is recorded with its date.
- **Verification:** the decision recorded in `RELEASE_READINESS.md` section 4.
- **Blocks:** W-5, W-12, W-13.

### FA-16. Tag, approve the `release` deployment and publish

- **Why the founder:** the `publish` job runs only in the `release` environment, whose only reviewer is
  the founder. Agents never approve it.
- **Prerequisites:** every Windows Foundation row qualified or accepted in writing; the release PR merged.
- **Steps:**
  1. Tag the reviewed `main` commit with the founder's SSH signing key (the key that signs commits;
     `gpg.format ssh`) and push the tag; the push starts the build:
     `git tag -s v0.2.0 -m "Orcel 0.2.0" <commit>` and `git push origin v0.2.0`. Never retag or delete
     `v0.1.0`.
  2. In the Release run, open "Review deployments" for `release`, read the asset list, and approve, within
     30 days of the build (artifacts expire).
  3. Read the draft the job creates, then publish it.
- **Security impact:** the attestation proves where an asset was built, not that the build was clean.
  Optional hardening: immutable releases and a tag ruleset limiting who may push `v*` tags.
- **Verification:** `git tag -v v0.2.0`; `gh release view v0.2.0`;
  `gh attestation verify <asset> --repo TheHalfMoon/Orcel` for each asset; the checksums match.
- **Blocks:** W-13.

### FA-17. macOS approvals 2 to 4 (macOS [v0.4.0])

- **Decisions** (`prep/MACOS_M0_READINESS.md`, section 8, "Founder approvals needed"): (2) macOS 15.0 on Apple Silicon as the floor;
  (3) the zero-cost distribution model (no Apple Developer membership, source builds, an owned Homebrew
  tap, an ad-hoc-signed development tarball, never called notarized); (4) replace the quarantine-clearing
  instruction in `distribution/macos/README.md` with the source-build path and the system's per-item
  "Open Anyway" flow.
- **Security impact:** (4) removes an instruction that bypasses Gatekeeper's download check; (3) means
  privacy grants are lost on every rebuild.
- **Verification:** answers recorded under "Founder approvals needed" in `MACOS_M0_READINESS.md`; (4) as a docs PR.
- **Blocks:** the macOS release only.

### FA-18. A real Mac run (macOS [v0.4.0])

- **Why the founder:** Touch ID, privacy grants and Gatekeeper need a person on the Mac.
- **Steps:** build from the reviewed commit on the Mac with `MACOSX_DEPLOYMENT_TARGET=15.0` and the
  commands in `distribution/macos/package-dev.sh`; install with `orcel install --source <folder>`; a local
  MCP client through `orcel mcp stdio`; one report approved and one cancelled with Touch ID;
  `orcel emergency-revoke` approved and cancelled once; restart and check the socket; `orcel uninstall`
  (`distribution/macos/README.md`).
- **Security impact:** an unsigned, ad-hoc-signed build; grant only what the run needs and revoke it after.
- **Verification:** each UNVERIFIED macOS item in `COMPLETION_LEDGER.md` moves to verified with output.
- **Blocks:** the macOS release only.

### EA-1 to EA-4 (automatable)

- **EA-1. Merge queue.** Merge the approved PRs in section 5 one at a time: `main` requires an up-to-date
  branch, so update the next PR only after each merge, and an independent review on each final head stays
  mandatory. Verification: the merge commit on `main` and green CI on it.
- **EA-2. WFP real-engine run.** After #899 merges, run an installed Chromium-family engine on the runner under the
  prototype's filters on the elevated CI runner; report which sockets were refused and allowed. The claim
  stays "enforces the engine's own sockets"; it is not containment of a compromised engine. Nothing runs
  elevated on a developer PC.
- **EA-3. D-1 diagnostic.** Keep #900's report-only step running on `browser/d1-*` branches until D-1 is
  classified. A null result does not clear D-1.
- **EA-4. Version strings.** `apps/web/package.json` and `tauri.conf.json` from `0.1.0` to `0.2.0`.

## 5. Open pull requests (approved, not merged) and what each closes

"Approved" in this file means approved by independent fresh-context review (record posted on the PR / in the private ledger). GitHub's
`reviewDecision` is empty for these PRs, because the reviews are AI-session records, not GitHub reviews.

Heads as of 2026-12-04. None of these is cited above as done.

| PR | Head | Closes or advances | Matrix |
|---|---|---|---|
| #886 | `c8153f01` | D-2: bounded oplock waits | W-10 (blocker) |
| #888 | `6697eb53` | D-8: desktop 3 s hold | W-9, W-1, W-8 |
| #903 | `f250127c` | D-7: `uia.input/execute` acts, service route only (depends on #888 for the hold) | W-1 |
| #891 | `c770cfc4` | Audit caller start generation as a decimal string | W-10 |
| #896 | `2fb02755` | `audit-verify` reports `DISPATCHED_UNRECORDED` lines | W-10 |
| #892 | `a6b3ab58` | Test hygiene: unique WI-05 temp directories | D-11 |
| #899 | `48f9e5e1` | WFP prototype and CI evidence (test-only) | W-5 |
| #887 | `a49c8b14` | AppContainer measurements; no lifetime is OS-network-confined today | W-5 |
| #900 | `7c33dda0` | D-1 report-only diagnostic | W-5 (D-1) |
| #901 | `776d4033` | Review gate check run from a dedicated App (FA-8) | W-13 |
| #902 | `ebd47e7f` | Capability and source disposition matrix (docs) | all |
| #882 | `147d5c07` | Browser engine map (docs) | v0.3.0 |
| #884 | `0fa0994c` | WPB-01a engine selection | v0.3.0 |
| #894 | `99f6024c` | WPB-01b engine on the audit chain | v0.3.0 |
| #895 | `2071371c` | Linux L0 readiness and L0 to L5 plan (docs) | v0.5.0 |

## 6. Not determined

- Whether the founder confirms the engineering reading of the four engines, and whether "advanced computer
  use" stays in v0.3.0.
- The rest of v1.0.0: the Master Plan is private.
- Whether the Control Room ships in Windows Foundation.
- Whether anything reads the `0.1.0` in the website and Tauri configuration at install time.
- The cause of D-1.

## 7. Known open defects for Windows Foundation

No attack details are recorded here; the linked PRs and prep files hold the engineering detail.

| Id | Defect | Evidence | State | Class |
|---|---|---|---|---|
| D-1 | A confined browser job member once held a UDP endpoint bound to `0.0.0.0` during `a_confined_lifetime_holds_no_network_endpoint_but_loopback` | CI job 142838066628 (run 46702079027); the rerun passed. #879 (`61d11f35`) added holder evidence to the check. #900 (open): 0 sightings in 72 Windows Node jobs since #879, and 0 in 42 diagnostic lifetimes; `os_update_handler.exe`, seen as a job member in some lifetimes, is normal Chrome behaviour and held no endpoint | Cause unknown; unreproduced. A null result does not clear it. WFP (#899) would enforce the engine's own sockets at the OS level once qualified | blocker (classify and fix, or the founder accepts it in writing, FA-15) |
| D-2 | Some audit chain steps could wait without limit (an availability issue, never an unaudited dispatch) | `crates/orcel-audit/src/chain.rs` module docs; #890 (`625cea55`); #886 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger) by independent fresh-context review (record posted on the PR / in the private ledger)) bounds them | Open until #886 merges. Residual after #886: plain `audit.jsonl` writes and readers stay unbounded | blocker |
| D-3 | Audit chain writer accepted a chain file named in another folder or by an 8.3 name | Fixed by #878 (`485db04a`) | Fixed. Residual: reset and move-aside lack the other-folder check | nonblocking |
| D-4 | Audit chain writers in one process could starve into `Busy` under contention | #880 (`f8d35e46`); the remaining failure (1 of 12 Windows Rust jobs after #880) fixed by #890 (`625cea55`) | Fixed. Residual: across processes starvation is unlikely, not impossible | nonblocking |
| D-5 | Remote-session lease store updates were not serialized across orcelds, so a revoke could be lost | #889 (`419fef44`); `prep/OB09_REMOTE_BROWSER_FULL.md` now records it serialized | Fixed. Residual: unkeyed checksum; store outside the authority service | nonblocking |
| D-6 | Browser navigation `read: TimedOut` and download tests whose fixture is never contacted, on CI | #438, #584 (open); `RELEASE_READINESS.md` | Cause not shown | mandatory incomplete |
| D-7 | `uia.input/execute` clicks nothing: neither adapter implements `execute_click` | `crates/orcel-provider-uia/src/lib.rs`, default `execute_click`; #903 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) | Fix approved; service route only; FA-9 open | mandatory incomplete |
| D-8 | Desktop input does not hold the agent for 3 s after a person's input | `apps/orcel-computer-host/native_input_windows.go`; `apps/orcel-native-host/src/input.rs` (`QUIET_MS` 250 ms); #888 (open; approved by independent fresh-context review (record posted on the PR / in the private ledger)) | Fix approved; real-input run FA-4; FA-10 open | mandatory incomplete |
| D-9 | A browser job snapshot was refused falsely while a member was exiting | CI job 142527107061; #879 (`61d11f35`) | Fixed (it failed closed, never open) | nonblocking |
| D-10 | Standing-approval and Git-provider hardening | #849 closed and carried by #885 (`091cfa85`); #847's remaining items salvaged by #904 (`08f52ac4`); #847 still open | Fixed on `main`. Residual: FA-11, FA-12; close #847 (FA-13) | nonblocking |
| D-11 | CI flakes under watch | #292, #508, #512, #516, #524, #558, #583, #649, #653, #700 (`RELEASE_READINESS.md`); #892 (open) | Open | nonblocking |

**Blockers for Windows Foundation:** D-1 (row W-5) and D-2 (row W-10). D-2 closes when #886 merges; D-1
needs a cause, a fix, or the founder's written acceptance.
