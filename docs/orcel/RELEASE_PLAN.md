# Release plan: v0.1.0 to v1.0 (finite acceptance matrix)

Status record, not an authority. It releases, signs and publishes nothing, and it grants no permission.
Written 2026-12-02 against `main` at `91203a1a` (#877); PR states rechecked with `gh pr view` later that
day, after #880 merged as `f8d35e46`. The per-component view stays in
`COMPLETION_LEDGER.md`, the five-class view and the restart checkpoint in `RELEASE_READINESS.md`, and the
grain view in `EXECUTION_FRONTIER.md`. Where they disagree with this file, they are the record and this
file is corrected.

**Source of the milestones.** On 2026-12-02 the founder approved the full engineering scope and five
milestones: v0.1.0 Windows Foundation, v0.2.0 Browser and Advanced Computer Use, v0.3.0 macOS (M2 to M5),
v0.4.0 Linux, and v1.0, the complete Master Plan. That approval is recorded first in this file; no other
public file holds it. The Master Plan itself is kept in the owner's private documents
(`ORCEL_MASTER_PLAN.md:3`), so every requirement below is cited from the public readiness documents that
derive from it, not from the private plan. Where a requirement has no public source, the row says so.

**Rules for this file.**

- **Scope is frozen per release.** A capability is in a release only if it is a row of that release's
  list below. Adding, removing or moving a row needs a founder decision, recorded here with its date.
  Engineering may finish rows early; it may not add rows.
- **Evidence or "not verified".** A status needs a merged PR, a CI run or job, or a named test. Anything
  else says "not verified".
- **Statuses:** qualified (merged, exact-head CI, independent review, no open work in scope; a known
  limitation outside the acceptance may be recorded, and then the row is classed nonblocking);
  implemented-not-qualified (merged, but a founder run, a real client or a qualification step is
  missing); incomplete (part of the capability is not built); not-started.
- **Classifications:** release-blocking defect (a known defect that must be fixed, or accepted in writing
  by the founder, before the release); mandatory incomplete (in scope and not done); nonblocking (in
  scope, done enough to release, with a recorded remainder); future (a later release).

## 1. Versions: reconciling the milestones with what is published

| Fact | Evidence |
|---|---|
| Tag `v0.1.0` exists and is published as a GitHub release, "Orcel legacy archive - v0.1.0 (original Cotra build)", from `5feff3f1`, published 2026-10-01. It is the only tag and the only release (no drafts) | `git ls-remote --tags origin`; `gh release list`; `gh api repos/TheHalfMoon/Orcel/releases` (all checked 2026-12-02) |
| The README already tells users that `v0.1.0` is the Cotra-era archive, not the current installer | `README.md:113` |
| The workspace version is `0.2.0`, and so are the root, `orcel-mcp`, `orcel-relay`, `orcel-browser-worker` and `orcel-control-room` packages (set by SG-000072 A1, `094435ca`, 2026-10-04) | `Cargo.toml:28`; `package.json:3` and the four app `package.json` files |
| The website (`apps/web/package.json`) and the Tauri Control Room (`apps/orcel-control-room/src-tauri/tauri.conf.json:3`) say `0.1.0` | those files |
| The release workflow builds only from a `v*` tag and refuses a tag that differs from the workspace version | `.github/workflows/release.yml:19-22`, `:45-50` (Windows build), `:103-110` (Linux build) |

So the founder's "v0.1.0" cannot be tagged `v0.1.0`: that tag is published, and the rule is never to
overwrite or downgrade a published version. Tagging it would also fail the workflow's version check.

**Proposed mapping (a founder decision, action F-1 in section 4).** Keep the founder's milestone names and
scope; give each the next unused version:

| Milestone (founder label) | Proposed tag | Why |
|---|---|---|
| Windows Foundation (v0.1.0) | `v0.2.0` | Matches `Cargo.toml:28` today; never tagged or published |
| Browser and Advanced Computer Use (v0.2.0) | `v0.3.0` | Next minor |
| macOS (v0.3.0) | `v0.4.0` | Next minor |
| Linux (v0.4.0) | `v0.5.0` | Next minor |
| v1.0 | `v1.0.0` | Unchanged |

The alternative, tagging Windows Foundation `v0.1.1`, would lower the declared workspace version from
0.2.0 to 0.1.1 and put the new product on the Cotra archive's line; it is not recommended. Either way,
the website and Control Room versions above should be brought to the chosen version in the release PR
(not verified whether anything reads them at install time). In the rest of this file releases are named
by milestone, with the founder's label in brackets.

## 2. Windows Foundation [v0.1.0]: acceptance matrix

Windows 11 x64 only. CI evidence on current `main`: run 46764355996 at `91203a1a` passed
`Release qualification / windows-latest`, `Authority service artifact / windows-latest`,
`Authority install E2E / windows-latest` and `Governance` (checked 2026-12-02; the run was still in
progress for other jobs).

| # | Capability | Requirement and source | Status | Evidence | Remaining work | Class |
|---|---|---|---|---|---|---|
| W-1 | Native computer use | Desktop observation and input through orceld under a lease, every action approved (`COMPLETION_LEDGER.md:51-52`) | incomplete | SG-000128 slices 1, 1b, 2, 3a (#520, #522, #523, #521); BM-02 Tier A and Tier C C2b on CI (`RELEASE_READINESS.md:23`, `:38`); desktop input through the Full Control dispatcher #823, #826, #827, #828 (`COMPLETION_LEDGER.md:52`) | Neither adapter implements `execute_click`, so `uia.input/execute` clicks nothing (`COMPLETION_LEDGER.md:52`); SG-000128 slice 3b acting on a disposable machine (`RELEASE_READINESS.md:129`); founder-present run; the installed-service rows (founder) | mandatory incomplete |
| W-2 | SG132 authority service | The Windows service holds the key, epoch, revocation and audit anchors out of the user's reach; enrollment, grants, Full Access leases (`COMPLETION_LEDGER.md:76-78`; runbook `prep/SG132_INSTALL_RUNBOOK.md:9-11`) | implemented-not-qualified | #808, #809, #816, #823 to #828, #831 to #833, #844 (`RELEASE_READINESS.md:91-93`); install E2E on a disposable runner: main run 44318446161 and again run 46764355996 | The founder's elevated install, Windows Hello enrollment against a real TPM, first grant and revoke, and the UNVERIFIED (founder run) rows of slices 3 to 7 (`RELEASE_READINESS.md:130`); retiring the deprecated user-readable `authority.key` store after the first real grant (`COMPLETION_LEDGER.md:52`) | mandatory incomplete |
| W-3 | Scoped user permissions | Workspace roots, leases bound to scope, time and client; `fc_*` tools covered only inside a lease's roots; standing approvals only with the indicator (`COMPLETION_LEDGER.md:78`; `RELEASE_READINESS.md:118`) | implemented-not-qualified | fc tool surface #829, #831, #832, #833; standing approvals #844, refused with `INDICATOR_UNAVAILABLE` until WP1-12 exists; Git off by founder decision #851 (`COMPLETION_LEDGER.md:41`) | The indicator WP1-12 is not started (`RELEASE_READINESS.md:118`); `GLOBALATOMS` on the desktop host's job; the `fc_*` tools through a real MCP client with a granted lease (founder, `RELEASE_READINESS.md:130`); open hardening PRs #847 and #849 (section 6, D-10) | mandatory incomplete |
| W-4 | Reliable remote sessions | Remote callers (relay and ChatGPT tunnel) only under a finite STRONG remote-session lease, isolated per session (`COMPLETION_LEDGER.md:58`; `README.md:154`) | implemented-not-qualified | Remote leases and origin stamping #667, #684; MC-01 #723 to #732 with three real orcelds on three OSes (`COMPLETION_LEDGER.md:58`); tunnel setup refuses changes to a running tunnel #860 (`CHANGELOG.md:7`) | The remote-session lease store's updates are not serialized, so two orcelds can lose an update, including a revoke (`prep/OB09_REMOTE_BROWSER_FULL.md:91`; D-5); concurrent approval-ledger appends need a person (`COMPLETION_LEDGER.md:58`) | release-blocking defect |
| W-5 | Supported real browser interaction | A real installed Edge or Chrome driven under approval, with the Session Broker, Shadow and Visible modes and receipts (`COMPLETION_LEDGER.md:53-54`) | implemented-not-qualified | SG-000108 closed; SG-000122 forms #755 to #769, closeout #770; Edge 157 #771; Chromium 157 #819 and 158 #863 (A10); SG-000135 #800 to #843 under scripted consent (`RELEASE_READINESS.md:95`); the founder's PC passed the full form journey through orceld on Edge 157 (`COMPLETION_LEDGER.md:53`) | Live browser tools exist only in `live-browser-dev` builds; the release-build live browser (F4 slice 7) needs its own founder decision (`RELEASE_READINESS.md:141`); founder runs OB-01, OB-03, OB-04, OB-06, OB-07b and the SG-000122 founder-present run (`RELEASE_READINESS.md:131`); the unexplained navigation timeouts #438 and #584 (D-6) and the UDP endpoint (D-1) | mandatory incomplete |
| W-6 | Verified ChatGPT tunnel | ChatGPT through the OpenAI Secure MCP Tunnel reaches the 26-tool core profile under a tunnel lease (`README.md:146-154`) | implemented-not-qualified | Tunnel setup, launch pin and supervisor #860; `fix395_tunnel_remote` tests (`COMPLETION_LEDGER.md:58`); a repository fixture stands in for the tunnel client in CI | No real ChatGPT run has happened: it needs the owner's OpenAI account and tunnel credentials (`docs/canonical/CURRENT.md:398`); the `browser_full` tunnel profile is development builds only and also UNVERIFIED (`prep/OB09_REMOTE_BROWSER_FULL.md:88`) | mandatory incomplete |
| W-7 | Secure credential handling | Secrets in per-OS protected storage; the tunnel key never printed or logged; Orcel never fills, reads or types a password; credential-like content hidden in prompts (`EXECUTION_FRONTIER.md:40` XP-19; `README.md:147`; `COMPLETION_LEDGER.md:30`, `:54`) | implemented-not-qualified | XP-19 #379, #413; credential warning #691; OB-07b #820, #821, #822 | OB-07b's sign-in procedure as a founder run (`RELEASE_READINESS.md:131`); the remote-session lease store has an unkeyed checksum, so it detects corruption, not a same-user writer (`prep/OB09_REMOTE_BROWSER_FULL.md:90`); the deprecated `authority.key` store (W-2) | mandatory incomplete |
| W-8 | Human takeover | A person can stop, take over and get authority back at any time (`COMPLETION_LEDGER.md:56`) | incomplete | Stop desktop control, `revoke all` #702, #710; grant and revoke race #701; `task.stop` #640; lease jobs end on revoke, Stop, lock and sign-out #823, #826; browser takeover OB-06 #817 | Pause and resume are not built (`COMPLETION_LEDGER.md:56`); Stop through the installed service ending an in-flight worker is UNVERIFIED (founder run); whether the Hello prompt comes to the front on `revoke all` is unchecked; the 3 s rule on the desktop (W-9) | mandatory incomplete |
| W-9 | Manual input pauses conflicting agent input for at least 3 s (founder rule) | "Human input on an agent-owned page pauses that resource, waits 3000 ms after the last human event" (`.specgrain/specs/SG-000135.json:158`; `prep/SG-000135_ORCEL_BROWSER.md:24`) | incomplete | **Browser, enforced:** `QUIET_MS = 3_000` (`crates/orcel-browser-session/src/machine.rs:54`); orceld reads the OS's last input while the session's window is in front (`crates/orceld/src/human_input.rs:12-20`) and holds every page of the session, each input restarting the 3000 ms (`crates/orceld/src/takeover_gate.rs:44-52`). Tests: `a_human_on_the_page_refuses_reads_and_writes_as_human_takeover` (`takeover_gate.rs:792`), `after_the_quiet_the_page_must_be_observed_before_a_write` (`:809`), `ob06_every_input_restarts_the_quiet_period` (`:1576`), held at 2999 ms and released at 3000 ms (`prep/OB06_HUMAN_TAKEOVER.md:124`); B1 `tests/transitions.rs` | **Desktop, not met.** Windows desktop input is cancelled if any human input happened after the approval (`apps/orcel-computer-host/native_input_windows.go:158-167`), and the macOS and Linux native host waits only 250 ms of quiet (`apps/orcel-native-host/src/input.rs:82`). Neither holds the agent for 3 s after a person's input. Browser: no real input in any test (the founder's G run is pending, `prep/OB06_HUMAN_TAKEOVER.md:140`); Shadow sessions have no input source by design | mandatory incomplete |
| W-10 | Audit and execution evidence | A hash-chained audit record before every dispatch, service anchors, evidence receipts per browser action (`COMPLETION_LEDGER.md:79`; `RELEASE_READINESS.md:90`) | implemented-not-qualified | WP1-03 #813; receipts #818; held-anchor fixes #853, #857; one-swap reset #874; follow-ups #878; `orceld audit-verify` | Anchors need the installed service (founder); OB-05 has had no live browser run (`COMPLETION_LEDGER.md:54`); the unbounded oplock wait (D-2); the fair-writer starvation is fixed by #880 (D-4) | release-blocking defect |
| W-11 | Crash recovery | Interrupted work is journaled, reconciled and never re-dispatched (`COMPLETION_LEDGER.md:57`) | qualified | SG-000120 #456 to #464; #639; #720; #630 (orceld killed during an Agent run) | None in scope (`COMPLETION_LEDGER.md:57`). Known limitation, outside the acceptance: no CI run shows the app a real interrupted report | nonblocking |
| W-12 | Install and uninstall | Verified install, update, rollback and uninstall of Orcel and of the authority service (`COMPLETION_LEDGER.md:66`, `:77`) | implemented-not-qualified | Release qualification on Windows CI (`RELEASE_READINESS.md:101`, main CI 40672122647; again in run 46764355996); #654, #659, #661, #665; authority install E2E (W-2) | A founder-present install, upgrade and uninstall journey on a disposable machine (`COMPLETION_LEDGER.md:66`); the filesystem race residuals must be decided again before any release build (`RELEASE_READINESS.md:139`); signing is a founder decision (`RELEASE_READINESS.md:137`) | mandatory incomplete |
| W-13 | A published, verifiable release | A `v*` tag, a draft built by `release.yml`, approved in the `release` environment, then published (`COMPLETION_LEDGER.md:69`; `RELEASE_READINESS.md:144`) | not-started | The workflow exists and is separated (#673, `COMPLETION_LEDGER.md:69`); no Orcel tag or draft exists (section 1) | The version decision (F-1); everything above; the founder's approval in the `release` environment and the publish (F-9) | mandatory incomplete |

**Counts (13 rows).** By status: qualified 1, implemented-not-qualified 8, incomplete 3, not-started 1.
By class: release-blocking defect 2 (W-4, W-10), mandatory incomplete 10, nonblocking 1 (W-11), future 0.

**Out of this release** (recorded so they are not mistaken for gaps): Git, off until it runs confined
(`COMPLETION_LEDGER.md:41`); the SG-000096 Full User shell (T04 and T05 blocked, `EXECUTION_FRONTIER.md:36`);
a planner model (`RELEASE_READINESS.md:174`); macOS and Linux (later releases); the Tauri Control Room's
distribution, which needs the WebView2 SDK licence text first (`COMPLETION_LEDGER.md:64`) — whether the
Control Room ships in Windows Foundation is not decided in any public file.

## 3. Later releases: scope lists

### Browser and Advanced Computer Use [v0.2.0]

| Scope item | Source | Already done | Left |
|---|---|---|---|
| Four engines under one Session Broker and one authorization system | The founder's directive of 2026-11-17 (`.specgrain/specs/SG-000135.json:76`; `prep/SG-000135_ORCEL_BROWSER.md:16-17`). The engine map in PR #882 (open) reads it as the BrowserOS chassis plus four engines: Browser Harness with browser-use, agent-browser, Stagehand and Obscura. That grouping is the engineering reading; the founder is to confirm it (F-12) | Chromium-family engines through the worker (Edge, Chrome, Chromium; A10 qualifications #771, #819, #863); W2-03 Stagehand outline and extract, inert (#797) | The founder's confirmation of the grouping. Obscura is not vendored yet (WPB-02, `prep/UNIFIED_INTEGRATION_SPEC.md:913`); agent-browser parity WPB-03 (`:914`); OB-10 BrowserOS packaging and import not started (`RELEASE_READINESS.md:117`) |
| Adaptive routing | WPB-01 engine abstraction, engine reported per task, fallback never silent; WPB-04 "Obscura preferred where qualified per capability, Chromium otherwise" (`prep/UNIFIED_INTEGRATION_SPEC.md:78-79`, `:912`, `:915`) | Nothing merged | All of WPB-01 and WPB-04 |
| Parallel sessions | OB-01 concurrent sessions with per-task budgets (`prep/SG-000135_ORCEL_BROWSER.md:29`, `:59`) | Broker with a session map, budgets and emergency stop #803 (scripted consent) | `browser_structured` has no budgets or receipts (`COMPLETION_LEDGER.md:54`); founder runs |
| Shadow mode | OB-04 (`.specgrain/specs/SG-000135.json:297`) and SH-2 (`:226`) | #807, #842 under scripted consent | OB-04's Shadow run with human input (founder); a Shadow session cannot sign in (`COMPLETION_LEDGER.md:54`) |
| Advanced computer use | `prep/UNIFIED_INTEGRATION_SPEC.md:904-906` (executors and indicator) and W2-01/W2-02 transplants (`COMPLETION_LEDGER.md:81`) | W2-01 HCU semantic refs and W2-02 Agent S planner, inert (#795, #798) | orceld refuses `view: "ref_tree"` until a grain amendment; W2-02 is in no shipped entry point (`COMPLETION_LEDGER.md:81`). Which further items "advanced" covers is **not determined** in a public file |

### macOS [v0.3.0]: M2 to M5

| Scope item | Source | Already done | Left |
|---|---|---|---|
| M1 core (prerequisite) | `prep/MACOS_M0_READINESS.md:195-208` | SG-000136 activated #870; #834, #835, #839 to #841, #852, #856, #864, #866 to #869, #871 to #873, #875 | Real-Mac run (F-11) |
| M2 authority: Full User lease, approval UX parity, Keychain, permission report | `prep/MACOS_M0_READINESS.md:210-217` | Nothing merged for M2 | All four slices; approval 7 (activation) and 8 (Keychain residual) |
| M3 computer use: native host shipped, semantic actions, delivered capture and input, clipboard, browser | `prep/MACOS_M0_READINESS.md:219-227` | XP-06 and XP-11 passed on a real Mac (#425, `EXECUTION_FRONTIER.md:44`); SG-000115 inert slices (`RELEASE_READINESS.md:41-66`) | Direct-capture consent and XP-07/XP-12 delivery (founder on the Mac); SG-000115 activation (approval 11) |
| M4 Tauri Control Room on macOS | `prep/MACOS_M0_READINESS.md:229-234` | Windows SG-000119 closed #790 | Approval 12 |
| M5 qualification and zero-cost packaging | `prep/MACOS_M0_READINESS.md:236-244` | Unsigned dev tarball and per-user install in CI (`distribution/macos/README.md:81`) | Approvals 2 to 4 (F-10), 13; HW evidence for every matrix row |

### Linux [v0.4.0]

| Scope item | Source | Already done | Left |
|---|---|---|---|
| Packages, install, uninstall | `COMPLETION_LEDGER.md:68`; `RELEASE_READINESS.md:101` | deb, rpm and tarball install, systemd units, tamper detection and uninstall on CI; glibc 2.39 floor #859 | Release assets beyond the existing workflow's Linux packages: not verified |
| Approvals on a real desktop (XP-10) | `EXECUTION_FRONTIER.md:40`, `:47` | polkit approvals #364 | Real GNOME and KDE sessions with a person (`RELEASE_READINESS.md:128`) |
| Browser launch, sink and supervision (SG-000115) | `EXECUTION_FRONTIER.md:38` | Inert slices A1 to B9b | Activation and the residuals (`RELEASE_READINESS.md:143`, `:147`) |
| Authority service and executors | `prep/UNIFIED_INTEGRATION_SPEC.md:904`, `:906` (WPX-01, WPX-03) | Nothing merged | All |
| A Linux app | `COMPLETION_LEDGER.md:65` | Not started | Founder decision 4 |

### v1.0: the complete Master Plan

The plan is private (`ORCEL_MASTER_PLAN.md:3`); its public outline is the release sequence
(`implementation-readiness/ROADMAP.md:35-43`) and the F5 to F8 increments, not started
(`EXECUTION_FRONTIER.md:22`, `:39`). Public scope items beyond the four releases above:

| Scope item | Source | State |
|---|---|---|
| A qualified AI model | `RELEASE_READINESS.md:174` | No model has qualified |
| Multi-device (controller plus two targets, F6) | `MULTI_DEVICE_ARCHITECTURE.md`; `ROADMAP.md:41` | Not started |
| Founder-hosted AI and voice (F7) | `EXECUTION_FRONTIER.md:20` | Not started |
| Sandboxes (S track) | `ROADMAP.md:15`, `:41` | SG-000124 prepared only |
| Git running confined | `COMPLETION_LEDGER.md:41` | Not started |
| SG-000096 Full User shell (T04, T05) | `EXECUTION_FRONTIER.md:36` | Blocked |
| Signed, notarized distribution | `RELEASE_READINESS.md:137`, `:161` | Founder decision (zero-cost rule) |

What else v1.0 contains can only be read from the private plan: **not determined here**.

## 4. Founder action packet

Only actions that need the owner. Agents never install, elevate, answer a UAC, Windows Hello, Touch ID or
Orcel prompt, approve a release deployment, or publish. No step below asks anyone to turn off Gatekeeper,
UAC, Windows Hello, SmartScreen or any other protection; where a step touches one, it raises it or uses
the system's own per-item flow. No secret appears here: placeholders in `<...>` are the founder's own
values.

Commands are copied from the runbooks named in each item and were checked on 2026-12-02 against the code
at `91203a1a`: the CLI verbs (`crates/orcel-lifecycle/src/commands.rs`,
`crates/orcel-lifecycle/src/authority_commands.rs:371`, `:487`, `crates/orceld/src/authority_link.rs:623`,
`crates/orcel-authority/src/win/install.rs:136`), the CI job, step and artifact names
(`.github/workflows/ci.yml:2064`, `:2088`, `:2110`, `:2122`, `:2140`, `:2180`) and the tunnel flags
(`commands.rs:258-270`, `:440`, `:1518-1528`). The long Stage and Uninstall command lines are **not**
copied: the runbook's copy is pinned to the installer and to CI by `crates/orcel-authority/tests/install_script.rs`,
and a second copy here would not be. Take them from `prep/SG132_INSTALL_RUNBOOK.md:79-122`.

| Id | Action | Blocks |
|---|---|---|
| F-1 | Decide the version mapping (section 1) | The whole Windows Foundation release (W-13) |
| F-2 | Elevated install of the SG132 authority service | W-2, W-3, W-10 anchors; the whole Windows Foundation release |
| F-3 | Windows Hello enrollment, first grant, revoke, browser lease | W-2, W-3, W-8; the whole Windows Foundation release |
| F-4 | The installed-service and real-client runs (slices 3 to 9) | W-1, W-3, W-8, W-10 |
| F-5 | The real ChatGPT tunnel run on the founder's account | W-6 (one feature; mandatory, so the release) |
| F-6 | Browser founder runs (forms, OB-01 to OB-07b, SH-2, the 3 s G run) | W-5, W-7, W-9 |
| F-7 | Disposable-machine runs (SG-000128 slice 3b; install, upgrade, uninstall) | W-1, W-12 |
| F-8 | Release decisions: residuals, release-build browser, signing | W-5, W-12, W-13 |
| F-9 | Approve the `release` environment deployment and publish | W-13 (the release itself) |
| F-10 | macOS approvals 2 to 4 | The macOS release |
| F-11 | A real Mac run | The macOS release |
| F-12 | Other decisions the docs name | Named per item |

### F-1. Decide the version mapping

- **Why the owner:** version numbers and publication are founder decisions (`RELEASE_READINESS.md:144`).
- **Steps:** choose between section 1's mapping (Windows Foundation = `v0.2.0`, recommended) and the
  alternative. Record the answer in this file's section 1 with the date.
- **Prerequisites:** none.
- **Security:** none; a published version is never overwritten either way.
- **Verification:** the release PR's version equals the chosen tag, and `release.yml`'s version check
  passes on the tag push.

### F-2. Elevated install of the SG132 authority service

- **Why the owner:** it changes the machine as an administrator; only the owner may elevate and read the
  UAC prompt (`prep/SG132_INSTALL_RUNBOOK.md:3-6`).
- **Prerequisites** (`runbook:42-56`): User Account Control at "Always notify" (top position; this raises
  protection, and enrollment and reset are refused otherwise); your own administrator account, not the
  built-in one and not a standard account elevating with another's credentials; `gh` signed in; a second
  device for reading the commit, the job log and Microsoft's TPM root.
- **Steps** (runbook section "The procedure", `runbook:151-289`). On every UAC prompt: Show more details,
  check the program location and the whole command line against the runbook's table, else No
  (`runbook:58-72`).
  1. Prove the commit (second device):
     ```powershell
     gh api repos/TheHalfMoon/Orcel/commits/<commit> --jq '.parents[].sha'
     gh api repos/TheHalfMoon/Orcel/compare/<reviewed-head>...<commit> --jq '.files | length'
     gh api repos/TheHalfMoon/Orcel/branches/main --jq '.commit.sha'
     gh run list --repo TheHalfMoon/Orcel --workflow ci.yml --branch main --event push --commit <commit>
     ```
     In that run, `Authority service artifact / windows-latest` and `Authority install E2E / windows-latest`
     must have passed; copy the three `AUTHORITY-ARTIFACT <sha256>  <file>` lines from step "Record the
     SHA-256 of each file", and check the `authority-install-e2e-report` result is `pass`.
  2. Download (normal shell):
     ```powershell
     gh run download <run-id> --repo TheHalfMoon/Orcel --name orcel-authority-windows-x64 --dir <download-folder>
     ```
  3. Verify provenance and hashes (normal shell):
     ```powershell
     foreach ($n in 'orcel-authority.exe', 'orceld.exe', 'orcel.exe') {
       gh attestation verify (Join-Path '<download-folder>' $n) --repo TheHalfMoon/Orcel --signer-workflow TheHalfMoon/Orcel/.github/workflows/ci.yml --source-ref refs/heads/main --source-digest <commit> --deny-self-hosted-runners
       Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path '<download-folder>' $n)
     }
     ```
  4. Stage, elevated: the runbook's **Stage** `Start-Process` line (`runbook:112`), with your folder and the
     three hashes. The window must end with `STAGED: exactly the three files, each with its SHA-256`.
  5. Check the staging folder's ACL against the expected output (`runbook:221-259`).
  6. Preview, not elevated:
     ```powershell
     & 'C:\Program Files\OrcelStaging\orcel-authority.exe' install --dry-run --authority-sha256 <authority-sha256> --orceld-sha256 <orceld-sha256> --orcel-sha256 <orcel-sha256>
     ```
  7. Install, elevated:
     ```powershell
     Start-Process -Verb RunAs -FilePath 'C:\Program Files\OrcelStaging\orcel-authority.exe' -ArgumentList 'install --authority-sha256 <authority-sha256> --orceld-sha256 <orceld-sha256> --orcel-sha256 <orcel-sha256> --pause'
     ```
  8. Check, not elevated:
     ```powershell
     Get-Service OrcelAuthority
     & "$env:ProgramFiles\Orcel\orceld.exe" authority-status
     Get-ChildItem C:\ProgramData\Orcel\authority
     Get-Content C:\ProgramData\Orcel\authority-public\lease-signing-key.json
     Get-WinEvent -LogName Application -MaxEvents 20 | Where-Object ProviderName -eq Orcel
     ```
- **Security:** the service runs as `NT SERVICE\OrcelAuthority` with three privileges and holds the lease
  key; the install changes exactly the seven items in `runbook:127-149` and rolls every change back on
  failure. The binaries are not code-signed, so UAC shows "Unknown publisher"; the path, the command line
  and the staged hashes are what identify them (`runbook:74-77`). Never elevate from an elevated terminal
  or from Explorer's "Run as administrator".
- **Expected verification:** `Installed.` and `The service OrcelAuthority is running.`; the service
  Running and Automatic; `authority-status` with `"mode":"service"`; the state folder refuses your account
  (access denied).

### F-3. Windows Hello enrollment, first grant, revoke and a browser lease

- **Why the owner:** Windows Hello and the Orcel Authority box are the human gate; an agent answering
  them would be manufactured consent (`RELEASE_READINESS.md:130`).
- **Prerequisites:** F-2 done; Windows Hello set up (PIN or fingerprint recommended over face).
- **Steps** (`runbook:291-331`):
  1. Check the pinned TPM root, not elevated (`runbook:293-309`): the thumbprint must be
     `D4FFDB19BA590FFFAA34DB5F4B568706A2978436` and the SHA-256
     `870c7a35ceab3d59979f2c6a524042d404cb71518004350925fb2ced79a999da`; compare both with Microsoft's
     published certificate on the second device. `orcel authority status` must say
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
     A remote (`cl-remote-...`) reference must be refused.
  6. Event Viewer, Application, source Orcel: 4102, 4104, 4101.
- **Security:** a lease lets an agent act without a per-action prompt inside its scope and time; refuse
  any box whose code you did not just start (`runbook:333-343`). Hello is not an independent gate; the
  box after an observed unlock is.
- **Expected verification:** the steps' outputs above; the first real enrollment is also the first parse
  of real attestation output (`COMPLETION_LEDGER.md:76`), so a "cannot be attested" refusal is a finding
  to report, not to work around.

### F-4. Installed-service and real-client runs

- **Why the owner:** each needs the installed service and a person answering prompts.
- **Prerequisites:** F-2 and F-3.
- **Steps:** the UNVERIFIED (founder run) rows of `prep/SG132_SLICE3.md` to `prep/SG132_SLICE7.md` (handle
  duplication into a real orceld, Stop ending an in-flight worker, job UI limits on a service-made job, a
  desktop outcome in the service's audit, audit anchors) and the `fc_*` tools through a real MCP client
  with a lease granted to its reference (`prep/SG132_SLICE9.md` section 6), each as that file describes.
  Skip the Git steps until scoped Git is restored: Git has been off since #851 and every Git tool refuses
  (`COMPLETION_LEDGER.md:41`).
- **Security:** a granted lease is live authority; use a disposable workspace folder, and revoke at the
  end.
- **Expected verification:** each row's expected result in its prep file; `orceld audit-verify` intact
  with anchors.

### F-5. The real ChatGPT tunnel run on the founder's account

- **Why the owner:** it needs the owner's OpenAI account, tunnel id and runtime key, and the owner's
  STRONG approval at the PC (`docs/canonical/CURRENT.md:398`; `prep/OB09_REMOTE_BROWSER_FULL.md:88`).
- **Prerequisites:** an installed Orcel with a workspace (`README.md:139-147`); the official OpenAI tunnel
  client and a tunnel id and runtime key, created as OpenAI documents (`README.md:108`); for
  `browser_full`, a development build and ChatGPT allowing write tools on the founder's plan.
- **Steps** (`README.md:146-154`):
  1. `orcel tunnel setup --client C:\path\to\tunnel-client.exe --tunnel-id tunnel_<id>` (the key is asked
     without echo, or `--key-file <path>`).
  2. `orcel start`.
  3. In ChatGPT, connect to the Secure MCP Tunnel as OpenAI documents.
  4. `orcel tunnel allow` (Windows Hello; at most 15 minutes; `--scopes`, `--workspaces`, `--minutes`,
     `--read-mode` narrow it).
  5. From ChatGPT: list tools (26 core tools expected), run a read, then a report task whose commit you
     approve on the PC, and one you deny.
  6. `orcel tunnel revoke`, then a ChatGPT call must fail with `REMOTE_SESSION_INACTIVE`.
  7. Optional, development builds only: repeat with `--profile browser_full` (a separate setup; every
     page action asks on the PC).
- **Security:** the tunnel exposes the core profile to the ChatGPT account for the lease's lifetime;
  the runtime key is stored only in the protected local folder and never printed. Do not paste the key
  into any chat or issue.
- **Expected verification:** the tool count, the approved file verified, the denied one absent, the
  revoke refusing; `orcel doctor` passing. Record the transcript privately, as F4 slice 4 was
  (`COMPLETION_LEDGER.md:87`).

### F-6. Browser founder runs, including the 3 s rule

- **Why the owner:** a person must answer the prompts and give the human input; the E2E's consent is a
  test-only feature (`RELEASE_READINESS.md:131`).
- **Prerequisites:** a `live-browser-dev` build on Windows; F-3 for Full Access runs.
- **Steps:** the founder-present run in `prep/SG-000122.md` (section "Founder-present run", line 172);
  OB-01 and OB-03 with real dialogs; OB-04's Shadow run with human input (`prep/OB04_MODES_PROFILES.md`);
  OB-06's G run (`prep/OB06_HUMAN_TAKEOVER.md:140`: edit a Visible session's page while the agent runs;
  the agent must wait three quiet seconds, observe again and keep the edits); OB-07b's sign-in procedure
  (`prep/OB07B_VAULT_AUTOFILL.md:50`; Orcel never types the password); SH-2 (`prep/SH2_MODE_SWITCH.md`).
- **Security:** use an Orcel-managed profile, never a personal one; no real purchases or posts.
- **Expected verification:** `HUMAN_TAKEOVER` refusals while you type and for 3 s after; receipts verify
  with `orceld audit-verify --receipts`.

### F-7. Disposable-machine runs

- **Why the owner:** a STRONG Windows Hello lease on a disposable machine, never the live desktop
  (`RELEASE_READINESS.md:129`), and a person through install, upgrade and uninstall
  (`COMPLETION_LEDGER.md:66`).
- **Prerequisites:** an isolated Windows VM or spare PC (`RELEASE_READINESS.md:162`); a release candidate
  from a manual CI run (artifact `orcel-release-candidate-<sha>`, `.github/workflows/ci.yml:1733`).
- **Steps:** SG-000128 slice 3b, the cdb-s02 plan acting through the scoped read; then `.\orcel.exe install`,
  `orcel doctor`, `orcel update --source <folder> --check`, `orcel update --source <folder>`,
  `orcel rollback`, `orcel uninstall` (`README.md:124-128`, `:215-227`).
- **Security:** the lease drives real input on that machine only.
- **Expected verification:** slice 3b's acceptance; `orcel doctor` passing after each step; uninstall
  listing what it kept.

### F-8. Release decisions

- **Why the owner:** each accepts a risk or changes what ships (`RELEASE_READINESS.md:133-155`).
- **Items:** (a) the filesystem race residuals, accepted for development builds only and to be decided
  again before any release build (`RELEASE_READINESS.md:139`); (b) F4 slice 7, the live browser in
  release builds (`:141`); without it, W-5 cannot ship in a release build; (c) signing: ship unsigned
  with checksums and attestations as `README.md:94` describes, or not (`:137`); (d) the open defects in
  section 6 that are not fixed in time: fix or accept in writing.
- **Security:** each is a stated residual; accepting one is recorded with its date.
- **Verification:** the decision recorded in `RELEASE_READINESS.md` section 4.

### F-9. Approve the `release` environment deployment and publish

- **Why the owner:** the `publish` job runs only in the `release` environment, whose only reviewer is the
  founder (`COMPLETION_LEDGER.md:69`; `.github/workflows/release.yml:146-153`). Agents never approve it.
- **Prerequisites:** F-1, every Windows Foundation row at qualified or accepted, the release PR merged.
- **Steps:**
  1. Tag the reviewed `main` commit and push the tag (whoever the founder names; a tag push starts the
     build): `git tag -s v<version> -m "Orcel <version>" <commit>` and `git push origin v<version>`.
  2. In the Release run, open "Review deployments" for `release`, read the assets the builds listed, and
     approve. Within 30 days of the build: artifacts expire after that (`RELEASE_READINESS.md:144`).
  3. The job creates a draft. Read it, then publish it on GitHub.
- **Security:** the attestation proves where an asset was built, not that the build was clean; the
  approval shows no asset contents (`COMPLETION_LEDGER.md:69`). Optional founder-only hardening named
  there: immutable releases and a tag ruleset limiting who may push `v*` tags.
- **Expected verification:** `gh release view v<version>`; `gh attestation verify <asset> --repo TheHalfMoon/Orcel`
  for each asset; the checksums match.

### F-10. macOS approvals 2 to 4

- **Why the owner:** they set the supported platform and the distribution model
  (`prep/MACOS_M0_READINESS.md:246-251`).
- **Decisions:** (2) macOS 15.0 on Apple Silicon is the supported floor, Intel deferred; (3) the zero-cost
  distribution model: no Apple Developer membership, source builds, an owned Homebrew tap with a
  source-build formula, and an ad-hoc-signed development tarball, never called notarized; (4) replace the
  quarantine-clearing instruction in `distribution/macos/README.md:36-40` with the source-build path and
  the system's own per-item "Open Anyway" flow.
- **Security:** (4) removes an instruction that bypasses Gatekeeper's download check; the per-item flow
  keeps Gatekeeper on. (3) means TCC grants are lost on every rebuild (`MACOS_M0_READINESS.md:186`).
- **Verification:** each answer recorded in `MACOS_M0_READINESS.md` section 8; (4) as a docs PR.
- **Blocks:** the macOS release (M5 packaging and the real-Mac run's Gatekeeper item).

### F-11. A real Mac run

Blocks: the whole macOS release [v0.3.0, proposed tag `v0.4.0`]; nothing in Windows Foundation.

- **Why the owner:** Touch ID, TCC grants and Gatekeeper need a person on the Mac
  (`COMPLETION_LEDGER.md:67`; `prep/MACOS_M0_READINESS.md:252`).
- **Prerequisites:** the MacBook Pro on macOS 15 or later; F-10 answered (for the Gatekeeper item);
  Xcode command line tools, Rust and Node as the repository pins them.
- **Steps:** build from the reviewed commit on the Mac, which is not quarantined
  (`MACOS_M0_READINESS.md:178`). The deployment target is set as CI sets it (`.github/workflows/ci.yml:53`;
  `MACOS_M0_READINESS.md:124`); the build and package commands are from `distribution/macos/package-dev.sh:13-19`:
  ```bash
  export MACOSX_DEPLOYMENT_TARGET=15.0
  cargo build --release --locked -p orceld -p orcel-lifecycle
  cargo build --release --locked --manifest-path apps/orcel-contain/Cargo.toml --bin orcel-contain
  npm ci --ignore-scripts && npm run build --workspace apps/orcel-mcp
  distribution/macos/package-dev.sh target/release apps/orcel-contain/target/release <out-dir>
  ```
  Then unpack, `orcel install --source <folder>`, `orcel workspace add <id> <folder>`, `orcel doctor`
  (`distribution/macos/README.md:60-68`); a local MCP client through `orcel mcp stdio`; one report
  approved and one cancelled with Touch ID; `orcel emergency-revoke` approved and cancelled once
  (MAC-M1-08 HW); restart the Mac and check the socket answers; read the name macOS shows for Orcel in
  Privacy & Security; after F-10 (4), the Gatekeeper item on a downloaded copy through the per-item flow
  only; `orcel uninstall`.
- **Security:** the build is unsigned and ad-hoc signed; grant nothing in Privacy & Security that the run
  does not need, and revoke what was granted at the end.
- **Expected verification:** each UNVERIFIED item in `COMPLETION_LEDGER.md:67` and
  `distribution/macos/README.md:82` moves to verified, with the output recorded.
- **Blocks:** the macOS release.

### F-12. Other decisions the docs name

Blocks: none of these blocks Windows Foundation, except the last two rows (the Control Room, if it ships
in Windows Foundation, and W-3's standing approvals). The rest block the release named in each row.

| Decision | Source | Blocks |
|---|---|---|
| Restart direction for SG-000096 T04 | `COMPLETION_LEDGER.md:55` | v1.0 (shell) |
| SG-000115 activation and residuals | `RELEASE_READINESS.md:143`, `:147` | macOS and Linux browser |
| macOS approvals 5 to 13 (sessions, downloads, M2 activation, Keychain, `sandbox-exec`, SkyLight, SG-000115, M4 leg, M5 release) | `prep/MACOS_M0_READINESS.md:252-260` | macOS release |
| Real GNOME and KDE approval sessions | `RELEASE_READINESS.md:128` | Linux release |
| macOS direct-capture consent | `RELEASE_READINESS.md:127` | macOS release (M3) |
| A planner model | `RELEASE_READINESS.md:145` | v1.0 |
| The WebView2 SDK licence text before distributing the Control Room | `COMPLETION_LEDGER.md:64` | The Control Room in any release |
| Confirm the engineering reading of the four engines (section 3; PR #882) | `.specgrain/specs/SG-000135.json:76` | Browser release |
| Whether standing approvals (WP1-14) are in Windows Foundation; #847 makes them cover nothing until decided | PR #847 | W-3 |

## 5. Not determined

- Whether the founder confirms the engineering reading of the four engines (section 3), and what
  "advanced computer use" adds beyond the cited items: no public file names the latter.
- The rest of v1.0: the Master Plan is private.
- Whether the Control Room ships in Windows Foundation.
- Whether anything reads the `0.1.0` in the website and Tauri configuration at install time.
- CI state of the open PR #879 on its current head `70e98d5c` (main merged in; CI was running when this
  was rechecked). Its earlier head's run 46735535676 had macOS jobs cancelled because no hosted runner
  picked them up, with no step run. #880's run 46764436612 succeeded with no cancelled job, and #880 is
  merged.

## 6. Known open defects for Windows Foundation

No attack details are recorded here; the linked PRs and prep files hold the engineering detail.

| Id | Defect | Evidence | State | Class |
|---|---|---|---|---|
| D-1 | A confined browser job member held a UDP endpoint bound to `0.0.0.0` during `a_confined_lifetime_holds_no_network_endpoint_but_loopback`; which member and why is unexplained | CI job 142838066628 (run 46702079027, Node / windows-latest); PR #879 (head `70e98d5c`, open) adds evidence to the failure message and keeps the check as strict | Cause unknown; not fixed. Whether it is a confinement gap or a test artefact is not verified | release-blocking defect |
| D-2 | Audit chain: opening, linking, renaming or deleting the chain or its lock can wait without limit when another program of the same user holds an opportunistic lock and never releases it | Documented in `crates/orcel-audit/src/chain.rs:53-57`, `crates/orcel-platform/src/swap.rs:17-20` and the runbook (`prep/SG132_INSTALL_RUNBOOK.md:405-408`); #878 item 5 chose docs only | Not fixed (an availability issue that needs a same-user program) | release-blocking defect (fix, or the founder accepts it in writing, F-8) |
| D-3 | Audit chain writer accepted a chain file with a name in another folder or a short 8.3 name | Fixed by #878 (`485db04a`): the writer refuses both | Fixed. Residual: reset and move-aside do not get the other-folder check (#878, "Not verified") | nonblocking |
| D-4 | Audit chain writers in one process could starve into `Busy` under contention, which refuses the dispatch they belong to | `concurrent_records_stay_whole_lines` failed in run 46702079027 (job 142838066876); #880 serves writers in order, merged 2026-12-02 as `f8d35e46` (CI run 46764436612 succeeded); locally 0/30 before, 30/30 after on an idle machine | Fixed. Residual: across processes the order is made unlikely to starve, not guaranteed (#880) | nonblocking |
| D-5 | Remote-session lease store updates are not serialized across orcelds, so a concurrent update can be lost, a revoke included | `prep/OB09_REMOTE_BROWSER_FULL.md:91` | Not fixed (pre-existing, SG-000055) | release-blocking defect |
| D-6 | Browser navigation `read: TimedOut` and download tests whose fixture is never contacted, on CI | #438, #584 (open); `RELEASE_READINESS.md:107`; `COMPLETION_LEDGER.md:107` | Cause not shown | mandatory incomplete |
| D-7 | `uia.input/execute` clicks nothing: neither adapter implements `execute_click` | `COMPLETION_LEDGER.md:52` | Not built | mandatory incomplete |
| D-8 | Desktop input does not hold the agent for 3 s after a person's input (W-9) | `apps/orcel-computer-host/native_input_windows.go:158-167`; `apps/orcel-native-host/src/input.rs:82` | Not built | mandatory incomplete |
| D-9 | A browser job snapshot was refused falsely while a member was exiting | CI job 142527107061; PR #879 retries until the list settles | Fix open; it failed closed, never open | nonblocking |
| D-10 | Standing-approval and Git-provider hardening not merged | PRs #847 and #849 (open since 2026-11-23) | Standing approvals are refused until WP1-12 and Git is off, so neither path runs today | nonblocking |
| D-11 | CI flakes under watch | #292, #508, #512, #516, #524, #558, #583, #649, #653, #700 (`RELEASE_READINESS.md:113`) | Open | nonblocking |

**Release-blocking items for Windows Foundation:** D-1, D-2 and D-5, and through them rows W-4 and
W-10.
