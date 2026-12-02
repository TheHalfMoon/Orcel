# Orcel Browser engine map (release v0.2.0)

Date: 2026-12-02. Base: `main` `91203a1a`. Status: **a map of the existing plan, docs only.** It adds no grain,
code, tool or authority. Program approved by the founder on 2026-12-02.

"Release v0.2.0" is the founder's label for this milestone; the tag proposed for it is `v0.3.0` (PR #881, F-1).

This page recovers the Orcel Browser plan already on file and lists, for each engine, what is on `main` and what
comes next. It does not replace that plan. Sources, in order of authority:

- the founder's directive of 2026-11-17, as quoted in the active grain
  [`.specgrain/specs/SG-000135.json`](../../../../.specgrain/specs/SG-000135.json) and its guide
  [`SG-000135_ORCEL_BROWSER.md`](SG-000135_ORCEL_BROWSER.md);
- the donor inventory [`ORCEL_BROWSER_B0_INVENTORY.md`](ORCEL_BROWSER_B0_INVENTORY.md) and
  [`TRANSPLANT_LEDGER.json`](TRANSPLANT_LEDGER.json);
- track B of [`UNIFIED_INTEGRATION_SPEC.md`](UNIFIED_INTEGRATION_SPEC.md), which encodes founder decision FD-UP-6;
- the founder blueprint `docs/orcel/UNIFIED_PLATFORM_BLUEPRINT_2026-11-16.md` on the PR #785 branch
  (`plan/unified-platform-obscura-full-control-20261116`, head `befe47e7`, still open), cited as `BLUEPRINT`.

## The shape the founder set

- **One broker, one authorization system, four engines on one chassis.** The founder's words: "All five must operate
  through one Orcel Browser Session Broker and one Orcel authorization system", with "BrowserOS+neo as chassis, Browser
  Harness for consented logged-in attach, agent-browser for fast deterministic actions, Stagehand for page
  understanding, Obscura for separate headless workers" (`SG-000135.json:76`; guide `SG-000135_ORCEL_BROWSER.md:16-17`).
  Engines are adapters behind the broker and never a second authority (`SG-000135.json:76`).
- **The four engine groups below are an engineering reading, for the founder to confirm.** Grouping the directive's
  engines as Browser Harness with browser-use, agent-browser, Stagehand and Obscura (browser-use joined to the harness
  because it embeds it) is this map's reading of the directive, not the founder's own wording. PR #881 is being
  updated to match.
- **Obscura first, never Obscura only.** Obscura is preferred where it qualifies, with a Chromium fallback that is
  reported, never silent (FD-UP-6, `UNIFIED_INTEGRATION_SPEC.md:969`; constraint C-08 at `:78-79`;
  `BLUEPRINT:10`, `:96-99`, `:123`).
- **Every engine attaches over a pipe**, never `--remote-debugging-port` (`SG-000135_ORCEL_BROWSER.md:111-116`;
  C-12 at `UNIFIED_INTEGRATION_SPEC.md:130`).
- **Pins** (`ORCEL_BROWSER_B0_INVENTORY.md:24-41`): BrowserOS `bd725831`, browser-harness `bc274a29`, browser-use
  `4b5b1b0a`, agent-browser `b06e2533`, Stagehand `0f9a64c1`, Obscura `0d9a2f76`. Local clones are in
  `D:\Orcel-Browser\donors\` (`:16`).

## The chassis: BrowserOS

| | |
|---|---|
| Role | The real, headed daily-use Chromium browser that agents run on (`SG-000135_ORCEL_BROWSER.md:13`). |
| Donor | browseros-ai/BrowserOS `bd725831` (AGPL-3.0-or-later, as recorded in `docs/orcel/browseros_provenance.json:9`) (Chromium 155 patches, claw-server, claw-app) (`ORCEL_BROWSER_B0_INVENTORY.md:53-87`). |
| State | Not built. OB-10 needs a build volume of about 100 GB (`ORCEL_BROWSER_B0_INVENTORY.md:61`; OB-10 at `SG-000135_ORCEL_BROWSER.md:68` and `SG-000135.json:377-390`). Until then the chassis is an installed, publisher-verified Edge or Chrome whose major version the worker is qualified on: `EngineKind::Edge` majors 155-157 and `EngineKind::Chromium` majors 154-158 (`crates/orcel-browser-host/src/discovery.rs:73-82`). BrowserOS code on main so far: the takeover state machine (`crates/orcel-browser-session`, `docs/orcel/browseros_provenance.json`) and the challenge detector (`apps/orcel-browser-worker/src/challenge.ts`). |
| Next | OB-10 on a Chromium-sized volume; nothing before it. |

## Engine 1: Browser Harness and browser-use

| | |
|---|---|
| Role | Consented, logged-in attach and reusable skills (`SG-000135.json:76`). browser-use 1.0 embeds browser-harness as its engine, so it is transplanted once (`TRANSPLANT_LEDGER.json:252`). |
| Donor | browser-use/browser-harness `bc274a29` (MIT) and browser-use/browser-use `4b5b1b0a` (MIT) (`TRANSPLANT_LEDGER.json:8789-8837`, `:158`). |
| State | Harness: source acquired, nothing copied (`TRANSPLANT_LEDGER.json:8828-8829`). browser-use: the Markdown chunking used by extraction is ported (`apps/orcel-browser-worker/src/extract/chunk.ts`, `docs/orcel/sg000108_browser_donors_provenance.json`, at the older pin `c75e8476`), and the refusal of a browser's own default profile follows its idea, with no code copied (`crates/orcel-browser-host/src/persistent_profile.rs:22-24`). Persistent Orcel-managed profiles exist (OB-04). |
| Next | 1. Consented import into an Orcel-managed profile (part of OB-10, `SG-000135_ORCEL_BROWSER.md:68`). 2. Consented attach in the worker, priority P1 (`TRANSPLANT_LEDGER.json:8818`). 3. Skills, after the attach. |

## Engine 2: agent-browser

| | |
|---|---|
| Role | Fast, deterministic actions with stable element references (`SG-000135.json:76`). |
| Donor | vercel-labs/agent-browser `b06e2533` (Apache-2.0) (`ORCEL_BROWSER_B0_INVENTORY.md:39`). The unified spec names an older pin, `53384771` (`UNIFIED_INTEGRATION_SPEC.md:717`); `b06e2533` is the one recorded in provenance. |
| State | Ported in OB-03: the masked screenshot and the tab binding (`apps/orcel-browser-worker/src/screenshot.ts`, `crates/orceld/src/agent_url.rs`, `docs/orcel/agent_browser_provenance.json`). Its CDP launchers use a debugging port, so they are not copied (`SG-000135_ORCEL_BROWSER.md:112`). |
| Next | WPB-03: parity port of `snapshot`, `element`, `actions`, `interaction`, `diff` and their parity tests into the host and worker, plus a task corpus (`UNIFIED_INTEGRATION_SPEC.md:717`, `:914`). |

## Engine 3: Stagehand

| | |
|---|---|
| Role | Page understanding: observe, act targets and extract (`SG-000135.json:76`). |
| Donor | browserbase/stagehand, transplanted at `82827a21`; re-pinned to `0f9a64c1` with no code change, because every mapped file is byte-identical (`ORCEL_BROWSER_B0_INVENTORY.md:50-51`). |
| State | W2-03, COPY_ADAPT: the accessibility outline, schema-driven extraction and outline targets (`apps/orcel-browser-worker/src/outline/*`, `crates/orcel-browser-host/src/worker_outline.rs`, `docs/orcel/stagehand_provenance.json`). `browser_extract` goes through the broker (#843). Open: the host does not yet redact, digest or issue identities for outline nodes (`W2_03_STAGEHAND_INTEGRATION.md:213`). |
| Next | 1. Host-issued identities and redaction for outline nodes, so an outline target can be acted on. 2. Observe-then-act through the broker. |

## Engine 4: Obscura

| | |
|---|---|
| Role | Separate headless workers (`SG-000135.json:76`); the preferred engine for web intelligence where it qualifies (FD-UP-6). |
| Donor | h4ckf0r0day/obscura `0d9a2f76` (Apache-2.0, with MIT and OFL parts) (`TRANSPLANT_LEDGER.json:49-60`). |
| State | Not on main. The contract names it (`crates/orcel-contracts/src/web.rs:83-88`, "Track B") and the dependency gate reserves `third_party/obscura` (`crates/orceld/tests/dependency_direction.rs:48`), but no code reads that variant and there is no `third_party/` directory. |
| Next | 1. WPB-02: vendored, patched build: pipe CDP, no listener, `serve` and MCP compiled out, egress through the host broker or denied, sensitive features behind the 4.16 gate, built `--locked --offline` with V8 archives checked by SHA-256 (`UNIFIED_INTEGRATION_SPEC.md:716`, `:749-751`, `:913`). 2. WPB-04: a measured corpus trial; Obscura preferred per capability where it qualifies, Chromium otherwise (`:915`). |

## Shared parts

**Session Broker.** On main since OB-01: several orceld-owned sessions, each with its own profile, action budget and
receipts, an emergency stop across orceld processes, and a leftover sweep (`crates/orceld/src/browser_broker.rs`;
budgets at `:92-112`, two per client and four per device). `browser_structured` runs through it too (#843).
Next: per-task resource budgets measured per session (acceptance J, `SG-000135.json:101`, `:211`).

**Adaptive routing (engine selection).** The plan: "one job API chooses engine transparently and reports which
ran" (`BLUEPRINT:99`); WPB-01, the engine abstraction with the engine reported per task and fallback never silent
(`UNIFIED_INTEGRATION_SPEC.md:912`); C-08 (`:78-79`). State: none. Discovery takes the first engine that verifies
(`crates/orcel-browser-host/src/discovery.rs:236-259`), and the launch then refuses it if the worker is not
qualified on its major (`crates/orcel-browser-host/src/worker_launch.rs:1516-1522`). A machine whose Edge has updated
past the qualified majors is refused, even when a qualified Chrome is installed. No result names the engine that ran.

**Shadow Mode.** On main: Shadow (headless, never OS input, clipboard, focus or a foreground window) and Visible
sessions (OB-04, `crates/orceld/src/browser_broker.rs:115-128`), and moving a task between them (SH-2, #842).
Next: a Native Desktop Shadow in a separate OS session or VM is a P1 successor grain (`SG-000135.json:52`).

**Parallel sessions.** On main: concurrent broker sessions within the budgets above, with isolated profiles, cookies
and grants (SH-8, OB-01 and OB-04). Open: the founder run of acceptance F, two parallel missions beside the
person's own browsing (`SG-000135.json:195`).

## Proposed slice order for v0.2.0

A proposal, not the plan's own order. Track B lists WPB-01 to WPB-04 in that order
(`UNIFIED_INTEGRATION_SPEC.md:912-915`); this list keeps that order and splits WPB-01 into three slices. WPB-01
comes first because it needs no new donor build and runs on the qualified worker.

1. **WPB-01a, engine selection over the qualified worker.** Choose the first installed engine that verifies and
   that the worker is qualified on; name the chosen engine, and every engine passed over and why, in the lifetime
   reply and in `browser_task_status`. No rule changes: the launch still re-verifies the engine and refuses an
   unqualified one.
2. **WPB-01b, the engine on the audit chain.** The engine and any fallback in the session's audit events; a
   persistent profile keeps the engine family it was marked with.
3. **WPB-01c, capture contract and full fallback.** PDF beside the screenshot and tabs that OB-03 delivered, and the
   Chromium/Playwright full fallback that WPB-01 includes (`UNIFIED_INTEGRATION_SPEC.md:912`), reported, never silent.
4. **WPB-02, Obscura patched build** (above).
5. **WPB-03, agent-browser parity port** and corpus.
6. **WPB-04, measured corpus trial**, routing per capability (it measures against the WPB-03 corpus).
7. **Stagehand outline identities**, then observe-then-act.
8. **Browser Harness and browser-use consented attach** (P1), then **OB-10** when a build volume exists.

Every slice keeps the rules that stand: pipe-only attachment, host-verified and qualified engines, the person in
control of sign-in, passwords and CAPTCHA (never solved or bypassed), no Full Access lease for a remote caller
(founder decision of 2026-11-23, `SG-000135_ORCEL_BROWSER.md:91-97`), and throwaway profiles in native tests.
