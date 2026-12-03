# Founder decision: Jev retired, D1 optional (2026-11-23)

Status: **DECIDED (founder), effective 2026-11-23.** Relayed to the engineering session by the coordinating session,
which confirmed it. The founder's words, as relayed, are the three sentences quoted here; everything else in this file is
the recording session's account and can be corrected by the founder.

> **2026-12-03:** `.github/workflows/review-gates.yml` and its `pull_request_target` trigger, described below, are replaced
> by the trusted review gate (`review-gate-request.yml` and `review-gate.yml`), which posts the same required context
> "Alibaba OCR Delegation" from main's workflow and runs the same checks. See
> `docs/governance/2026-12-03-trusted-review-gate.md`. The account below is left as it was recorded.

> Jev is retired. D1 is optional. Real tests, independent review, and security enforcement remain mandatory.

## What changes

- Jev is no longer a mandatory review. The `jev-review` job ("Jev Semantic Review") and its adapter
  `.github/scripts/jev-exact-diff.mjs` are removed, not skipped or tolerated.
- Local D1 is an optional, advisory-only assistant. It can never authorize a merge or a privileged operation, clear a gate
  or count as a review.
- The eight items the decision retains, for every change from now on:
  1. exact-head CI;
  2. Rust and platform tests;
  3. Alibaba Open Code Review;
  4. independent code review;
  5. targeted security review for authority, permissions, filesystem boundaries, network or privilege;
  6. negative and adversarial regression tests;
  7. zero unresolved blocking findings;
  8. post-merge verification.

The normative form is `docs/governance/DIFFCIPLINE.md` section 10. It lists apart from these eight the rules that were
there before and stay (the acceptance and exact-diff checks, the manual review of the files Open Code Review excludes,
founder approval of governance-sensitive merges), which this decision neither adds nor removes.

**Independent code review is a process rule, not enforced by a GitHub check**, and it is separate from the targeted security
review. Whoever merges the pull request (today the coordinating engineering session) records both on the pull request
before merging, in comments; the closing pull request of a grain carries them into `review_basis` in
`.specgrain/canonical-evidence.json`.

**The ruleset does not enforce** the independent code review, the targeted security review, the negative and adversarial
regression tests, the judgment behind Alibaba Open Code Review, the manual review of the files it excludes, zero
unresolved blocking findings, resolved review threads, the acceptance and exact-diff checks, founder approval,
post-merge verification, the platform jobs that are not required checks, signed and signed-off commits, normal merge
commits, that a required check was posted by its own workflow, or that D1 authorizes nothing. Diffcipline section 10 carries the full list, with what the ruleset does enforce.

## Affected gates

The ruleset "Deskal main protection" (24456712), read on 2026-11-23, requires ten checks:

| Required check | After this decision |
|---|---|
| Jev Semantic Review | To be removed from the ruleset by the coordinating session, AFTER this change merges |
| Alibaba OCR Delegation | Stays under the same name; the fork refusal and the OCR steps are unchanged, and it gains the range check (below) |
| Governance | Stays, unchanged |
| Supply chain audit | Stays |
| Rust / ubuntu-latest, Rust / windows-latest | Stay |
| Node / ubuntu-latest, Node / windows-latest | Stay |
| Release qualification / windows-latest | Stays |
| Relay container / ubuntu-latest | Stays |

This change edits no ruleset and no GitHub setting. The change itself must still pass Jev, because `pull_request_target` runs
the base branch's workflow. Between its merge and the ruleset edit, no pull request can merge: the required check would
never report. That fails closed. The repository secret `TYPESAFE_API_KEY` is no longer read by any workflow; deleting it is
left to the founder.

## Implementation evidence

- `.github/workflows/review-gates.yml`: the Jev job is removed. `permissions: contents: read` stays, because the OCR job
  uses it. The trigger now names `main` and adds `edited`, so a pull request moved to main from another base is
  checked again against main.
  - GitHub sends `edited` for a title or description edit too, so such an edit runs the job again on the same head and
    cancels a run in progress. Reviews are therefore recorded in comments, not by editing the description.
  - The base the job reads is the event's `base.sha`, which is not read again if main moves. The check relies on the
    ruleset's strict up-to-date rule to keep a run made against an older main from being enough to merge: the branch must
    contain current main, and bringing it up to date is a new head and a new run. Without that rule a stale base would
    stand.
  - The job assumes this repository is public. It fetches the base, the head and the pull request's ref with no
    credential kept (`persist-credentials: false`). In a private repository the fetch in the range step would fail, which
    refuses, until it is given a credential, and that would need its own review.
- **The range check**, `.github/scripts/check-review-range.mjs`. The Jev adapter also made deterministic refusals that no
  other required check made, so they now have their own step in the Alibaba OCR Delegation job, after the fork refusal
  and before the candidate checkout, with no Jev and no secret. The script and Git's attributes come from a checkout of
  the exact base; the head is fetched as data. It refuses an empty diff, a path that is not valid UTF-8 or is
  listed twice, a submodule link, a binary file (a NUL byte anywhere, or Git calls it binary), a changed file with no
  text hunk (mode-only, empty), a diff line that does not fit in 10,000 characters with its headers, whatever
  `git diff --check` refuses, a base that is not the merge base, and any Git failure. Each path is checked against the
  modes and object ids of the file it was listed with. Its output is bounded plain ASCII.
  - Stricter than the Jev adapter, which decoded paths loosely: a binary file named with an invalid byte passed when a
    text file carried the name that decoding gives. A review of this change found it. Submodule links, and a NUL byte
    after the first 8,000 bytes, passed too.
  - **What still counts as text**: UTF-16 or another encoding without a NUL byte; invalid UTF-8 content; bidirectional
    and other invisible characters; a lone carriage return inside a line; symbolic links (their target is the hunk); Git
    LFS pointers (the content they point to is not in the diff); names that differ only in case or in Unicode
    normalization (NFC and NFD twins), which some file systems treat as one; names with a backslash or a newline; and
    names only a malformed tree can hold. The check reads the net diff of base and head, so a binary that one commit of a
    pull request adds and a later one removes is not in it, and a merge commit keeps it in history. A reviewer has to
    look for these.
  - Attributes: the hunks are read with none, so neither the base's nor the head's `.gitattributes` can hide content. The
    whitespace check uses the base's, because byte-exact fixtures need their rule (`cr-at-eol`); a merged
    `.gitattributes` change can therefore relax the whitespace check for later pull requests. Such a change is not gated
    like `.opencodereview`: the repository has needed several, and a required check that refuses them could not be
    satisfied by any later review.
  - A path that changes from a file to a directory, or back, in one pull request is refused, as before: split it in two.
  - Renames: Jev's adapter did not refuse a rename. It listed the new path and read it as a whole addition; the deletion
    side was not read. The range check reads both sides whole. Only the rename of an empty file has nothing to read and
    is refused, as before.
  - The step first runs for the first pull request based on a main that contains it: `pull_request_target` takes the
    workflow, and the step takes the script, from the base.
- `apps/orcel-mcp/src/review-range.test.ts`: the check against real repositories, each refusal, clean diffs, attributes
  the head or the base brings, hostile names, a hostile Git environment, and failing closed (no Git, no repository, a
  missing commit, a missing blob, bad arguments).
- `apps/orcel-mcp/src/review-process.test.ts`: the workflow holds the Alibaba job alone, with its fork refusal, no
  credential, no added condition, no tolerated failure, its order, its pins and the OCR checksum; no open grain requires
  Jev and each requires the eight items; grains closed before the decision keep their Jev requirement and evidence.
- **Coverage gaps**, recorded and not closed here. Base control and review still apply to what they leave open.
  - Found by the third review (LOW): the OCR step bodies are not pinned. `review-process.test.ts` still passed with a command
    inserted in the install or delegation-spec step, without the spec step's HEAD test or its preview-range mismatch
    refusal, and with the `concurrency` settings changed. The comments claim whole steps only for the fork refusal and the
    range check.
  - Verified by the recording session: the fork refusal, setup-node, both checkouts and the range step are compared whole;
    the install, delegation-spec and upload steps and the `concurrency` block only in part or not at all. The test reads the
    workflow as text: the range step's own shell lines are never run against a real event before they reach main.
  - Mutations of the script, third review: 21 of 28 were caught. The 7 that survived are redundant or fail closed
    (`--literal-pathspecs`, `--no-replace-objects`, numstat, `--ignore-submodules`, `--no-textconv`, `core.attributesFile`
    and the raw status set).
  - Mutations, recording session: 47 of the script and the workflow, chosen by the author; 4 survived, the tests were
    tightened, and those 4 were then caught. The other 43 were not run again on the final tests. The review did not
    reproduce this claim.
- Checked and needing no change: the Governance step that validates `.specgrain` and the canonical evidence ledger never
  read a Jev field (it reads pull request, heads, CI runs and unresolved threads), and neither did any release sweep or
  closeout test, so old grains stay valid and a new grain needs no Jev evidence. `p20-architecture.test.ts` pins the Jev
  result in SG-000092's frozen activation record; that is history and stays. `release_blocker_sweep.rs` used the Jev
  artifact's name as a sample path only, now renamed. The vendored-file checks keep their bounds; their messages, the Cua
  provenance reasons, the patch queues and the design handoff contract now name the range check.
- The nine open grains (SG-000096, SG-000097, SG-000127, SG-000128, SG-000131 to SG-000135) each carry an `amendments`
  entry and, in place of `jev_semantic_review`, write down the retained items.
- Updated: Diffcipline, `CURRENT.md`, the planning index, the delivery plan, the P20 plan and donor ledger, the threat
  models, the source ledger and reuse matrix, the execution frontier, completion ledger, release readiness, the backlog's
  common gates, the unified specification, the contributor guide and the pull request template.

## History

Nothing already recorded changes: no past evidence, no closed grain, no canonical evidence entry. Jev's passes stay, and
so do its failures, among them:

- #831 at `2eac5d6a` (run 44534237836): the job failed at its exact-head step, before any review.
- #831 at `5905dc0e` (run 44536268283): `request_changes`, security / authorization, severity 2.49, confidence 0.49, on
  `prep/SG132_SLICE8.md`.
- #847 at `c80ef149` (run 45134778880): `request_changes`, security / injection, severity 2.57, confidence 0.56, on
  `prep/SG132_SLICE10.md`. Commit `f47c52c0` on that pull request says the finding is right and fixes it.

Packet and program documents written while Jev was required (the P18 program, the `docs/p20/SG000096_T0*` packets, the
SG-0000xx security notes, `P18_EXIT.md`, `P18_QUALIFICATION.md`, `RELEASE_SECURITY_REVIEW.md`, the activation drafts in
`prep/unified-grains/`, the SG-000119 packet, the XP-05 task and `CUA_INTEGRATION.md`'s review-scope paragraph for it, the
working rules in `RELEASE_READINESS.md`'s restart checkpoint, and `WEB_CAPABILITIES_DECISION.md`'s slice gates, which get a
dated note) are left as they were. Where one of them still states a
requirement for work not yet done, this decision supersedes the Jev part of it.

## Outstanding risks

- **Less automated semantic review.** Jev read the hunks of every pull request and could block. On the day it was
  retired it had blocked #847 on a real weakness in standing approvals. Nothing automated replaces that.
- **Independent review is not enforced by GitHub**, nor is anything else on the list above.
  `required_approving_review_count` is 0 and `required_review_thread_resolution` is false;
  `require_extra_approval_for_unattributed_changes` is true, and what it does for this repository's pull requests is not
  verified. A missing or careless review is visible only in the pull request's record.
- **A required check's name is not bound to its workflow.** The ruleset's checks carry no `integration_id`, so any check or
  status of that name counts. Setting one is a ruleset change, left to the founder, and would not close this: an
  `integration_id` binds a check to the app that posts it, not to a workflow. A job of the same name in a workflow the
  pull request itself adds or changes is posted by the same GitHub Actions app and would still count.
- **D1 can be wrong in the dangerous direction.** D1-600M once called an authentication bypass low-risk. That is why it
  can never authorize anything.
- **Review gates on one account.** Authors, reviewers and the merging session act through one GitHub account, so the
  record says who reviewed but GitHub cannot verify it.
- **Alibaba Open Code Review runs in delegation mode.** The check proves the exact range and the rules, not a judgment;
  the judgment is the reviewer's.
