# The trusted review gate replaces the pull_request_target gate (2026-12-03)

Status: **AUTHORIZED (founder), implemented by this change; effective when it is on main.** The founder authorized a
provider-independent required gate with the properties listed below, and ruled out enabling unrestricted
`pull_request_target`, an admin bypass and fabricated checks. This file is the engineering session's account and can be
corrected by the founder.

## Why

The required check "Alibaba OCR Delegation" was a job of `.github/workflows/review-gates.yml`, triggered by
`pull_request_target`. Since 2026-12-02 every run of that workflow ends in `startup_failure`, with GitHub's message that it
restricts `pull_request_target` on public repositories by default.

- The last successful run started at 2026-12-02T21:13:41Z; every run seen from 2026-12-02T23:12:19Z on is a
  `startup_failure` (for example runs 47099294091, 47031367229 and 47028996783, on 2026-12-03).
- The repository has no Actions policy that would allow the workflow
  (`GET /repos/TheHalfMoon/Orcel/actions/policies`, API version 2026-03-10, returns none).
- The ruleset "Deskal main protection" (24456712) requires the context `Alibaba OCR Delegation`, so since then no pull
  request can merge. That fails closed, as it should, but it also stops all work.

## The design

Two workflows replace one.

1. **`.github/workflows/review-gate-request.yml`, "Review gate request"**: `on: pull_request` into `main` (opened,
   synchronize, reopened, edited), `permissions: {}`, one job with one `echo`. No checkout, no pull request code, no
   token scope. It is only the trigger.
2. **`.github/workflows/review-gate.yml`, "Review gate"**: `on: workflow_run` of "Review gate request", completed.
   GitHub runs a `workflow_run` workflow from the default branch, so this file and every script it reads are main's.
   `permissions: {}` at the top; each job names its own. One run per head at a time (`concurrency` on the head SHA,
   `cancel-in-progress: false`).
   - **`pending`** (`statuses: write`, no checkout): posts `pending` for the context on the requested head.
   - **`decide`** (`contents: read`, `pull-requests: read`): checks out main at the run's commit
     (`persist-credentials: false`) and runs `.github/scripts/review-gate-decision.mjs` from it. That script refuses
     unless the triggering run's event is `pull_request`, its head repository is this repository, and the pull request,
     read from the API now (by the number in the event, or by a search for the head commit when the event lists none), is
     the single one into `main`, open, still at the run's head and from this repository. It then runs the checks the old
     gate ran, from main's checkout, with the head as Git data: a checkout of the exact base, the base must be a main
     commit, the head fetched from `refs/pull/<n>/head` must be the validated head, then
     `.github/scripts/check-review-range.mjs`; the checksum-pinned OpenCodeReview binary; a checkout of the head as OCR's
     input; and `.github/scripts/ocr-delegation-evidence.sh` (the `.opencodereview` refusal, the merge-base check, the
     OCR preview) with `ocr-delegation-evidence.py` (the exact-range check of the preview, the rules and the evidence
     files). The evidence is uploaded as `ocr-delegation-<head>`.
   - **`publish`** (`statuses: write`, no checkout, `if: always()`, needs both): posts the context on the head the decide
     job validated (the run's head when it failed before that, which is the same commit): `success` only when the decide
     job's result is `success`, `failure` otherwise, with the failing step in the description and this run as the target
     URL.
3. **`.github/workflows/review-gates.yml` is deleted**, so two producers never share the context.

The shell and Python that were inline in the old workflow are now the two `ocr-delegation-evidence` scripts, unchanged in
substance, and run from main's checkout; the Python runs with `python3 -I -B` inside the candidate's checkout, as before.

## How each property is met

| Property | How |
|---|---|
| Bound to the exact candidate commit | The status is a commit status on the head SHA itself. The decide job proves the head it checks is the pull request's head now, that the fetched pull request ref is that commit, and that the OCR preview names exactly that range. A new push is a new commit with no status until its own run posts one. |
| No self-approval | The verdict comes only from main's workflow and scripts; nothing the pull request contains is run or read as configuration. The gate does not approve content: the independent review stays a separate, recorded process rule (Diffcipline section 10). |
| Stale evidence rejected | A request whose head is no longer the pull request's head is refused (a newer request runs for the new head). A closed or merged pull request, or one whose base is not main, is refused. The base must be the merge base and a main commit, and the ruleset's up-to-date rule still keeps a run against an older main from being enough. |
| A pull request cannot change the mechanism that approves it | `workflow_run` runs main's `review-gate.yml`; the decision script, the range check and the OCR scripts are read from main's checkout. A pull request that edits or deletes `review-gate-request.yml` only changes the trigger: without a request no status is posted and the required context stays missing. Changes to either file take effect only after they are reviewed and merged. |
| Fails closed when evidence is missing | Every refusal is a failing step, never a skipped job. Missing payload fields, a failed API call, no pull request, an ambiguous one, a malformed commit id, a failed checkout or fetch, an OCR checksum mismatch, a preview that does not match the range, or a missing evidence file all fail the decide job, and the published state is then `failure`. If the gate does not run at all, the context stays missing and the ruleset blocks the merge. |
| Untrusted code never runs with privileged credentials | The request job has no permission and runs no pull request code. The decide job's token is read-only, reaches only the lookup step, and is not kept by any checkout; it runs only main's scripts and the checksum-pinned OCR binary, which reads the candidate's files as data. The jobs that can write a status check nothing out. |
| The status's source is authenticated | The status is written with the workflow's own `GITHUB_TOKEN`, so GitHub records the GitHub Actions app as its creator, with this run as the target. Restricting the required context to that app is a ruleset change, owner follow-up (i). |
| No unrestricted `pull_request_target` | No workflow uses it any more. |
| No admin bypass, no fabricated checks | Nothing here edits a ruleset, a setting or a policy, and nothing posts a status except the publish and pending jobs, from the decide job's real result. |

The decision logic has unit tests with positive and negative controls (`.github/scripts/review-gate-decision.test.mjs`, run
by the Governance job): a same-repository pull request at its current head proceeds; a fork, a moved head, another base, a
closed pull request, a missing pull request or empty payload, and an event other than `pull_request` are refused, as is a
failed lookup. `apps/orcel-mcp/src/review-process.test.ts` pins both workflows: their triggers, permissions per job, step
order, whole steps, action pins, the OCR checksum, the two conditions, that only `review-gate.yml` names the context, and
that no workflow uses `pull_request_target`.

## What it does not do

- **It is a deterministic range and evidence gate, not a content review.** It proves that the exact range can be reviewed
  as text, that `.opencodereview` is unchanged, and which files and rules OpenCodeReview's delegation names. It judges
  nothing. The independent fresh-context review of the exact head, recorded on the pull request, stays the merge
  procedure (Diffcipline section 10), and so does everything that section lists as not enforced.
- **It does not bind the context to this workflow.** Until follow-up (i), any writer with access to commit statuses can
  post the context. Even after it, a workflow in a same-repository pull request runs as the same GitHub Actions app, so a
  change that adds or edits a workflow stays governance-sensitive and needs its own review. Pull requests from forks get a
  read-only token on `pull_request` and stay unqualified, as before.
- **It has not run on GitHub yet.** A `workflow_run` workflow only runs once it is on the default branch, so this change
  is checked by its tests and by reading, not by a live run. The first pull request after it merges is its first live run.
  If GitHub were ever to restrict `workflow_run` too, the status would never be posted and merges would stop, failing
  closed.
- **The base is read once.** As before, the range is checked against the base the pull request names when the run
  starts; the ruleset's up-to-date rule keeps an older base from being enough.

## Bootstrap

This change cannot pass the current required check itself: the old gate cannot start, and the new gate runs only once it
is on main. The founder decides how it merges, for example by allowing `pull_request_target` for
`.github/workflows/review-gates.yml` alone, through an Actions policy, for one merge, or another way the founder chooses.
Nothing in this change does either.

## Owner follow-ups

1. **Pin the required status's source.** In ruleset 24456712, set `integration_id` 15368 (the GitHub Actions app;
   `gh api apps/github-actions --jq .id` returned 15368 on 2026-12-03) on the required status check
   `Alibaba OCR Delegation`, so that statuses from other apps or personal tokens no longer satisfy it. Until then
   Diffcipline's statement that the required checks carry no `integration_id` stays true.
2. **Optionally rename the context** to a provider-neutral name later. That takes a change to `review-gate.yml` (the
   context string, twice) and to the ruleset together; done apart, no pull request could merge.
