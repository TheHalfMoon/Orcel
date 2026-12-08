# The trusted review gate replaces the pull_request_target gate (2026-12-03)

Status: **AUTHORIZED (founder), implemented by this change; effective when it is on main.** The founder authorized a
provider-independent required gate with the properties listed below, and ruled out enabling unrestricted
`pull_request_target`, an admin bypass and fabricated checks. This file is the engineering session's account and can be
corrected by the founder.

## Why

The required check "Alibaba OCR Delegation" was a job of `.github/workflows/review-gates.yml`, triggered by
`pull_request_target`. Since 2026-12-02 every run of that workflow ended in `startup_failure`, with GitHub's message that it
restricts `pull_request_target` on public repositories by default.

- The last successful run before the restriction started at 2026-12-02T21:13:41Z; every run seen from
  2026-12-02T23:12:19Z until the bootstrap policy below is a `startup_failure` (for example runs 47099294091, 47031367229
  and 47028996783, on 2026-12-03).
- At that time the repository had no Actions policy that would allow the workflow
  (`GET /repos/TheHalfMoon/Orcel/actions/policies`, API version 2026-03-10, returned none).
- The ruleset "Deskal main protection" (24456712) requires the context `Alibaba OCR Delegation`, so no pull request could
  merge. That failed closed, as it should, but it also stopped all work.
- **Bootstrap policy, 2026-12-03:** Actions policy 21136 ("Allow pull_request_target for review-gates.yml only"), created
  with the founder's go-ahead, allows `pull_request_target` only for `.github/workflows/review-gates.yml`, so the old gate
  can run until this change replaces it. This pull request's first head, `fc475a66`, passed the old gate in run
  47120626654.

GitHub's documentation describes the default restriction as covering `pull_request_target`, not `workflow_run`. If
`workflow_run` were ever restricted too, the gate would never post the status and merges would stop, failing closed;
recovery would then be an owner policy change.

## The design

Two workflows replace one.

1. **`.github/workflows/review-gate-request.yml`, "Review gate request"**: `on: pull_request` into `main` (opened,
   synchronize, reopened, edited), `permissions: {}`, one job with one `echo`. No checkout, no pull request code, no
   token scope. It is only the trigger.
2. **`.github/workflows/review-gate.yml`, "Review gate"**: `on: workflow_run` of "Review gate request", completed.
   GitHub runs a `workflow_run` workflow from the default branch, so this file and every script it reads are main's.
   `permissions: {}` at the top; each job names its own. One run per head repository and head at a time
   (`concurrency` on both, `cancel-in-progress: false`), so a fork's run for the same commit cannot displace a queued
   run for this repository's pull request.
   - **`validate`** (`contents: read`, `pull-requests: read`, no write): checks out main at the run's commit
     (`persist-credentials: false`) and runs `.github/scripts/review-gate-decision.mjs` from it. That script refuses
     unless the triggering run is of `.github/workflows/review-gate-request.yml` (by path, since `workflows:` matches by
     name), its event is `pull_request`, its head repository is this repository, and the pull request, read from the API
     now (by the number in the event, or by a search for the head commit when the event lists none), is the single one
     into `main`, open, still at the run's head and from this repository. It outputs the pull request number and the
     validated base and head. **If it refuses, nothing is posted at all:** every later job depends on it.
   - **`pending`** (`statuses: write`, no checkout, needs `validate`): posts `pending` for the context on the validated
     head.
   - **`checks`** (`contents: read`, needs `validate`): runs the checks the old gate ran, from main's checkout, with the
     head as Git data: a checkout of the exact base, the base must be a main commit, the head fetched from
     `refs/pull/<n>/head` must be the validated head, then `.github/scripts/check-review-range.mjs`; the checksum-pinned
     OpenCodeReview binary; a checkout of the head as OCR's input; and `.github/scripts/ocr-delegation-evidence.sh` (the
     `.opencodereview` refusal, the merge-base check, the OCR preview) with `ocr-delegation-evidence.py` (the exact-range
     check of the preview, the rules and the evidence files). The evidence is uploaded as `ocr-delegation-<head>`.
   - **`publish`** (`statuses: write`, no checkout, needs all three, runs when `always() && needs.validate.result ==
     'success'`): posts the context on the validated head, `success` only when the `checks` job's result is `success`,
     `failure` otherwise, with the failing step in the description and this run as the target URL. There is no fallback
     to the event's head: the event's head is used only to group runs. "Re-run failed jobs" reuses the validate job's
     outputs, but the range step still refetches `refs/pull/<n>/head` and refuses a head that has moved, and only people
     with write access can re-run a workflow.
3. **`.github/workflows/review-gates.yml` is deleted**, so two producers never share the context.

The shell and Python that were inline in the old workflow are now the two `ocr-delegation-evidence` scripts, unchanged in
substance, and run from main's checkout; the Python runs with `python3 -I -B` inside the candidate's checkout, as before.

## How each property is met

| Property | How |
|---|---|
| Bound to the exact candidate commit | The status is a commit status on the head SHA itself, and only on a head the validate job proved is the pull request's head now. The checks prove that the fetched pull request ref is that commit and that the OCR preview names exactly that range. A new push is a new commit with no status until its own run posts one. |
| No self-approval | The verdict comes only from main's workflow and scripts; nothing the pull request contains is run or read as configuration. **As a process rule only, until the status's source is enforced** (see the next rows and "Future work"): until then another writer can post the same context. The gate does not approve content: the independent review stays a separate, recorded process rule (Diffcipline section 10). |
| Stale evidence rejected | A request whose head is no longer the pull request's head is refused and nothing is posted (a newer request runs for the new head). A closed or merged pull request, one whose base is not main, a fork, or a run of another workflow file is refused the same way. The base must be the merge base and a main commit, and the ruleset's up-to-date rule still keeps a run against an older main from being enough. |
| A pull request cannot change the mechanism that approves it | `workflow_run` runs main's `review-gate.yml`; the decision script, the range check and the OCR scripts are read from main's checkout. A pull request that edits or deletes `review-gate-request.yml` only changes the trigger: without a request no status is posted and the required context stays missing. Changes to either file take effect only after they are reviewed and merged. |
| Fails closed when evidence is missing | Every refusal is a failing step, never a skipped job. A refusal in validate (missing payload fields, a failed API call, no pull request, an ambiguous one, a malformed commit id, another trigger file) posts nothing, so the context stays missing. After validation, a failed checkout or fetch, an OCR checksum mismatch, a preview that does not match the range, or a missing evidence file fails the checks job, and the published state is `failure`. If the gate does not run at all, the context stays missing and the ruleset blocks the merge. |
| Untrusted code never runs with privileged credentials | The request job has no permission and runs no pull request code. The validate job's token is read-only and reaches only the lookup step and the checkout action, which does not keep it; the checks job's token is read-only and kept by no checkout; both run only main's scripts and the checksum-pinned OCR binary, which reads the candidate's files as data. The jobs that can write a status check nothing out. |
| The status's source is authenticated | The status is written with the workflow's own `GITHUB_TOKEN`, so GitHub records the GitHub Actions app as its creator, with this run as the target. **This holds as a process rule only until the source is enforced:** the ruleset does not check who posted the context. Owner follow-up 2 (`integration_id` 15368) narrows it to the GitHub Actions app but does not close it, because any workflow in this repository runs as that app; "Future work" records the fix. |
| No unrestricted `pull_request_target` | No workflow uses it any more. The bootstrap policy 21136 allows it for `review-gates.yml` alone, which this change deletes; the policy is deleted after the merge (owner follow-up 1). |
| No admin bypass, no fabricated checks | Nothing here edits a ruleset, a setting or a policy, and nothing posts a status except the pending and publish jobs, for a validated head, from the checks job's real result. |

The decision logic has unit tests with positive and negative controls (`.github/scripts/review-gate-decision.test.mjs`, run
by the Governance job): a same-repository pull request at its current head proceeds; a fork, a moved head, another base, a
closed pull request, a missing pull request or empty payload, an event other than `pull_request`, and a run of any other
workflow file (even one with the request's name) are refused, as is a failed lookup.
`apps/orcel-mcp/src/review-process.test.ts` pins both workflows: their triggers, permissions per job, `needs` and
conditions, step order, whole steps, the `failed_check` expression, action pins, the OCR checksum, that only
`review-gate.yml` names the context, that no workflow uses `pull_request_target`, and that nothing is posted for a head the
validate job did not validate (both status posts take validate's head, the event's head appears only in the concurrency
group, and publish runs only when validate succeeded).

## What it does not do

- **It is a deterministic range and evidence gate, not a content review.** It proves that the exact range can be reviewed
  as text, that `.opencodereview` is unchanged, and which files and rules OpenCodeReview's delegation names. It judges
  nothing. The independent fresh-context review of the exact head, recorded on the pull request, stays the merge
  procedure (Diffcipline section 10), and so does everything that section lists as not enforced.
- **It does not bind the context to this workflow.** Until the source is enforced, any writer with access to commit
  statuses can post the context, and a workflow in a same-repository pull request runs as the same GitHub Actions app, so a
  change that adds or edits a workflow stays governance-sensitive and needs its own review. Pull requests from forks get a
  read-only token on `pull_request` and stay unqualified, as before.
- **It has not run on GitHub yet.** A `workflow_run` workflow only runs once it is on the default branch, so this change
  is checked by its tests and by reading, not by a live run. The first pull request after it merges is its first live run.
- **The base is read once.** As before, the range is checked against the base the pull request names when the run
  starts; the ruleset's up-to-date rule keeps an older base from being enough.

## Bootstrap

The new gate runs only once it is on main, so this change is qualified by the old gate, which policy 21136 lets run for
`review-gates.yml` alone. Policy 21136 must stay until this change has merged, and be deleted after, not before: deleting
it earlier would stop the old gate from qualifying this change's final head, and once this change is on main
`review-gates.yml` no longer exists there and no pull request needs the policy.

## Owner follow-ups

1. **After this change merges, delete Actions policy 21136**, not before.
2. **Narrow the required status's source.** In ruleset 24456712, set `integration_id` 15368 (the GitHub Actions app;
   `gh api apps/github-actions --jq .id` returned 15368 on 2026-12-03) on the required status check
   `Alibaba OCR Delegation`, so that statuses from other apps or personal tokens no longer satisfy it. This alone does not
   close the gap: every workflow in the repository posts as that app. Until it is set, Diffcipline's statement that the
   required checks carry no `integration_id` stays true.
3. **Optionally rename the context** to a provider-neutral name later. That takes a change to `review-gate.yml` (the
   context string, twice) and to the ruleset together; done apart, no pull request could merge.

## Future work: enforce the status's source at zero cost

A dedicated GitHub App owned by the repository owner (free), with only `statuses: write` on this repository. Its private
key is stored as a secret of a deployment environment that only `main` may use (a deployment branch rule), and only the
publish and pending jobs reference that environment; they mint a short-lived installation token from it and post the
status with that token instead of `GITHUB_TOKEN`. The ruleset's required check is then pinned to that App's
`integration_id`. A workflow in a pull request branch cannot use the environment, so it cannot post as the App; only
main's gate can. This needs the owner to create the App, store the key and edit the ruleset, and is not part of this
change.

**Update 2026-12-04:** designed and implemented as a check run (`checks: write`, published by the `publish` job alone)
rather than a commit status; see `docs/governance/2026-12-04-review-authority-app.md` for the design, the founder steps
and the switch-over order. Owner follow-up 2 above (`integration_id` 15368) is superseded by that note.
