# The Orcel Review Authority App: binding the required review gate to its source (2026-12-04)

Status: **PROPOSED, awaiting the founder.** The workflow change is in this pull request; it does nothing new until the
founder has done step A below. Nothing in this change edits a repository setting, an environment, a ruleset or an App.
This file is the engineering session's account and the founder's authorization packet; the founder can correct it.

## Why

The trusted review gate (`docs/governance/2026-12-03-trusted-review-gate.md`) posts the required context
`Alibaba OCR Delegation` as a commit status written with the workflow's `GITHUB_TOKEN`. Ruleset 24456712 requires that
context with no `integration_id`, so the ruleset does not check who wrote it. Pinning it to the GitHub Actions app (15368)
does not help, because every workflow in the repository, including one added by a same-repository pull request, runs as
that app. The fix is a source that only main's gate can use.

## The design

1. **A dedicated GitHub App, "Orcel Review Authority"**, owned by the repository owner's personal account, installed on
   this repository only. Repository permissions: **Checks: Read and write**, and **Metadata: Read-only** (GitHub grants
   it to every App). Nothing else: no contents, no pull requests, no statuses, no webhook, no events. The gate needs no
   pull request read through the App: the validate job already reads the pull request with the read-only `GITHUB_TOKEN`.
2. **Its private key and client ID live only in the environment `review-authority`**: secret
   `REVIEW_AUTHORITY_PRIVATE_KEY`, variable `REVIEW_AUTHORITY_CLIENT_ID`. The environment has **no required reviewers and
   no wait timer** (so the gate runs unattended) and **one deployment branch rule: branch `main`**.
3. **Only the `publish` job of `.github/workflows/review-gate.yml` names that environment.** After the existing commit
   status step, which is unchanged, it
   - mints an installation token with `actions/create-github-app-token`, pinned by full commit SHA
     `f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (release v3.4.0, published 2026-11-18T15:09:15Z, more than two weeks
     before this change; read with `gh api repos/actions/create-github-app-token/git/ref/tags/v3.4.0`, which returns
     that commit directly), narrowed to `permission-checks: write`, for this repository only (the action's default when
     `owner` and `repositories` are empty), revoked by the action when the job ends;
   - creates one **completed check run named `Orcel review gate`** on the validated head (`head_sha` is the validate
     job's output, never the event's), with conclusion `success` only when the checks job's result is `success`,
     `failure` otherwise, and this run as `details_url`.
4. **Both new steps are skipped until the App is configured**: the job computes the boolean
   `AUTHORITY_CONFIGURED` from "the environment's client ID variable and key secret are both non-empty", and both steps run
   only when it is `true`. Until step A, the commit status remains the gate, exactly as today. Once the ruleset requires
   the new check (step C), a skipped or failed step means the check is missing and the merge is blocked: it fails closed.
   At step C the founder also sets the repository variable `REVIEW_GATE_APP_REQUIRED` to `true`. From then on, a missing
   client ID or key makes the publish job fail with an error naming the cause, instead of skipping the two steps and
   finishing green. The variable only adds that loud failure: the ruleset blocks the merge either way.
5. **The decision comes only from `needs.checks.result`.** The publish job checks nothing out, restores no cache,
   downloads no artifact, and runs only the pinned token action and `gh`. The key reaches the token step alone; the job
   environment holds only the boolean.

`deployment: false` is deliberately not used on the environment: GitHub documents that it skips the deployment object,
but does not say explicitly that deployment branch rules still apply with it, and those rules are the whole control here.
Each publish run therefore records a deployment to `review-authority`, which is also audit evidence.

## What is verified from GitHub's documentation, and what is assumed

Verified (read 2026-12-04):

| Claim | Source |
|---|---|
| A `workflow_run` workflow has `GITHUB_REF` = the default branch and `GITHUB_SHA` = its last commit, and runs only if the workflow file is on the default branch. | https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows (workflow_run) |
| A `pull_request` workflow has `GITHUB_REF` = `refs/pull/<number>/merge`; `pull_request_target` has the default branch but runs the base branch's workflow file; `push` has the updated ref; `workflow_dispatch` has the dispatched branch or tag; `merge_group` has the merge group's ref. | same page |
| "The deployment branch or tag rule is matched against the `GITHUB_REF` of the workflow run", and GitHub's own example is that a rule for `refs/pull/*/merge` would be needed to let `pull_request` runs deploy. So with a single rule for branch `main`, a job that names the environment from a pull request, a push to another branch or a dispatch on another branch is refused. | https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments |
| "Secrets stored in an environment are only available to workflow jobs that reference the environment." | same page; also https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments |
| "All deployment protection rules must pass before a job referencing the environment is sent to a runner." | https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax (`jobs.<job_id>.environment`) |
| Secrets are not passed to workflows triggered from forks. | events page (pull_request, "Workflows in forked repositories") |
| Deployment branch rules are available for all public repositories. | deployments-and-environments page |
| "Running a workflow that references an environment that does not exist will create an environment with the referenced name", with no protection rules or secrets. | manage-environments page |
| Only GitHub Apps can create check runs; `POST /repos/{owner}/{repo}/check-runs` needs the Checks repository permission, write. | https://docs.github.com/en/rest/checks/runs and https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps |
| A ruleset's required check has `integration_id`: "The optional integration ID that this status check must originate from." Rulesets are replaced with `PUT /repos/{owner}/{repo}/rulesets/{ruleset_id}`. | https://docs.github.com/en/rest/repos/rules |
| `create-github-app-token` takes `client-id` and `private-key`, narrows with `permission-<name>`, scopes to the current repository by default, and revokes the token in its post step. | https://github.com/actions/create-github-app-token/blob/v3.4.0/README.md and its `action.yml` at that commit |
| An App can be registered with prefilled URL parameters at `https://github.com/settings/apps/new`, and the person can edit everything before creating it. | https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-using-url-parameters |
| An App can have several private keys at once ("use multiple keys in order to rotate keys without downtime"); a key is deleted in the App's settings; the last key cannot be deleted before a new one exists; GitHub shows a SHA-256 fingerprint per key. | https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps |
| An installation can be suspended ("temporarily block it from accessing resources") and unsuspended from the account's Installed GitHub Apps page. | https://docs.github.com/en/apps/using-github-apps/reviewing-and-modifying-installed-github-apps |

Assumed, to be confirmed by the qualification below rather than by documentation:

- That a job in a same-repository pull request's own workflow which names `environment: review-authority` is refused
  before it gets the secret. This follows from the documented rule and `GITHUB_REF` above; the docs do not state it as a
  separate sentence. Qualification Q2 tests it.
- That the ruleset counts a check run toward a required check with `integration_id` only when the check run's App has that
  ID, so a same-named check run from the GitHub Actions app does not satisfy it. This is the documented meaning of
  `integration_id`; Q2 tests it on this repository.
- That `workflow_run` itself stays allowed on this public repository (the 2026-12-03 note on GitHub's
  `pull_request_target` restriction applies here unchanged).
- The exact names of security log events for App keys; step E says where to look, not what each event is called.

## Founder steps

Do them in this order. A and B can be done in either order, but **the environment's branch rule must exist before the key
is stored** (A3 before A6). `TheHalfMoon/Orcel` is the repository throughout.

### A. Create the App, the environment and the secret

A1. **Register the App.** Open (one line):

```text
https://github.com/settings/apps/new?name=Orcel%20Review%20Authority&description=Publishes%20the%20Orcel%20review%20gate%20check%20from%20main%27s%20trusted%20workflow%20only.&url=https%3A%2F%2Fgithub.com%2FTheHalfMoon%2FOrcel&public=false&webhook_active=false&checks=write
```

Check the form before clicking **Create GitHub App**:

- GitHub App name: `Orcel Review Authority` (App names are unique across GitHub; if it is taken, any other name works,
  because the ruleset pins the App's numeric ID, not its name).
- Homepage URL: `https://github.com/TheHalfMoon/Orcel`.
- Callback URL: empty. "Request user authorization (OAuth) during installation": unchecked. "Enable Device Flow":
  unchecked. Setup URL: empty.
- Webhook: **Active unchecked**. Webhook URL and secret: empty.
- Repository permissions: **Checks: Read and write**. **Metadata: Read-only** (mandatory, preselected). Every other
  repository permission: **No access**. Organization permissions: none. Account permissions: none.
- Subscribe to events: none.
- Where can this GitHub App be installed?: **Only on this account**.

A2. **Note the App ID and the Client ID** shown on the App's General page after creation (App ID is a number; Client ID
starts with `Iv`). Neither is secret.

A3. **Create the environment with its branch rule, before any secret.** Either in the UI: repository Settings >
Environments > New environment > name `review-authority` > Configure environment; leave **Required reviewers** and
**Wait timer** unset; under **Deployment branches and tags** choose **Selected branches and tags** > **Add deployment
branch or tag rule** > Ref type **Branch**, name pattern `main` > **Add rule**; if **Allow administrators to bypass
configured protection rules** is shown, uncheck it and save. Or with `gh` (Git Bash):

```sh
gh api --method PUT repos/TheHalfMoon/Orcel/environments/review-authority \
  --input - <<'JSON'
{"wait_timer": 0, "prevent_self_review": false, "reviewers": null, "can_admins_bypass": false,
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api --method POST repos/TheHalfMoon/Orcel/environments/review-authority/deployment-branch-policies \
  -f name=main -f type=branch
```

Keep `"can_admins_bypass": false` in that body. The API's default is `true`, and the existing `release` and
`github-pages` environments currently show `true`.

If the environment already exists because a workflow referenced it first, it was created with no rules: set the rule
the same way before going on.

A4. **Verify the environment** (expect `can_admins_bypass: false`, `custom_branch_policies: true`, no
`required_reviewers` rule, and exactly one policy, `main` / `branch`):

```sh
gh api repos/TheHalfMoon/Orcel/environments/review-authority \
  --jq '{name, can_admins_bypass, deployment_branch_policy, rules: [.protection_rules[].type]}'
gh api repos/TheHalfMoon/Orcel/environments/review-authority/deployment-branch-policies \
  --jq '.total_count, (.branch_policies[] | {name, type})'
```

A5. **Install the App on this repository only.** App settings > **Install App** > `TheHalfMoon` > **Only select
repositories** > `Orcel` > **Install**. Verify (expect `selected` and the permissions `checks: write`,
`metadata: read`):

```sh
gh api user/installations --jq '.installations[] | select(.app_slug | test("orcel-review-authority")) | {id, app_id, repository_selection, permissions}'
```

A6. **Generate a private key and store it in the environment only.** App settings > General > **Private keys** >
**Generate a private key** (a `.pem` file downloads). Then:

```sh
gh variable set REVIEW_AUTHORITY_CLIENT_ID --env review-authority --repo TheHalfMoon/Orcel --body "<Client ID from A2>"
gh secret set REVIEW_AUTHORITY_PRIVATE_KEY --env review-authority --repo TheHalfMoon/Orcel < "<path to the .pem>"
```

Record the key's SHA-256 fingerprint shown in the App settings, then delete the local `.pem` file. Do **not** add the key
as a repository or account secret, and do not add any other secret or variable to the environment.

A7. **Verify** (expect exactly the one secret and the one variable in the environment):

```sh
gh secret list --env review-authority --repo TheHalfMoon/Orcel
gh variable list --env review-authority --repo TheHalfMoon/Orcel
```

Also check that the repository level has **no copy**. Neither list below may show any name starting with
`REVIEW_AUTHORITY_`. Repository secrets and variables reach workflows of same-repository pull requests, so a copy there
would undo the environment's protection. If one shows, delete it with `gh secret delete <name> --repo
TheHalfMoon/Orcel` or `gh variable delete <name> --repo TheHalfMoon/Orcel`.

```sh
gh secret list --repo TheHalfMoon/Orcel
gh variable list --repo TheHalfMoon/Orcel
```

### B. Merge this pull request

It merges through the existing gate: the commit status `Alibaba OCR Delegation` is still posted and still required. If B
happens before A, the two new steps are skipped and nothing changes; the first run will also auto-create an empty
`review-authority` environment, which A3 then configures.

**Qualification Q1 (after A and B).** Push to, or open, any pull request into `main` and wait for the "Review gate" run.
Expect a check run named `Orcel review gate` on the pull request's head, created by the App:

```sh
HEAD=$(gh pr view <number> --repo TheHalfMoon/Orcel --json headRefOid --jq .headRefOid)
gh api "repos/TheHalfMoon/Orcel/commits/$HEAD/check-runs?check_name=Orcel%20review%20gate" \
  --jq '.check_runs[] | {name, conclusion, head_sha, app_id: .app.id, app: .app.slug, details_url}'
```

`app_id` must equal the App ID from A2, `head_sha` must equal `$HEAD`, and `details_url` must be that run. Do not go on
to C until Q1 has passed on at least one pull request.

### C. Require the App's check in the ruleset

Replace the required context `Alibaba OCR Delegation` with `Orcel review gate` pinned to the App. This is a full
replacement of ruleset 24456712; the body below is its current content (read 2026-12-04) with only that one entry
changed. Replace `APP_ID` with the number from A2, and re-read the ruleset first in case it changed since:

```sh
gh api repos/TheHalfMoon/Orcel/rulesets/24456712 > ruleset-before.json
gh api --method PUT repos/TheHalfMoon/Orcel/rulesets/24456712 --input - <<'JSON'
{
  "name": "Deskal main protection",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"exclude": [], "include": ["refs/heads/main"]}},
  "bypass_actors": [],
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 0,
      "dismiss_stale_reviews_on_push": true,
      "required_reviewers": [],
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": false,
      "require_extra_approval_for_unattributed_changes": true,
      "allowed_merge_methods": ["merge", "squash", "rebase"]}},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "do_not_enforce_on_create": false,
      "required_status_checks": [
        {"context": "Governance"},
        {"context": "Supply chain audit"},
        {"context": "Rust / ubuntu-latest"},
        {"context": "Rust / windows-latest"},
        {"context": "Node / ubuntu-latest"},
        {"context": "Node / windows-latest"},
        {"context": "Release qualification / windows-latest"},
        {"context": "Relay container / ubuntu-latest"},
        {"context": "Orcel review gate", "integration_id": APP_ID}
      ]}}
  ]
}
JSON
```

Verify (expect the entry with your App ID, and no `Alibaba OCR Delegation`):

```sh
gh api repos/TheHalfMoon/Orcel/rulesets/24456712 \
  --jq '.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks'
```

Then require the authority in the workflow too. From now on, a missing client ID or key fails the publish job loudly
instead of skipping it. The value is a plain flag, not a secret, so it is a repository variable; it does not start with
`REVIEW_AUTHORITY_`, so A7's repository-level check still holds:

```sh
gh variable set REVIEW_GATE_APP_REQUIRED --repo TheHalfMoon/Orcel --body true
gh variable list --repo TheHalfMoon/Orcel
```

Pull requests whose last gate run happened before B carry no App check yet; pushing to them, or re-running their "Review
gate" run, gives them one.

**Qualification Q2, the negative control (after C).** Open a draft pull request from a branch of this repository that (1)
removes the gate's request workflow in that branch, so the real gate does not run for it, and (2) adds a workflow on
`pull_request` with `checks: write` that creates a successful check run named `Orcel review gate` with `GITHUB_TOKEN`, and
a second job that names `environment: review-authority`. An engineering session can prepare the branch when asked, but
**the founder opens the pull request and checks the results from the founder's own admin account, in a browser**. Agent
sessions act through the founder's `gh` login, so a result an agent reports is not independent evidence. Expect:

- the job naming the environment does not start; the run reports that the branch is not allowed to deploy to
  `review-authority`;
- a check run named `Orcel review gate` exists on the head, but its `app.id` is 15368 (GitHub Actions), not the App ID
  (the command from Q1 shows it);
- the pull request still lists `Orcel review gate` as a required check that has not been reported, and
  `gh pr view <number> --repo TheHalfMoon/Orcel --json mergeStateStatus --jq .mergeStateStatus` is `BLOCKED`.

Then close the pull request without merging and delete its branch. Record the run URL and the three observations on this
change's follow-up pull request. If any expectation fails, restore `Alibaba OCR Delegation` in the ruleset (the body from
`ruleset-before.json`) and stop: the design's assumption is wrong.

### D. Remove the old status path (a follow-up pull request)

After C and Q2, an engineering session removes the `pending` job and the commit status step of `publish`, and the
`statuses: write` permission, in one reviewed pull request, together with the tests that pin them. Until then the commit
status is still posted but no longer required; it is harmless. The context name `Alibaba OCR Delegation` then disappears
from the repository.

## Rotation, revocation, recovery and audit

**Key rotation** (every six months, when someone who had the key leaves, or on any suspicion):

1. App settings > Private keys > **Generate a private key**. Both keys now work.
2. `gh secret set REVIEW_AUTHORITY_PRIVATE_KEY --env review-authority --repo TheHalfMoon/Orcel < "<new .pem>"`, then
   delete the local file.
3. Push to any open pull request, or re-run its "Review gate" run, and check Q1's command again.
4. Delete the old key in App settings, comparing fingerprints so the new one stays.

**Revocation** (immediate stop): Settings > Applications > Installed GitHub Apps > Orcel Review Authority > Configure >
**Suspend** (https://github.com/settings/installations). Token minting then fails, the publish job fails after the commit
status step, the required check is missing on every new head, and **no pull request can merge**: the gate fails closed.
Deleting every private key has the same effect. Unsuspend, or store a new key, to resume.

**Suspected key compromise:** suspend first; generate a new key and delete every old one; store the new key; unsuspend.
Then list the App's check runs created during the exposure window and compare each against a "Review gate" run on main
(the `details_url` must be a run of `.github/workflows/review-gate.yml`); review every merge in that window.

**Recovery when the App or Actions is down:** merges stop. There is no bypass and none should be added: the ruleset has
no bypass actors, and adding one, or removing the required check, is a founder decision recorded in its own governance
note. When the service is back, re-run the failed "Review gate" run ("Re-run failed jobs" re-runs `publish`, which mints a
fresh token), or push to the pull request. If the environment secret was lost or emptied, the check is missing. Before C
the two steps are skipped; after C, with `REVIEW_GATE_APP_REQUIRED` set, the publish job fails with an error. Either
way, store the key again (A6).

**Audit evidence:**

- every check run shows its creating App: `app.id` and `app.slug` in the check-runs API, and the App's name and icon in
  the pull request's checks list; its `details_url` is the "Review gate" run that decided it;
- every publish job records a deployment to `review-authority` (repository > Deployments), with the run and the main
  commit it ran from;
- the App's keys, installation and permission changes appear in the owner's security log
  (https://github.com/settings/security-log, filter by the App's name); environment and ruleset changes appear in the
  repository's settings history and the ruleset's history (repository Settings > Rules > Rulesets > the ruleset >
  History);
- the static half of the negative control is `apps/orcel-mcp/src/review-process.test.ts` ("only the review gate's publish
  job enters the review-authority environment or reads a secret"): no other workflow names the environment, its variable
  or its key, uses the token action, reads a secret or chooses an environment by expression; no other job of the gate
  does; and the publish job reads no artifact or cache and decides from `needs.checks.result`. GitHub's deployment branch
  rule, not the test, is what stops a pull request's own workflow; Q2 is the live proof.

## What it does not do

- It does not change what the gate decides, and it is still not a content review (Diffcipline section 10).
- It binds the check to main's `review-gate.yml`. A change to that file still takes effect only after it is reviewed and
  merged, so changes to it, to the environment and to the App stay governance-sensitive.
- Repository administrators can edit the environment, the App and the ruleset. That is the founder alone today.
- **The authority is only as strong as the founder's `gh` token.** Agent sessions hold that token, and with it they could
  change the environment, the ruleset, the App or the variables. A narrower token for agent sessions is future work.
- **The control depends on GitHub features that vary by plan and visibility.** It needs environment deployment branch
  rules and environment secrets for this repository. GitHub offers both on every public repository; for a private
  repository they depend on the plan. After any change of the repository's visibility or of the owner's plan, re-run A4
  and Q2 before relying on the gate again.
