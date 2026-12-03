// The founder decision effective 2026-11-23
// (docs/governance/2026-11-23-jev-retirement.md): Jev is no longer a review
// gate, the Alibaba OCR gate and its fork refusal stay and gain the range check
// (review-range.test.ts), and past Jev evidence stays as recorded.
// Since 2026-12-03 (docs/governance/2026-12-03-trusted-review-gate.md) that
// gate is the trusted workflow_run gate: review-gate-request.yml only triggers
// it, and review-gate.yml, always main's version, validates the pull request,
// checks the exact head and posts the "Alibaba OCR Delegation" status, for a
// validated head only. Its decision logic has its own
// tests (.github/scripts/review-gate-decision.test.mjs, in Governance).
// Since 2026-12-04 (docs/governance/2026-12-04-review-authority-app.md) the
// publish job, and no other job in any workflow, enters the review-authority
// environment and also publishes the verdict as the check run "Orcel review
// gate" with the Orcel Review Authority App's token, once the founder has set
// the App up; the commit status stays until the follow-up removes it.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const read = (path: string): string => readFileSync(join(repo, path), "utf8").replace(/\r\n/g, "\n");

interface Spec {
  id: string;
  state: string;
  scope?: unknown;
  acceptance: unknown;
  done_when?: unknown;
  review?: Record<string, unknown>;
  canonical_evidence?: Record<string, unknown>;
}
const specs = readdirSync(join(repo, ".specgrain", "specs"))
  .filter((name) => name.endsWith(".json"))
  .map((name) => JSON.parse(read(`.specgrain/specs/${name}`)) as Spec);

const CONTEXT = "Alibaba OCR Delegation";
const AUTHORITY_CHECK = "Orcel review gate";
const AUTHORITY_ENV = "review-authority";
const TOKEN_ACTION = "uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0";
const workflows = readdirSync(join(repo, ".github", "workflows")).sort();
const request = read(".github/workflows/review-gate-request.yml");
const gate = read(".github/workflows/review-gate.yml");

const stripComments = (text: string): string => text.split("\n").filter((line) => !/^\s*#/.test(line)).join("\n");

/** A job of the gate, without comment lines: from its key to the next job's. */
function jobOf(name: string): string {
  const code = stripComments(gate);
  const start = code.indexOf(`\n  ${name}:\n`);
  assert.ok(start > 0, name);
  const next = code.slice(start + 1).search(/\n {2}[a-z][\w-]*:\n/);
  return next < 0 ? code.slice(start + 1) : code.slice(start + 1, start + 1 + next + 1);
}

/** A job's steps, as text without comment lines or trailing blank lines. */
function stepsOf(job: string): string[] {
  const start = job.indexOf("\n    steps:\n") + "\n    steps:\n".length;
  return job.slice(start).split(/^ {6}(?=- )/m).filter((step) => step.trim() !== "").map((step) => step.trimEnd());
}

/** A whole step, so no key, environment entry or command can be added unseen. */
const whole = (...lines: string[]): string => `- ${lines.join("\n        ")}`;

const checkout = "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4";

test("no workflow uses pull_request_target, and one workflow alone posts the required context", () => {
  assert.deepEqual(workflows, ["ci.yml", "pages.yml", "release.yml", "review-gate-request.yml", "review-gate.yml"]);
  assert.equal(existsSync(join(repo, ".github", "workflows", "review-gates.yml")), false);
  for (const name of workflows) {
    const code = stripComments(read(`.github/workflows/${name}`));
    assert.equal(/pull_request_target/.test(code), false, name);
    assert.equal(/\bworkflow_run\b/.test(code), name === "review-gate.yml", name);
    // No job and no other step carries the required context's name.
    assert.equal(code.includes(CONTEXT), name === "review-gate.yml", name);
    assert.equal(code.includes(AUTHORITY_CHECK), name === "review-gate.yml", name);
  }
  assert.equal(stripComments(gate).split(CONTEXT).length - 1, 2);
  assert.equal(stripComments(gate).split(AUTHORITY_CHECK).length - 1, 1);
  assert.equal(/name: ["']?Alibaba OCR Delegation/.test(gate), false);
});

test("the request workflow is only a trigger: no permission, no checkout, no candidate code", () => {
  assert.equal(
    stripComments(request),
    [
      "name: Review gate request",
      "",
      "on:",
      "  pull_request:",
      "    branches: [main]",
      "    types: [opened, synchronize, reopened, edited]",
      "",
      "permissions: {}",
      "",
      "jobs:",
      "  request:",
      "    name: Review gate request",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 2",
      "    steps:",
      "      - name: Record the request",
      "        env:",
      "          PR_NUMBER: ${{ github.event.pull_request.number }}",
      "          HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
      "        shell: bash",
      '        run: echo "Review gate requested for pull request $PR_NUMBER at $HEAD_SHA"',
      ""
    ].join("\n")
  );
});

test("the trusted gate runs main's version on workflow_run, with each job's permissions and no secret", () => {
  const code = stripComments(gate);
  const lines = gate.split("\n");
  assert.deepEqual(lines.filter((line) => /^[^\s#]/.test(line)), ["name: Review gate", "on:", "permissions: {}", "concurrency:", "jobs:"]);
  assert.ok(
    code.startsWith(
      "name: Review gate\n\non:\n  workflow_run:\n    workflows: [\"Review gate request\"]\n    types: [completed]\n\n" +
        "permissions: {}\n\n" +
        "concurrency:\n  group: review-gate-${{ github.event.workflow_run.head_repository.full_name }}-${{ github.event.workflow_run.head_sha }}\n  cancel-in-progress: false\n\njobs:\n"
    )
  );
  const jobs = lines.slice(lines.indexOf("jobs:") + 1);
  assert.deepEqual(jobs.filter((line) => /^ {1,3}[^\s#]/.test(line)), ["  validate:", "  pending:", "  checks:", "  publish:"]);
  // Each job's keys, and its permissions exactly: only the publishing jobs can write a status,
  // they check out nothing, and they run only after validate succeeded.
  const keys = (name: string): string[] => jobOf(name).split("\n").filter((line) => /^ {4}[^\s#]/.test(line)).map((line) => line.trim());
  assert.deepEqual(keys("validate"), ["name: Review gate / validate", "runs-on: ubuntu-latest", "timeout-minutes: 5", "permissions:", "outputs:", "steps:"]);
  assert.deepEqual(keys("pending"), ["name: Review gate / pending", "needs: validate", "runs-on: ubuntu-latest", "timeout-minutes: 5", "permissions:", "steps:"]);
  assert.deepEqual(keys("checks"), ["name: Review gate / checks", "needs: validate", "runs-on: ubuntu-latest", "timeout-minutes: 10", "permissions:", "outputs:", "env:", "steps:"]);
  assert.deepEqual(keys("publish"), [
    "name: Review gate / publish",
    "needs: [validate, pending, checks]",
    "if: always() && needs.validate.result == 'success'",
    "runs-on: ubuntu-latest",
    "timeout-minutes: 5",
    `environment: ${AUTHORITY_ENV}`,
    "permissions:",
    "env:",
    "steps:"
  ]);
  assert.ok(jobOf("validate").includes("    permissions:\n      contents: read\n      pull-requests: read\n    outputs:\n"));
  assert.ok(jobOf("pending").includes("    permissions:\n      statuses: write\n    steps:\n"));
  assert.ok(jobOf("checks").includes("    permissions:\n      contents: read\n    outputs:\n"));
  assert.ok(jobOf("publish").includes([
    "    environment: review-authority",
    "    permissions:",
    "      statuses: write",
    "    env:",
    "      AUTHORITY_CONFIGURED: ${{ vars.REVIEW_AUTHORITY_CLIENT_ID != '' && secrets.REVIEW_AUTHORITY_PRIVATE_KEY != '' }}",
    "      AUTHORITY_REQUIRED: ${{ vars.REVIEW_GATE_APP_REQUIRED == 'true' }}",
    "    steps:",
    ""
  ].join("\n")));
  assert.equal(gate.match(/permissions/g)?.length, 5);
  assert.equal(gate.match(/statuses: write/g)?.length, 2);
  for (const name of ["pending", "publish"]) {
    // The publish job's one action is the pinned token action; neither job checks anything out.
    const job = jobOf(name).replace(`        ${TOKEN_ACTION}\n`, "");
    assert.equal(/\buses\s*:|checkout|\bnode\b|python|\bgit\b|cache|artifact/.test(job), false, name);
  }
  assert.equal(jobOf("publish").split(TOKEN_ACTION).length - 1, 1);
  // The token reaches three steps only: the two status posts and the pull request lookup.
  assert.equal(code.match(/GH_TOKEN: \$\{\{ github\.token \}\}/g)?.length, 3);
  assert.equal(code.match(/github\s*\.\s*token/g)?.length, 3);
  assert.equal(/github\.token/.test(jobOf("checks")), false);
  // secrets.X, secrets['X'], toJSON(secrets), github['token']: the one secret is the App's key,
  // named twice in the publish job (the boolean and the token step) and nowhere else.
  assert.equal(gate.match(/secrets/gi)?.length, 2);
  assert.equal(jobOf("publish").match(/\$\{\{[^}]*secrets\.REVIEW_AUTHORITY_PRIVATE_KEY[^}]*\}\}/g)?.length, 2);
  assert.equal(/github\s*\[|toJSON|GITHUB_TOKEN|id-token|write-all|read-all/i.test(gate), false);
  assert.equal(/continue-on-error|\|\|\s*(true|:)|set \+e|exit 0/.test(gate), false);
  assert.equal(/GITHUB_(ENV|PATH|OUTPUT)/.test(gate), false);
  assert.equal(/jev|typesafe/i.test(gate), false);
  assert.equal(existsSync(join(repo, ".github", "scripts", "jev-exact-diff.mjs")), false);
  // Five conditions in the whole file, however their key is written: the evidence is uploaded
  // whatever happened, the verdict is written whatever the checks did, for a validated head, a
  // required but unconfigured authority fails the job, and the review authority's two steps run
  // once its client ID and key are in the environment.
  assert.deepEqual(gate.match(/^[\s-]*["']?if["']?\s*:.*$/gm), [
    "        if: always()",
    "    if: always() && needs.validate.result == 'success'",
    "        if: env.AUTHORITY_REQUIRED == 'true' && env.AUTHORITY_CONFIGURED != 'true'",
    "        if: env.AUTHORITY_CONFIGURED == 'true'",
    "        if: env.AUTHORITY_CONFIGURED == 'true'"
  ]);
  const uses = gate.match(/^.*\buses["']?\s*:.*$/gm) ?? [];
  assert.equal(uses.length, 8);
  for (const line of uses) assert.match(line, /uses: [\w./-]+@[0-9a-f]{40} # v\d+(\.\d+){0,2}$/);
});

test("nothing is posted for a head the validate job did not validate", () => {
  // The event's head and head repository appear only in the concurrency group: never as a status target, a
  // checkout ref, an artifact name or an environment value.
  const code = stripComments(gate);
  assert.equal(code.split("github.event.workflow_run.head_sha").length - 1, 1);
  assert.equal(code.split("github.event.workflow_run.head_repository").length - 1, 1);
  assert.ok(code.includes("  group: review-gate-${{ github.event.workflow_run.head_repository.full_name }}-${{ github.event.workflow_run.head_sha }}\n"));
  assert.equal(/workflow_run\.(head_sha|head_commit|head_branch|pull_requests|head_repository)/.test(code.replace("  group: review-gate-${{ github.event.workflow_run.head_repository.full_name }}-${{ github.event.workflow_run.head_sha }}\n", "")), false);
  // Both status posts take the head from validate's output, and both jobs need validate.
  for (const name of ["pending", "publish"]) {
    const job = jobOf(name);
    assert.equal(job.match(/statuses\/\$HEAD_SHA/g)?.length, 1, name);
    assert.ok(job.includes("          HEAD_SHA: ${{ needs.validate.outputs.head_sha }}\n"), name);
    // Every HEAD_SHA in the job is validate's.
    const posts = name === "publish" ? 2 : 1;
    assert.equal(job.match(/HEAD_SHA:/g)?.length, posts, name);
    assert.equal(job.match(/HEAD_SHA: \$\{\{ needs\.validate\.outputs\.head_sha \}\}\n/g)?.length, posts, name);
    assert.match(job, /^ {4}needs: (validate|\[validate, pending, checks\])$/m, name);
  }
  // pending runs only after validate succeeded (no condition of its own), and publish only
  // when validate's result is success: a refusal there skips both, so nothing is posted.
  assert.equal(/^ {4}if:/m.test(jobOf("pending")), false);
  assert.match(jobOf("publish"), /^ {4}if: always\(\) && needs\.validate\.result == 'success'$/m);
  // validate's outputs are its decision script's outputs and nothing else.
  assert.ok(jobOf("validate").includes([
    "    outputs:",
    "      pr_number: ${{ steps.find.outputs.pr_number }}",
    "      base_sha: ${{ steps.find.outputs.base_sha }}",
    "      head_sha: ${{ steps.find.outputs.head_sha }}",
    "    steps:"
  ].join("\n")));
  // Exactly two status posts and one check run in the whole file; the check run names validate's head.
  assert.equal(code.match(/gh api --method POST/g)?.length, 3);
  assert.equal(code.match(/repos\/\$REPO\/statuses\//g)?.length, 2);
  assert.equal(code.match(/repos\/\$REPO\/check-runs/g)?.length, 1);
  assert.equal(code.match(/head_sha="\$HEAD_SHA"/g)?.length, 1);
});

test("the validate job finds the pull request with main's script and nothing else", () => {
  const steps = stepsOf(jobOf("validate"));
  assert.deepEqual(steps.map((step) => /^- id: (.*)$/m.exec(step)?.[1]), ["node", "trusted", "find"]);
  const [node, trusted, find] = steps as [string, string, string];
  assert.equal(node, whole("id: node", "uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4", "with:", '  node-version: "24"'));
  assert.equal(trusted, whole("id: trusted", checkout, "with:", "  persist-credentials: false", "  ref: ${{ github.sha }}", "  path: trusted"));
  assert.equal(find, whole(
    "id: find",
    "name: Find the pull request and refuse a fork, a stale head, another base or a closed one",
    "env:",
    "  GH_TOKEN: ${{ github.token }}",
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  test "$GITHUB_REF" = "refs/heads/main"',
    "  node trusted/.github/scripts/review-gate-decision.mjs"
  ));
});

test("the checks job's steps keep their order, run main's scripts only, and read the head as data", () => {
  const job = jobOf("checks");
  const steps = stepsOf(job);
  assert.deepEqual(
    steps.map((step) => /^- id: (.*)$/m.exec(step)?.[1]),
    ["node", "trusted", "base", "range", "install", "candidate", "spec", "upload"]
  );
  const [node, trusted, base, range, install, candidate, spec, upload] = steps as [
    string, string, string, string, string, string, string, string
  ];
  assert.equal(node, whole("id: node", "uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4", "with:", '  node-version: "24"'));
  assert.equal(trusted, whole("id: trusted", checkout, "with:", "  persist-credentials: false", "  ref: ${{ github.sha }}", "  path: trusted"));
  assert.equal(base, whole(
    "id: base",
    checkout,
    "with:",
    "  fetch-depth: 0",
    "  persist-credentials: false",
    "  ref: ${{ needs.validate.outputs.base_sha }}",
    "  path: review-range-base"
  ));
  assert.equal(range, whole(
    "id: range",
    "name: Refuse a diff that cannot be reviewed as text",
    "working-directory: review-range-base",
    "env:",
    "  BASE_SHA: ${{ needs.validate.outputs.base_sha }}",
    "  HEAD_SHA: ${{ needs.validate.outputs.head_sha }}",
    "  PR_NUMBER: ${{ needs.validate.outputs.pr_number }}",
    "  MAIN_SHA: ${{ github.sha }}",
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  test "$(git rev-parse HEAD)" = "$BASE_SHA"',
    '  git merge-base --is-ancestor "$BASE_SHA" "$MAIN_SHA"',
    '  git fetch --no-tags origin "refs/pull/$PR_NUMBER/head"',
    '  test "$(git rev-parse FETCH_HEAD)" = "$HEAD_SHA"',
    '  node "$GITHUB_WORKSPACE/trusted/.github/scripts/check-review-range.mjs" "$BASE_SHA" "$HEAD_SHA" .'
  ));
  assert.equal(install, whole(
    "id: install",
    "name: Install checksum-pinned OpenCodeReview before candidate checkout",
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  curl --fail --location --silent --show-error "$OCR_URL" --output "$OCR_BIN"',
    '  echo "$OCR_SHA256  $OCR_BIN" | sha256sum --check --status',
    '  chmod 700 "$OCR_BIN"',
    '  mkdir -m 700 "$OCR_OUT"',
    '  "$OCR_BIN" --version'
  ));
  assert.equal(candidate, whole(
    "id: candidate",
    checkout,
    "with:",
    "  fetch-depth: 0",
    "  persist-credentials: false",
    "  ref: ${{ needs.validate.outputs.head_sha }}",
    "  path: candidate"
  ));
  assert.equal(spec, whole(
    "id: spec",
    "name: Generate deterministic delegation spec",
    "working-directory: candidate",
    "env:",
    "  BASE_SHA: ${{ needs.validate.outputs.base_sha }}",
    "  HEAD_SHA: ${{ needs.validate.outputs.head_sha }}",
    "  TRUSTED: ${{ github.workspace }}/trusted",
    "shell: bash",
    'run: bash "$TRUSTED/.github/scripts/ocr-delegation-evidence.sh"'
  ));
  assert.equal(upload, whole(
    "id: upload",
    "uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4",
    "if: always()",
    "with:",
    "  name: ocr-delegation-${{ needs.validate.outputs.head_sha }}",
    "  path: |",
    "    /tmp/orcel-ocr-output/ocr-preview.json",
    "    /tmp/orcel-ocr-output/ocr-rules.json",
    "    /tmp/orcel-ocr-output/ocr-evidence.json",
    "  if-no-files-found: error",
    "  retention-days: 14"
  ));
  // The job's outputs: only the label of the first step that did not succeed, for the
  // verdict's description. The verdict itself reads the job's result, never this.
  assert.ok(job.includes([
    "    outputs:",
    "      failed_check: ${{ " + [
      "steps.node.outcome != 'success' && 'setup'",
      "steps.trusted.outcome != 'success' && 'main checkout'",
      "steps.base.outcome != 'success' && 'base checkout'",
      "steps.range.outcome != 'success' && 'range check'",
      "steps.install.outcome != 'success' && 'OCR install'",
      "steps.candidate.outcome != 'success' && 'candidate checkout'",
      "steps.spec.outcome != 'success' && '.opencodereview or OCR evidence'",
      "steps.upload.outcome != 'success' && 'evidence upload'",
      "''"
    ].join(" || ") + " }}",
    "    env:",
    ""
  ].join("\n")));
  assert.equal(stripComments(gate).match(/failed_check/g)?.length, 3);
  // The job's own environment: nothing there steers node, git or bash.
  assert.ok(job.includes([
    "    env:",
    "      OCR_BIN: /tmp/orcel-ocr",
    "      OCR_OUT: /tmp/orcel-ocr-output",
    "      OCR_URL: https://github.com/alibaba/open-code-review/releases/download/v1.12.9/opencodereview-linux-amd64",
    "      OCR_SHA256: 9105c7081b8362a1cb0167f1ddfd1437e147a0e3c9a5af89c03c8859a5b0f0e8",
    "    steps:",
    ""
  ].join("\n")));
  assert.equal(gate.match(/OCR_SHA256/g)?.length, 2);
  // The candidate's head is used only as a checkout ref, an artifact name and environment values.
  assert.equal(job.match(/needs\.validate\.outputs\.head_sha/g)?.length, 4);

  // The shared scripts the checks job runs, from main's checkout.
  const sh = read(".github/scripts/ocr-delegation-evidence.sh");
  assert.match(sh, /^set -euo pipefail$/m);
  assert.match(sh, /^test "\$\(git rev-parse HEAD\)" = "\$HEAD_SHA"$/m);
  assert.match(sh, /^test "\$\(git merge-base "\$BASE_SHA" "\$HEAD_SHA"\)" = "\$BASE_SHA"$/m);
  assert.match(sh, /^if ! git diff --quiet "\$BASE_SHA" "\$HEAD_SHA" -- \.opencodereview; then\n.*\n {2}exit 1\nfi$/m);
  assert.match(sh, /^python3 -I -B "\$TRUSTED\/\.github\/scripts\/ocr-delegation-evidence\.py"$/m);
  assert.equal(/\|\|\s*(true|:)|set \+e|exit 0/.test(sh), false);
  const py = read(".github/scripts/ocr-delegation-evidence.py");
  assert.ok(py.includes('if preview.get("from") != base or preview.get("to") != head or preview.get("merge_base") != base:'));
});

test("the verdict is success only when the checks succeeded, on the validated head, with the required context", () => {
  const [pending, ...pendingMore] = stepsOf(jobOf("pending"));
  const [publish, required, token, authority, ...more] = stepsOf(jobOf("publish"));
  assert.equal(pendingMore.length, 0);
  assert.equal(more.length, 0);
  const target = "  TARGET_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}";
  assert.equal(pending, whole(
    "name: Post a pending status on the validated head",
    "env:",
    "  GH_TOKEN: ${{ github.token }}",
    "  REPO: ${{ github.repository }}",
    "  HEAD_SHA: ${{ needs.validate.outputs.head_sha }}",
    target,
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  [[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]',
    '  gh api --method POST "repos/$REPO/statuses/$HEAD_SHA" \\',
    "    -f state=pending \\",
    `    -f context="${CONTEXT}" \\`,
    '    -f description="Checking this exact head" \\',
    '    -f target_url="$TARGET_URL" > /dev/null'
  ));
  assert.equal(publish, whole(
    "name: Post the verdict on the validated head",
    "env:",
    "  GH_TOKEN: ${{ github.token }}",
    "  REPO: ${{ github.repository }}",
    "  RESULT: ${{ needs.checks.result }}",
    "  FAILED_CHECK: ${{ needs.checks.outputs.failed_check }}",
    "  HEAD_SHA: ${{ needs.validate.outputs.head_sha }}",
    target,
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  [[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]',
    '  if [ "$RESULT" = "success" ]; then',
    "    state=success",
    '    description="Exact head passed: pull request, range check, .opencodereview, OCR evidence"',
    "  else",
    "    state=failure",
    '    description="Refused ($RESULT) at: ${FAILED_CHECK:-a step that did not finish}"',
    "  fi",
    '  gh api --method POST "repos/$REPO/statuses/$HEAD_SHA" \\',
    '    -f state="$state" \\',
    `    -f context="${CONTEXT}" \\`,
    '    -f description="${description:0:140}" \\',
    '    -f target_url="$TARGET_URL" > /dev/null'
  ));
  // Once the founder sets REVIEW_GATE_APP_REQUIRED (step C), a missing client ID or key fails the
  // job instead of skipping the check run.
  assert.equal(required, whole(
    "name: Refuse to finish without the review authority once it is required",
    "if: env.AUTHORITY_REQUIRED == 'true' && env.AUTHORITY_CONFIGURED != 'true'",
    "shell: bash",
    "run: |",
    '  echo "::error::The review authority is required but its client ID or key is missing from the review-authority environment"',
    "  exit 1"
  ));
  assert.equal(stripComments(gate).match(/REVIEW_GATE_APP_REQUIRED/g)?.length, 1);
  // The review authority: a token for this repository with checks: write alone, then one
  // completed check run on validate's head whose conclusion is the checks job's result.
  assert.equal(token, whole(
    "id: authority",
    "name: Mint the review authority token",
    "if: env.AUTHORITY_CONFIGURED == 'true'",
    TOKEN_ACTION,
    "with:",
    "  client-id: ${{ vars.REVIEW_AUTHORITY_CLIENT_ID }}",
    "  private-key: ${{ secrets.REVIEW_AUTHORITY_PRIVATE_KEY }}",
    "  permission-checks: write"
  ));
  assert.equal(authority, whole(
    "name: Publish the verdict as the review authority's check run on the validated head",
    "if: env.AUTHORITY_CONFIGURED == 'true'",
    "env:",
    "  GH_TOKEN: ${{ steps.authority.outputs.token }}",
    "  REPO: ${{ github.repository }}",
    "  RESULT: ${{ needs.checks.result }}",
    "  FAILED_CHECK: ${{ needs.checks.outputs.failed_check }}",
    "  HEAD_SHA: ${{ needs.validate.outputs.head_sha }}",
    target,
    "shell: bash",
    "run: |",
    "  set -euo pipefail",
    '  [[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]',
    '  test -n "$GH_TOKEN"',
    '  if [ "$RESULT" = "success" ]; then',
    "    conclusion=success",
    '    title="Exact head passed"',
    '    summary="Pull request, range check, .opencodereview and OCR evidence passed for $HEAD_SHA."',
    "  else",
    "    conclusion=failure",
    '    title="Refused ($RESULT)"',
    '    summary="Refused at: ${FAILED_CHECK:-a step that did not finish}."',
    "  fi",
    '  gh api --method POST "repos/$REPO/check-runs" \\',
    `    -f name="${AUTHORITY_CHECK}" \\`,
    '    -f head_sha="$HEAD_SHA" \\',
    "    -f status=completed \\",
    '    -f conclusion="$conclusion" \\',
    '    -f details_url="$TARGET_URL" \\',
    '    -f "output[title]=$title" \\',
    '    -f "output[summary]=$summary" > /dev/null'
  ));
  assert.equal(stripComments(gate).match(/steps\.authority\.outputs\.token/g)?.length, 1);
});

// The negative control, static half. GitHub enforces the rest: the environment's deployment
// branch rule admits main alone, so a job that names it from a pull request (ref
// refs/pull/<n>/merge) or another branch does not start, and the ruleset accepts the check
// only from the App's integration_id (docs/governance/2026-12-04-review-authority-app.md,
// with the manual qualification after setup).
test("only the review gate's publish job enters the review-authority environment or reads a secret", () => {
  const environments: string[] = [];
  for (const name of workflows) {
    const code = stripComments(read(`.github/workflows/${name}`));
    // The environment, its variables and its key are named in review-gate.yml alone.
    assert.equal(/review-authority|REVIEW_AUTHORITY|REVIEW_GATE_APP_REQUIRED/i.test(code), name === "review-gate.yml", name);
    // The secrets context (secrets.X, secrets['X'], toJSON(secrets)), not the word in a command.
    assert.equal(/\bsecrets\s*(\.|\[|\))/.test(code), name === "review-gate.yml", name);
    assert.equal(/\bvars\s*\./.test(code), name === "review-gate.yml", name);
    assert.equal(/create-github-app-token/.test(code), name === "review-gate.yml", name);
    for (const line of code.split("\n")) {
      if (/^\s*["']?environment["']?\s*:/.test(line)) environments.push(`${name}: ${line.trim()}`);
    }
    // No environment is chosen by an expression.
    assert.equal(/environment["']?\s*:\s*["']?\$\{\{/.test(code), false, name);
  }
  assert.deepEqual(environments, [
    "pages.yml: environment:",
    "release.yml: environment: release",
    `review-gate.yml: environment: ${AUTHORITY_ENV}`
  ]);
  assert.ok(read(".github/workflows/pages.yml").includes("    environment:\n      name: github-pages\n"));
  for (const job of ["validate", "pending", "checks"]) {
    assert.equal(/review-authority|REVIEW_AUTHORITY|secrets|vars\.|environment/i.test(jobOf(job)), false, job);
  }
  // The publish job reads no artifact or cache and decides from needs.checks.result alone.
  const publish = jobOf("publish");
  assert.equal(/download-artifact|actions\/cache|restore-keys|cache:/.test(publish), false);
  assert.equal(publish.match(/RESULT: \$\{\{ needs\.checks\.result \}\}/g)?.length, 2);
  assert.equal(/needs\.[\w-]+\.outputs\.(?!head_sha|failed_check)/.test(publish), false);
});

test("no open grain requires Jev, and each requires the retained items", () => {
  const open = specs.filter((spec) => spec.state !== "CLOSED");
  assert.ok(open.length > 0);
  for (const spec of open) {
    const review = spec.review ?? {};
    assert.equal(/jev/i.test(JSON.stringify(review)), false, spec.id);
    assert.equal(/jev/i.test(JSON.stringify([spec.scope, spec.acceptance, spec.done_when])), false, spec.id);
    assert.match(String(review.independent_code_review), /^required on each exact head, .*not a GitHub check$/, spec.id);
    assert.equal(review.exact_head_ci, true, spec.id);
    assert.equal(review.rust_and_platform_tests, true, spec.id);
    assert.match(String(review.alibaba_open_code_review), /manual (review of excluded files|exclusions)/, spec.id);
    assert.ok(review.security_review, spec.id);
    assert.match(String(review.adversarial_tests), /^negative and adversarial regression tests/, spec.id);
    assert.equal(review.zero_unresolved_blocking_findings, true, spec.id);
    assert.equal(review.post_merge_verification, true, spec.id);
  }
});

test("Jev evidence of grains closed before the decision stays as recorded", () => {
  const byId = new Map(specs.map((spec) => [spec.id, spec]));
  for (const [id, jev] of [
    ["SG-000009", "PASSED: 20/20 hunks, zero findings, zero blocking findings"],
    ["SG-000010", "PASSED: 46/46 hunks, zero findings, zero blocking findings"]
  ] as const) {
    assert.equal(byId.get(id)?.state, "CLOSED", id);
    assert.equal(byId.get(id)?.canonical_evidence?.jev, jev, id);
  }
  // The 104 grains that had closed with a Jev requirement keep it.
  const required = specs.filter((spec) => spec.review?.jev_semantic_review === true);
  assert.equal(required.length, 104);
  assert.ok(required.every((spec) => spec.state === "CLOSED"));
});

test("the normative review rule says what nothing enforces, and D1 authorizes nothing", () => {
  const rule = read("docs/governance/DIFFCIPLINE.md").replace(/\s+/g, " ");
  for (const text of [
    "Independent code review is a process rule. No GitHub check enforces it",
    "two separate reviews, each with its own record",
    "The required status checks carry no `integration_id`",
    "Who records them: whoever merges the pull request, before merging",
    "It can never authorize a merge, clear a gate, stand in for a review above, or authorize a privileged operation."
  ]) assert.ok(rule.includes(text), text);
  const unenforced = rule.slice(rule.indexOf("**What nothing in the ruleset enforces**"), rule.indexOf("**D1 is optional"));
  for (const text of [
    "independent code review", "targeted security review", "negative and adversarial regression tests",
    "manual review of the files Open Code Review excludes", "zero unresolved blocking findings",
    "resolved review threads", "post-merge verification", "platform jobs that are not required checks",
    "authority service artifact", "that a required check was posted by its own workflow"
  ]) assert.ok(unenforced.includes(text), text);
});
