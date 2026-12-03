// The founder decision effective 2026-11-23
// (docs/governance/2026-11-23-jev-retirement.md): Jev is no longer a review
// gate, the Alibaba OCR gate and its fork refusal stay and gain the range check
// (review-range.test.ts), and past Jev evidence stays as recorded.
// Since 2026-12-03 (docs/governance/2026-12-03-trusted-review-gate.md) that
// gate is the trusted workflow_run gate: review-gate-request.yml only triggers
// it, and review-gate.yml, always main's version, checks the exact head and
// posts the "Alibaba OCR Delegation" status. Its decision logic has its own
// tests (.github/scripts/review-gate-decision.test.mjs, in Governance).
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
  }
  assert.equal(stripComments(gate).split(CONTEXT).length - 1, 2);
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
        "concurrency:\n  group: review-gate-${{ github.event.workflow_run.head_sha }}\n  cancel-in-progress: false\n\njobs:\n"
    )
  );
  const jobs = lines.slice(lines.indexOf("jobs:") + 1);
  assert.deepEqual(jobs.filter((line) => /^ {1,3}[^\s#]/.test(line)), ["  pending:", "  decide:", "  publish:"]);
  // Each job's keys, and its permissions exactly: only the publishing jobs can write a status,
  // and they check out nothing.
  const keys = (name: string): string[] => jobOf(name).split("\n").filter((line) => /^ {4}[^\s#]/.test(line)).map((line) => line.trim());
  assert.deepEqual(keys("pending"), ["name: Review gate / pending", "runs-on: ubuntu-latest", "timeout-minutes: 5", "permissions:", "steps:"]);
  assert.deepEqual(keys("decide"), ["name: Review gate / decide", "runs-on: ubuntu-latest", "timeout-minutes: 10", "permissions:", "outputs:", "env:", "steps:"]);
  assert.deepEqual(keys("publish"), ["name: Review gate / publish", "needs: [pending, decide]", "if: always()", "runs-on: ubuntu-latest", "timeout-minutes: 5", "permissions:", "steps:"]);
  assert.ok(jobOf("pending").includes("    permissions:\n      statuses: write\n    steps:\n"));
  assert.ok(jobOf("decide").includes("    permissions:\n      contents: read\n      pull-requests: read\n    outputs:\n"));
  assert.ok(jobOf("publish").includes("    permissions:\n      statuses: write\n    steps:\n"));
  assert.equal(gate.match(/permissions/g)?.length, 4);
  for (const name of ["pending", "publish"]) assert.equal(/\buses\s*:|checkout|\bnode\b|python|\bgit\b/.test(jobOf(name)), false, name);
  // The token reaches three steps only: the two status posts and the pull request lookup.
  assert.equal(code.match(/GH_TOKEN: \$\{\{ github\.token \}\}/g)?.length, 3);
  assert.equal(code.match(/github\s*\.\s*token/g)?.length, 3);
  // secrets.X, secrets['X'], toJSON(secrets), github['token'].
  assert.equal(/secrets|github\s*\[|toJSON|GITHUB_TOKEN|id-token|write-all|read-all/i.test(gate), false);
  assert.equal(/continue-on-error|\|\|\s*(true|:)|set \+e|exit 0/.test(gate), false);
  assert.equal(/GITHUB_(ENV|PATH|OUTPUT)/.test(gate), false);
  assert.equal(/jev|typesafe/i.test(gate), false);
  assert.equal(existsSync(join(repo, ".github", "scripts", "jev-exact-diff.mjs")), false);
  // Two conditions in the whole file, however their key is written: the evidence is uploaded,
  // and the verdict is written, whatever happened.
  assert.deepEqual(gate.match(/^[\s-]*["']?if["']?\s*:.*$/gm), ["        if: always()", "    if: always()"]);
  const uses = gate.match(/^.*\buses["']?\s*:.*$/gm) ?? [];
  assert.equal(uses.length, 5);
  for (const line of uses) assert.match(line, /uses: [\w./-]+@[0-9a-f]{40} # v\d+$/);
});

test("the decide job's steps keep their order, run main's scripts only, and read the head as data", () => {
  const job = jobOf("decide");
  const steps = stepsOf(job);
  assert.deepEqual(
    steps.map((step) => /^- id: (.*)$/m.exec(step)?.[1]),
    ["node", "trusted", "find", "base", "range", "install", "candidate", "spec", "upload"]
  );
  const [node, trusted, find, base, range, install, candidate, spec, upload] = steps as [
    string, string, string, string, string, string, string, string, string
  ];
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
  assert.equal(base, whole(
    "id: base",
    checkout,
    "with:",
    "  fetch-depth: 0",
    "  persist-credentials: false",
    "  ref: ${{ steps.find.outputs.base_sha }}",
    "  path: review-range-base"
  ));
  assert.equal(range, whole(
    "id: range",
    "name: Refuse a diff that cannot be reviewed as text",
    "working-directory: review-range-base",
    "env:",
    "  BASE_SHA: ${{ steps.find.outputs.base_sha }}",
    "  HEAD_SHA: ${{ steps.find.outputs.head_sha }}",
    "  PR_NUMBER: ${{ steps.find.outputs.pr_number }}",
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
    "  ref: ${{ steps.find.outputs.head_sha }}",
    "  path: candidate"
  ));
  assert.equal(spec, whole(
    "id: spec",
    "name: Generate deterministic delegation spec",
    "working-directory: candidate",
    "env:",
    "  BASE_SHA: ${{ steps.find.outputs.base_sha }}",
    "  HEAD_SHA: ${{ steps.find.outputs.head_sha }}",
    "  TRUSTED: ${{ github.workspace }}/trusted",
    "shell: bash",
    'run: bash "$TRUSTED/.github/scripts/ocr-delegation-evidence.sh"'
  ));
  assert.equal(upload, whole(
    "id: upload",
    "uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4",
    "if: always()",
    "with:",
    "  name: ocr-delegation-${{ github.event.workflow_run.head_sha }}",
    "  path: |",
    "    /tmp/orcel-ocr-output/ocr-preview.json",
    "    /tmp/orcel-ocr-output/ocr-rules.json",
    "    /tmp/orcel-ocr-output/ocr-evidence.json",
    "  if-no-files-found: error",
    "  retention-days: 14"
  ));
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
  // The candidate's head is used only as a checkout ref and an environment value.
  assert.equal(job.match(/steps\.find\.outputs\.head_sha/g)?.length, 4);

  // The shared scripts the decide job runs, from main's checkout.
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

test("the verdict is success only when decide succeeded, on the exact head, with the required context", () => {
  const [pending] = stepsOf(jobOf("pending"));
  const [publish, ...more] = stepsOf(jobOf("publish"));
  assert.equal(more.length, 0);
  const target = "  TARGET_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}";
  assert.equal(pending, whole(
    "name: Post a pending status on the requested head",
    "env:",
    "  GH_TOKEN: ${{ github.token }}",
    "  REPO: ${{ github.repository }}",
    "  HEAD_SHA: ${{ github.event.workflow_run.head_sha }}",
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
    "name: Post the verdict on the exact head",
    "env:",
    "  GH_TOKEN: ${{ github.token }}",
    "  REPO: ${{ github.repository }}",
    "  RESULT: ${{ needs.decide.result }}",
    "  FAILED_CHECK: ${{ needs.decide.outputs.failed_check }}",
    "  HEAD_SHA: ${{ needs.decide.outputs.head_sha || github.event.workflow_run.head_sha }}",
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
  // The decide job's head output is its validated head and nothing else.
  assert.ok(jobOf("decide").includes("      head_sha: ${{ steps.find.outputs.head_sha }}\n"));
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
