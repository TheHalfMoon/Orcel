// The trusted review gate's decision (review-gate-decision.mjs): positive and
// negative controls. Run by the Governance job: node --test on this file.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { candidateNumbers, checkRun, decide } from "./review-gate-decision.mjs";

const REPO = "TheHalfMoon/Orcel";
const HEAD = "a".repeat(40);
const BASE = "b".repeat(40);
const MOVED = "c".repeat(40);

const run = (overrides = {}) => ({
  event: "pull_request",
  path: ".github/workflows/review-gate-request.yml",
  head_sha: HEAD,
  head_repository: { full_name: REPO },
  pull_requests: [{ number: 7 }],
  ...overrides
});
const pr = (overrides = {}) => ({
  number: 7,
  state: "open",
  head: { sha: HEAD, repo: { full_name: REPO } },
  base: { ref: "main", sha: BASE, repo: { full_name: REPO } },
  ...overrides
});
const refused = (decision, pattern) => {
  assert.equal(decision.proceed, false, JSON.stringify(decision));
  assert.match(decision.reason, pattern);
};

test("a same-repository pull request into main at its current head proceeds", () => {
  assert.deepEqual(decide({ run: run(), thisRepo: REPO, pulls: [pr()] }), {
    proceed: true,
    number: 7,
    baseSha: BASE,
    headSha: HEAD
  });
  // Found by a head search (empty payload list), and beside a pull request into another base.
  const other = pr({ number: 8, base: { ref: "release", sha: BASE, repo: { full_name: REPO } } });
  assert.equal(decide({ run: run({ pull_requests: [] }), thisRepo: REPO, pulls: [other, pr()] }).proceed, true);
});

test("a pull request from a fork is refused", () => {
  refused(decide({ run: run({ head_repository: { full_name: "someone/Orcel" } }), thisRepo: REPO, pulls: [pr()] }), /fork/);
  refused(decide({ run: run({ head_repository: null }), thisRepo: REPO, pulls: [pr()] }), /fork/);
  // The run says this repository, the pull request says a fork.
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ head: { sha: HEAD, repo: { full_name: "someone/Orcel" } } })] }), /fork/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ head: { sha: HEAD, repo: null } })] }), /fork/);
});

test("a head that has moved is stale and refused", () => {
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ head: { sha: MOVED, repo: { full_name: REPO } } })] }), /stale/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ head: { sha: "", repo: { full_name: REPO } } })] }), /no head commit/);
});

test("a pull request whose base is not main is refused", () => {
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ base: { ref: "develop", sha: BASE, repo: { full_name: REPO } } })] }), /base is not main/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ base: { ref: "main", sha: BASE, repo: { full_name: "someone/Orcel" } } })] }), /no pull request into this repository/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ base: { ref: "main", sha: "main", repo: { full_name: REPO } } })] }), /no base commit/);
});

test("a closed or merged pull request is refused", () => {
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ state: "closed" })] }), /closed, not open/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ state: undefined })] }), /not open/);
});

test("a missing pull request or an empty or malformed payload is refused", () => {
  refused(decide({ run: run(), thisRepo: REPO, pulls: [] }), /no pull request was found/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: undefined }), /no pull request was found/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [null] }), /malformed/);
  refused(decide({ run: undefined, thisRepo: REPO, pulls: [pr()] }), /no workflow run/);
  refused(decide({ run: {}, thisRepo: REPO, pulls: [pr()] }), /not from/);
  refused(decide({ run: run({ head_sha: "HEAD" }), thisRepo: REPO, pulls: [pr()] }), /not a commit id/);
  refused(decide({ run: run(), thisRepo: "", pulls: [pr()] }), /repository's name/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr({ number: "7" })] }), /no number/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: [pr(), pr({ number: 9 })] }), /more than one/);
  refused(decide({ run: run(), thisRepo: REPO, pulls: Array.from({ length: 11 }, (_, i) => pr({ number: i + 1 })) }), /too many/);
  assert.deepEqual(candidateNumbers(run({ pull_requests: [] })), []);
  assert.deepEqual(candidateNumbers(run({ pull_requests: undefined })), []);
  assert.deepEqual(candidateNumbers(run({ pull_requests: [{ number: 3 }, { number: 3 }, { number: -1 }, null, { number: "4" }] })), [3]);
});

test("a run of another workflow file, even one with the request's name, is refused", () => {
  for (const path of [
    ".github/workflows/other.yml",
    ".github/workflows/review-gate-request.yaml",
    "./.github/workflows/review-gate-request.yml",
    ".github/workflows/review-gate-request.yml ",
    ".github/workflows/sub/review-gate-request.yml",
    "",
    undefined
  ]) {
    refused(decide({ run: run({ path }), thisRepo: REPO, pulls: [pr()] }), /not from \.github\/workflows\/review-gate-request\.yml/);
  }
});

test("a run for another event than pull_request is refused", () => {
  for (const event of ["push", "pull_request_target", "workflow_dispatch", "schedule", undefined]) {
    refused(decide({ run: run({ event }), thisRepo: REPO, pulls: [pr()] }), /not for a pull request/);
  }
  assert.equal(checkRun(run(), REPO), null);
});

test("the command refuses when the run is refused or the lookup fails, and writes no output", () => {
  const script = join(dirname(fileURLToPath(import.meta.url)), "review-gate-decision.mjs");
  const dir = mkdtempSync(join(tmpdir(), "orcel-review-gate-"));
  const output = join(dir, "output");
  writeFileSync(output, "");
  const cases = [
    { workflow_run: run({ event: "push" }) },
    { workflow_run: run({ head_repository: { full_name: "someone/Orcel" } }) },
    {},
    // A run that passes on its own, with the API unreachable: a lookup that fails refuses.
    { workflow_run: run() },
    { workflow_run: run({ pull_requests: [] }) }
  ];
  for (const event of cases) {
    const path = join(dir, "event.json");
    writeFileSync(path, JSON.stringify(event));
    const result = spawnSync(process.execPath, [script], {
      encoding: "utf8",
      // An unreachable API: a refusal here must not depend on the network.
      env: { PATH: process.env.PATH, GITHUB_EVENT_PATH: path, GITHUB_REPOSITORY: REPO, GITHUB_OUTPUT: output, GH_TOKEN: "unused", GITHUB_API_URL: "http://127.0.0.1:9" }
    });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /^::error::Review gate refused: /);
  }
  // Missing environment fails closed too.
  const bare = spawnSync(process.execPath, [script], { encoding: "utf8", env: { PATH: process.env.PATH } });
  assert.equal(bare.status, 1);
  assert.equal(readFileSync(output, "utf8"), "");
});
