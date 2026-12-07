#!/usr/bin/env node
// Decides whether the trusted review gate (.github/workflows/review-gate.yml)
// may check a candidate, from the workflow_run event of "Review gate request"
// and the pull request as the API returns it now. The gate runs from main
// only, and this file is read from main's checkout: a pull request cannot
// change the decision that qualifies it
// (docs/governance/2026-12-03-trusted-review-gate.md).
//
// It proceeds only for a pull_request run of review-gate-request.yml (by path,
// not only by name) from this repository whose one pull
// request into main is open, still has the run's head as its head, and comes
// from this repository. Anything else, missing or malformed, refuses.
//
// Usage (in the gate): node review-gate-decision.mjs, with GITHUB_EVENT_PATH,
// GITHUB_REPOSITORY, GITHUB_OUTPUT and GH_TOKEN (pull-requests: read) set.
// Writes pr_number, base_sha and head_sha to GITHUB_OUTPUT and exits 0 only
// when it proceeds. Dependency-free; Node 24.
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const BASE_REF = "main";
export const REQUEST_PATH = ".github/workflows/review-gate-request.yml";
const SHA = /^[0-9a-f]{40}$/;
const REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
// More candidates than this for one head is refused rather than paged through.
const MAX_CANDIDATES = 10;

const refuse = (reason) => ({ proceed: false, reason });
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const isNumber = (value) => Number.isSafeInteger(value) && value > 0;

/** The checks that need no API call: the run itself. Returns a refusal or null. */
export function checkRun(run, thisRepo) {
  if (typeof thisRepo !== "string" || !REPO.test(thisRepo)) return refuse("this repository's name is missing or malformed");
  if (!isObject(run)) return refuse("the event carries no workflow run");
  // workflow_run matches the trigger by name, so a workflow of the same name elsewhere is refused.
  if (run.path !== REQUEST_PATH) return refuse(`the request came from "${String(run.path)}", not from ${REQUEST_PATH}`);
  if (run.event !== "pull_request") return refuse(`the request ran for "${String(run.event)}", not for a pull request`);
  if (typeof run.head_sha !== "string" || !SHA.test(run.head_sha)) return refuse("the run's head is not a commit id");
  const headRepo = isObject(run.head_repository) ? run.head_repository.full_name : undefined;
  if (headRepo !== thisRepo) return refuse("the head is not in this repository: a pull request from a fork stays unqualified");
  return null;
}

/** The pull request numbers the run names; an empty list means the API must be searched by head. */
export function candidateNumbers(run) {
  if (!isObject(run) || !Array.isArray(run.pull_requests)) return [];
  return [...new Set(run.pull_requests.filter(isObject).map((pr) => pr.number).filter(isNumber))];
}

/**
 * The decision. `pulls` are the candidate pull requests as the API returns
 * them now (GET /repos/{repo}/pulls/{number}). Proceeds with the one into main.
 */
export function decide({ run, thisRepo, pulls }) {
  const early = checkRun(run, thisRepo);
  if (early) return early;
  if (!Array.isArray(pulls) || pulls.length === 0) return refuse("no pull request was found for this head");
  if (pulls.length > MAX_CANDIDATES) return refuse("too many pull requests name this head");
  if (!pulls.every(isObject)) return refuse("a pull request record is malformed");
  const here = pulls.filter((pr) => isObject(pr.base) && isObject(pr.base.repo) && pr.base.repo.full_name === thisRepo);
  const intoMain = here.filter((pr) => pr.base.ref === BASE_REF);
  if (intoMain.length === 0) {
    return refuse(here.length === 0 ? "no pull request into this repository names this head" : `the pull request's base is not ${BASE_REF}`);
  }
  if (intoMain.length > 1) return refuse(`more than one pull request into ${BASE_REF} names this head`);
  const [pr] = intoMain;
  if (!isNumber(pr.number)) return refuse("the pull request has no number");
  if (pr.state !== "open") return refuse(`pull request #${pr.number} is ${String(pr.state)}, not open`);
  if (!isObject(pr.head) || typeof pr.head.sha !== "string" || !SHA.test(pr.head.sha)) {
    return refuse(`pull request #${pr.number} has no head commit`);
  }
  if (pr.head.sha !== run.head_sha) {
    return refuse(`pull request #${pr.number} has moved to ${pr.head.sha}; this request is stale and a newer one runs for that head`);
  }
  const prHeadRepo = isObject(pr.head.repo) ? pr.head.repo.full_name : undefined;
  if (prHeadRepo !== thisRepo) return refuse(`pull request #${pr.number} comes from a fork and stays unqualified`);
  if (typeof pr.base.sha !== "string" || !SHA.test(pr.base.sha)) return refuse(`pull request #${pr.number} has no base commit`);
  return { proceed: true, number: pr.number, baseSha: pr.base.sha, headSha: pr.head.sha };
}

async function api(path, token) {
  const root = process.env.GITHUB_API_URL || "https://api.github.com";
  const response = await fetch(`${root}${path}`, {
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "x-github-api-version": "2022-11-28",
      "user-agent": "orcel-review-gate"
    }
  });
  if (!response.ok) throw new Error(`GET ${path}: HTTP ${response.status}`);
  return response.json();
}

async function main() {
  const thisRepo = process.env.GITHUB_REPOSITORY ?? "";
  const token = process.env.GH_TOKEN ?? "";
  const output = process.env.GITHUB_OUTPUT ?? "";
  if (!token || !output || !process.env.GITHUB_EVENT_PATH) throw new Error("GH_TOKEN, GITHUB_OUTPUT and GITHUB_EVENT_PATH are required");
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
  const run = isObject(event) ? event.workflow_run : undefined;
  let decision = checkRun(run, thisRepo);
  if (!decision) {
    let numbers = candidateNumbers(run);
    if (numbers.length === 0) {
      const found = await api(`/repos/${thisRepo}/commits/${run.head_sha}/pulls`, token);
      numbers = Array.isArray(found) ? [...new Set(found.filter(isObject).map((pr) => pr.number).filter(isNumber))] : [];
    }
    const pulls = [];
    for (const number of numbers.slice(0, MAX_CANDIDATES + 1)) pulls.push(await api(`/repos/${thisRepo}/pulls/${number}`, token));
    decision = decide({ run, thisRepo, pulls });
  }
  if (!decision.proceed) {
    console.log(`::error::Review gate refused: ${decision.reason}`);
    process.exitCode = 1;
    return;
  }
  appendFileSync(output, `pr_number=${decision.number}\nbase_sha=${decision.baseSha}\nhead_sha=${decision.headSha}\n`);
  console.log(`Review gate: pull request #${decision.number}, base ${decision.baseSha}, head ${decision.headSha}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.log(`::error::Review gate refused: ${String(error?.message ?? error).slice(0, 500)}`);
    process.exitCode = 1;
  });
}
