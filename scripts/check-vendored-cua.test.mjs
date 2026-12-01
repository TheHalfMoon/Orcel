import assert from "node:assert/strict";
import test from "node:test";
import { applyFixturePatches } from "./check-vendored-cua.mjs";

const UPSTREAM = "1".repeat(40);
const PATCHED = "2".repeat(40);
const OTHER = "3".repeat(40);
const PATH = "apps/x/package-lock.json";
const record = { path: PATH, upstream_blob_sha: UPSTREAM, patched_blob_sha: PATCHED, upstream_mode: "100644" };

function run({ sha = PATCHED, patchedFiles = [record], notes = `notes: ${PATH}`, own, files } = {}) {
  const map = files ?? new Map([[PATH, { mode: "100644", sha }]]);
  const errors = [];
  applyFixturePatches({ prefix: "t/", files: map, patchedFiles, notes, notesName: "ORCEL.md", own, errors });
  return { errors, map };
}

test("a recorded patch passes and the upstream blob goes back for the tree rebuild", () => {
  const { errors, map } = run();
  assert.deepEqual(errors, []);
  assert.equal(map.get(PATH).sha, UPSTREAM);
});

test("an unrecorded change is left in place so the tree check fails", () => {
  const { errors, map } = run({ patchedFiles: [] });
  assert.deepEqual(errors, []);
  assert.equal(map.get(PATH).sha, PATCHED);
});

test("a patched blob that does not match the record fails", () => {
  const { errors } = run({ sha: OTHER });
  assert.equal(errors.length, 1);
  assert.match(errors[0], /is not the recorded patched blob/);
});

test("a patched file identical to upstream fails", () => {
  const { errors } = run({ sha: UPSTREAM, patchedFiles: [{ ...record, patched_blob_sha: UPSTREAM }] });
  assert.match(errors.join("\n"), /identical to upstream/);
});

test("a patched file missing from the notes fails", () => {
  const { errors } = run({ notes: "nothing here" });
  assert.match(errors.join("\n"), /not named in ORCEL\.md/);
});

test("a record without blob ids, an absent file, a duplicate or an Orcel-owned file fails", () => {
  assert.match(run({ patchedFiles: [{ path: PATH }] }).errors.join("\n"), /upstream_blob_sha/);
  assert.match(run({ patchedFiles: [{ ...record, patched_blob_sha: undefined }] }).errors.join("\n"), /patched_blob_sha/);
  assert.match(run({ files: new Map() }).errors.join("\n"), /absent/);
  assert.match(run({ patchedFiles: [record, record] }).errors.join("\n"), /more than once/);
  assert.match(run({ own: new Set([PATH]) }).errors.join("\n"), /Orcel-owned/);
});
