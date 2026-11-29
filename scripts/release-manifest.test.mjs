// The manifest both release scripts write (scripts/release-manifest.mjs): the
// format the lifecycle installer verifies, on any OS.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { MANIFEST_SCHEMA, validateRelativePath, writeManifest } from "./release-manifest.mjs";

function failing(message) {
  throw new Error(message);
}

function digest(text) {
  return createHash("sha256").update(text).digest("hex");
}

test("the manifest lists every payload file, sorted, with size and SHA-256", () => {
  const dir = mkdtempSync(join(tmpdir(), "orcel-release-manifest-"));
  try {
    mkdirSync(join(dir, "app", "orcel-mcp", "dist"), { recursive: true });
    mkdirSync(join(dir, "bin"));
    writeFileSync(join(dir, "orceld"), "kernel");
    writeFileSync(join(dir, "orcel"), "cli");
    writeFileSync(join(dir, "bin", "orcel-mcp"), "launcher");
    writeFileSync(join(dir, "app", "orcel-mcp", "dist", "index.js"), "edge");
    writeFileSync(join(dir, "manifest.json"), "an older manifest, replaced and never listed");
    const count = writeManifest(dir, "1.2.3", failing);
    const text = readFileSync(join(dir, "manifest.json"), "utf8");
    assert.ok(text.endsWith("}\n"));
    const manifest = JSON.parse(text);
    assert.equal(count, 4);
    assert.deepEqual(Object.keys(manifest), ["schema", "version", "config_schema", "files"]);
    assert.equal(manifest.schema, MANIFEST_SCHEMA);
    assert.equal(manifest.version, "1.2.3");
    assert.deepEqual(manifest.config_schema, { min: 1, max: 1 });
    assert.deepEqual(manifest.files, [
      { path: "app/orcel-mcp/dist/index.js", size: 4, sha256: digest("edge") },
      { path: "bin/orcel-mcp", size: 8, sha256: digest("launcher") },
      { path: "orcel", size: 3, sha256: digest("cli") },
      { path: "orceld", size: 6, sha256: digest("kernel") }
    ]);
    assert.equal(text, `${JSON.stringify(manifest, null, 2)}\n`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("paths the installer refuses are refused here too", () => {
  for (const path of ["", "/orceld", "a//b", "./a", "a/../b", "a.", "a ", "a:b", "a\\b", "CON", "nul.txt", "COM1", "lpt9.log", "é"]) {
    assert.notEqual(validateRelativePath(path), null, JSON.stringify(path));
  }
  assert.notEqual(validateRelativePath("x".repeat(201)), null);
  for (const path of ["orceld", "app/orcel-mcp/dist/index.js", "bin/orcel-mcp", "orcel-contain.sha256", "CONSOLE"]) {
    assert.equal(validateRelativePath(path), null, path);
  }
});

test("a link in the payload fails the manifest", { skip: process.platform === "win32" && "links need a privilege on Windows" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "orcel-release-manifest-link-"));
  try {
    writeFileSync(join(dir, "orceld"), "kernel");
    symlinkSync("orceld", join(dir, "alias"));
    assert.throws(() => writeManifest(dir, "1.2.3", failing), /must not contain links/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
