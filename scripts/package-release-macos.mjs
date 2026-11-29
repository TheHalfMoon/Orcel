#!/usr/bin/env node
// Assembles an Orcel macOS release directory and its manifest.json: the same
// layout and manifest format as the Windows release (scripts/package-release.mjs),
// with this OS's binary names, so the lifecycle installer accepts it
// (orcel_lifecycle::manifest::REQUIRED_FILES).
//
// It is an UNSIGNED development build, not a release: signing, notarization
// and an app bundle are XP-16, which waits on FD-05. The binaries carry only
// the ad-hoc signature the linker gives them on Apple Silicon. The per-user
// install that reads this layout is not activated on macOS yet
// (`host_platform()`); see distribution/macos/README.md.
//
// Usage (on macOS):
//   node scripts/package-release-macos.mjs --out <empty-or-new-dir> --arch <aarch64|x86_64>
//     [--target-dir target/release] [--contain-target-dir apps/orcel-contain/target/release]
//
// --arch is the architecture the binaries were built for; package-dev.sh
// passes the one it names the tarball by (uname -m), so both agree.
//
// Prerequisites: `cargo build --release --locked -p orceld -p orcel-lifecycle`,
// `cargo build --release --locked --bin orcel-contain` in apps/orcel-contain
// (its own workspace, XP-13b), and `npm ci` and `npm run build` for the MCP app.
//
// Payload, all of it manifest files:
// - orcel, orcel-mcp-host, orceld: the lifecycle CLI, the MCP host and the kernel.
// - orcel-contain and its pin orcel-contain.sha256, beside orceld, where orceld
//   looks for both.
// - app/orcel-mcp: the MCP app (scripts/mcp-payload.mjs).
// - bin/orcel-mcp: the launcher for running the folder without an install
//   (distribution/dev/orcel-mcp), which finds orceld one folder up.
// - LICENSE, THIRD_PARTY_NOTICES.txt, README.md.
// The Windows app and the document parser are not in it: neither runs on macOS.

import { stageMcpPayload } from "./mcp-payload.mjs";
import { sha256, workspaceVersion, writeManifest } from "./release-manifest.mjs";
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BINARIES = ["orcel", "orcel-mcp-host", "orceld"];
const ARCHES = ["aarch64", "x86_64"];

function fail(message) {
  console.error(`package-release-macos: ${message}`);
  process.exit(1);
}

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (!value || value.startsWith("--")) fail(`${name} requires a value`);
  return value;
}

function copy(from, to, mode) {
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
  chmodSync(to, mode);
}

if (process.platform !== "darwin") fail("this packages the macOS release and runs on macOS");
if (!process.argv.includes("--arch")) fail("--arch <aarch64|x86_64> is required");
const arch = arg("--arch", "");
if (!ARCHES.includes(arch)) fail(`unsupported architecture ${arch}`);
if (!process.argv.includes("--out")) fail("--out <dir> is required");
const out = resolve(arg("--out", ""));
const targetDir = resolve(repo, arg("--target-dir", "target/release"));
const containTargetDir = resolve(repo, arg("--contain-target-dir", "apps/orcel-contain/target/release"));
const version = workspaceVersion(repo, fail);

if (existsSync(out) && readdirSync(out).length > 0) fail(`${out} must be empty or absent`);
mkdirSync(out, { recursive: true });

for (const binary of BINARIES) {
  const from = join(targetDir, binary);
  if (!existsSync(from)) fail(`missing ${from}; run cargo build --release --locked -p orceld -p orcel-lifecycle first`);
  copy(from, join(out, binary), 0o755);
}
// XP-13b: the contained-tier helper and its pin. orceld resolves both only
// beside its own executable.
const containHelper = join(containTargetDir, "orcel-contain");
if (!existsSync(containHelper)) {
  fail(`missing ${containHelper}; run cargo build --release --locked --bin orcel-contain in apps/orcel-contain first`);
}
copy(containHelper, join(out, "orcel-contain"), 0o755);
writeFileSync(join(out, "orcel-contain.sha256"), `${sha256(join(out, "orcel-contain"))}\n`, { mode: 0o644 });
copy(join(repo, "distribution", "dev", "orcel-mcp"), join(out, "bin", "orcel-mcp"), 0o755);
copy(join(repo, "LICENSE"), join(out, "LICENSE"), 0o644);
copy(join(repo, "distribution", "macos", "README.md"), join(out, "README.md"), 0o644);

stageMcpPayload(repo, out, fail);

execFileSync(
  process.execPath,
  [
    join(repo, "scripts", "third-party-notices.mjs"),
    "--release",
    out,
    "--out",
    join(out, "THIRD_PARTY_NOTICES.txt"),
    "--target",
    `${arch}-apple-darwin`
  ],
  { cwd: repo, stdio: "inherit" }
);

// The same manifest format as the Windows package (scripts/release-manifest.mjs).
const count = writeManifest(out, version, fail);
console.log(`package-release-macos: Orcel ${version} (${arch}, unsigned development build) with ${count} files in ${out}`);
