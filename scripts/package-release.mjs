#!/usr/bin/env node
// Assembles a Orcel Windows release directory and its manifest.json.
//
// Usage:
//   node scripts/package-release.mjs --out <empty-or-new-dir> [--target-dir target/release]
//     [--contain-target-dir apps/orcel-contain/target/release]
//     [--doc-parser-target-dir apps/orcel-doc-parser/target/release]
//
// Prerequisites: `cargo build --release -p orceld -p orcel-lifecycle` on
// Windows, `cargo build --release --locked --bin orcel-contain` in
// apps/orcel-contain (its own workspace, XP-13b), and `npm run build` for the
// MCP app. The helper ships beside orceld.exe with its pin,
// orcel-contain.sha256, which orceld reads to pin it (both are manifest
// files, so the installer verifies them too). F5 slice 1 (founder decision 7
// of 2026-11-14, prep/F5_SPREADSHEET_JOURNEY.md): the confined document
// parser ships the same way, built by `cargo build --release --locked --bin
// orcel-doc-parser` in apps/orcel-doc-parser (its own workspace), beside
// orceld.exe with its pin, orcel-doc-parser.sha256. No release build calls
// it yet (release_blocker_sweep.rs,
// the_shipped_document_parser_has_no_release_caller). The script copies only runtime
// payload (no tests, type declarations, or source maps), installs the MCP
// app's production dependencies, and writes a manifest whose paths satisfy
// the same rules the installer enforces.

import { stageMcpPayload } from "./mcp-payload.mjs";
import { sha256, workspaceVersion, writeManifest } from "./release-manifest.mjs";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BINARIES = ["orcel.exe", "orcel-mcp-host.exe", "orceld.exe"];

function fail(message) {
  console.error(`package-release: ${message}`);
  process.exit(1);
}

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (!value || value.startsWith("--")) fail(`${name} requires a value`);
  return value;
}

const out = resolve(arg("--out", ""));
if (!process.argv.includes("--out")) fail("--out <dir> is required");
const targetDir = resolve(repo, arg("--target-dir", "target/release"));
const containTargetDir = resolve(repo, arg("--contain-target-dir", "apps/orcel-contain/target/release"));
const docParserTargetDir = resolve(repo, arg("--doc-parser-target-dir", "apps/orcel-doc-parser/target/release"));
const version = workspaceVersion(repo, fail);

if (existsSync(out) && readdirSync(out).length > 0) fail(`${out} must be empty or absent`);
mkdirSync(out, { recursive: true });

for (const binary of BINARIES) {
  const from = join(targetDir, binary);
  if (!existsSync(from)) fail(`missing ${from}; run cargo build --release on Windows first`);
  copyFileSync(from, join(out, binary));
}
// XP-13b: the contained-tier helper and its pin. orceld resolves both only
// beside its own executable.
const containHelper = join(containTargetDir, "orcel-contain.exe");
if (!existsSync(containHelper)) {
  fail(`missing ${containHelper}; run cargo build --release --locked --bin orcel-contain in apps/orcel-contain first`);
}
copyFileSync(containHelper, join(out, "orcel-contain.exe"));
writeFileSync(join(out, "orcel-contain.sha256"), `${sha256(join(out, "orcel-contain.exe"))}\n`);
// F5 slice 1: the confined document parser and its pin. orceld resolves both
// only beside its own executable (document_parse.rs, parser_pin_in), and
// nothing in a release build calls it yet.
const docParser = join(docParserTargetDir, "orcel-doc-parser.exe");
if (!existsSync(docParser)) {
  fail(`missing ${docParser}; run cargo build --release --locked --bin orcel-doc-parser in apps/orcel-doc-parser first`);
}
copyFileSync(docParser, join(out, "orcel-doc-parser.exe"));
writeFileSync(join(out, "orcel-doc-parser.sha256"), `${sha256(join(out, "orcel-doc-parser.exe"))}\n`);
// SG-000127: the Windows app, built deterministically by build.ps1. It only starts
// `orcel` from the install and reads the local app API.
const appBuild = join(targetDir, "windows-app");
execFileSync(
  "powershell.exe",
  [
    "-NoProfile",
    "-ExecutionPolicy",
    "Bypass",
    "-File",
    join(repo, "apps", "orcel-desktop-preview", "build.ps1"),
    "-OutputDirectory",
    appBuild,
    "-Deterministic"
  ],
  { stdio: "inherit" }
);
copyFileSync(join(appBuild, "Orcel.Desktop.exe"), join(out, "Orcel.Desktop.exe"));
copyFileSync(join(repo, "LICENSE"), join(out, "LICENSE"));

stageMcpPayload(repo, out, fail);

// Third-party notices are generated from the actual shipped dependency graph
// and this payload's node_modules, and become part of the verified payload.
execFileSync(
  process.execPath,
  [join(repo, "scripts", "third-party-notices.mjs"), "--release", out, "--out", join(out, "THIRD_PARTY_NOTICES.txt")],
  { cwd: repo, stdio: "inherit" }
);

// The same manifest format as the macOS package (scripts/release-manifest.mjs).
const count = writeManifest(out, version, fail);
console.log(`package-release: Orcel ${version} with ${count} files in ${out}`);
