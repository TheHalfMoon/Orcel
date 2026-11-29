// The release manifest every Orcel release directory carries, the one the
// lifecycle installer verifies (orcel_lifecycle::manifest): schema, version,
// the configuration schema range, and each payload file's path, size and
// SHA-256, sorted by path. Shared by scripts/package-release.mjs (Windows)
// and scripts/package-release-macos.mjs, so both write the same format.

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const MANIFEST_FILE = "manifest.json";
export const MANIFEST_SCHEMA = "orcel-release-manifest-v1";
export const CONFIG_SCHEMA = { min: 1, max: 1 };

/// The Cargo workspace version, which must match the MCP app's.
/// `fail` reports and must not return.
export function workspaceVersion(repo, fail) {
  const cargo = readFileSync(join(repo, "Cargo.toml"), "utf8");
  const match = cargo.match(/\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/);
  if (!match) fail("workspace version not found in Cargo.toml");
  const app = JSON.parse(readFileSync(join(repo, "apps/orcel-mcp/package.json"), "utf8"));
  if (app.version !== match[1]) {
    fail(`Cargo workspace version ${match[1]} does not match @orcel/mcp ${app.version}`);
  }
  return match[1];
}

// Mirrors orcel_lifecycle::manifest::validate_relative_path.
export function validateRelativePath(path) {
  if (path.length === 0 || path.length > 200) return "length out of range";
  if (path.startsWith("/")) return "absolute path";
  for (const segment of path.split("/")) {
    if (segment === "" || segment === "." || segment === "..") return "empty or relative segment";
    if (segment.endsWith(".") || segment.endsWith(" ")) return "trailing dot or space";
    if (!/^[\x20-\x7e]+$/.test(segment) || /[<>:"\\|?*]/.test(segment)) return "forbidden character";
    const stem = segment.split(".")[0].toUpperCase();
    if (["CON", "PRN", "AUX", "NUL"].includes(stem) || /^(COM|LPT)[0-9]$/.test(stem)) {
      return "reserved device name";
    }
  }
  return null;
}

function walk(dir, out, fail) {
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) fail(`release payload must not contain links: ${path}`);
    if (stat.isDirectory()) walk(path, out, fail);
    else if (stat.isFile()) out.push(path);
    else fail(`unsupported payload entry: ${path}`);
  }
}

export function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/// Writes `<out>/manifest.json` over every file under `out` (except the
/// manifest itself) and returns the number of payload files. A link, a
/// special file, or a path the installer would refuse fails instead.
export function writeManifest(out, version, fail) {
  const files = [];
  walk(out, files, fail);
  const entries = files
    .map((path) => relative(out, path).split(sep).join("/"))
    .filter((path) => path !== MANIFEST_FILE)
    .sort()
    .map((path) => {
      const problem = validateRelativePath(path);
      if (problem) fail(`payload path ${JSON.stringify(path)} is not installable: ${problem}`);
      const full = join(out, ...path.split("/"));
      return { path, size: lstatSync(full).size, sha256: sha256(full) };
    });
  const manifest = { schema: MANIFEST_SCHEMA, version, config_schema: CONFIG_SCHEMA, files: entries };
  writeFileSync(join(out, MANIFEST_FILE), `${JSON.stringify(manifest, null, 2)}\n`);
  return entries.length;
}
