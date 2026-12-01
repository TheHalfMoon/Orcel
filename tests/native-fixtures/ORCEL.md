# Native conformance fixtures (XP-08)

Copied from [trycua/cua](https://github.com/trycua/cua/tree/a802eaf26ca97616a6bf0de6a29729a9346fbb1f/libs/cua-driver/tests/fixtures)
at `a802eaf26ca97616a6bf0de6a29729a9346fbb1f`, path
`libs/cua-driver/tests/fixtures`, tree `995d16166d72cd059443a1e5ed373b1fb6ffc7ac`
(transplant matrix row T-CUA-07, method COPY). MIT: `LICENSE.md` here is
upstream's license file, blob for blob; the repository notice is
`docs/orcel/notices/cua-MIT.txt`.

Every file in this directory is upstream's bytes except the three Orcel-owned
files (this note, `LICENSE.md`, which is upstream's root license placed here,
and `orcel-stage.sh`) and the one patched file listed below.
`node scripts/check-vendored-cua.mjs` proves it in CI: it rebuilds the git tree
from the committed files, leaves the Orcel-owned files out, puts the removed
files and the patched file back as their upstream blobs, and requires tree
`995d1616`. With `--upstream` it also reads that id from GitHub. The record is
the `fixtures` entry of `docs/orcel/cua_driver_provenance.json`.

## Patched files

One copied file differs from upstream. The check requires its current blob to be
the `patched_blob_sha` recorded in the provenance file, so any further edit
fails until the record and this note are updated.

- `apps/cross-platform/electron/package-lock.json` (upstream blob `24db1b58`,
  patched blob `e02579ee`): `cross-spawn` 7.0.6 to 7.1.2 for advisory
  GHSA-ghv9-86vm-4v8m. Only the `version`, `resolved` and `integrity` lines of
  the single `node_modules/cross-spawn` entry changed; the integrity is the
  registry's `dist.integrity` for 7.1.2.

## Removed files

The range check of the required Alibaba OCR Delegation job (Jev until
2026-11-23) refuses binary files, so these two are not copied
(the same handling as P-05 in the native host's patch queue):

- `apps/cross-platform/tauri/src-tauri/icons/icon.ico` (blob `d1d851e2`, 2,066 bytes)
- `apps/cross-platform/tauri/src-tauri/icons/icon.png` (blob `4c537966`, 2,044 bytes)

Without them the Tauri host does not build. Orcel CI does not build it anyway:
it would add a full Tauri and WebKitGTK compile to every run. The shared web
catalog is driven through Electron on Linux and macOS and through WKWebView on
macOS, and the report lists Tauri as `not_run`.

## How Orcel builds and runs them

`orcel-stage.sh OUT` builds the harnesses from these sources into a directory
outside the checkout: GTK3 is PyGObject and runs as source; AppKit and
WKWebView are compiled with the same `swiftc` command and `Info.plist` as
`build/macos.sh`; Electron is installed with `npm ci --ignore-scripts` from
the pinned `package-lock.json`, and then only Electron's own installer runs.
Upstream's `build/` scripts are kept unchanged but are not used, because they
stage into Cua's repository layout.

The suites are `apps/orcel-native-host/tests/conformance_shared_web.rs` and
`apps/orcel-native-host/tests/conformance_native.rs`. They drive the real
host over `orcel-computer-host/2` and read state only through fixture-owned
oracles: the shared web page's loopback journal and the GTK3/AppKit task-state
file. Neither is the host's accessibility output.
