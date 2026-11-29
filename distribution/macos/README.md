# Orcel on macOS: unsigned development tarball

**This is a development build, not a release.** It is unsigned and not notarized. Signing, notarization and an app bundle are XP-16, which waits on FD-05 (a paid Apple Developer ID). It is not a published product: the CI artifact of this public repository, kept only on a manual run and for 3 days, can be downloaded, but it is never released or offered as one.

No paid Apple membership is needed to build or run it for local engineering.

## What's in it

The tarball's top folder is a release folder in the layout the `orcel` installer reads: the same `manifest.json` as the Windows release (every file's path, size and SHA-256), with this OS's binary names. `scripts/package-release-macos.mjs` lays it out and `package-dev.sh` packs it.

| File | Purpose |
|---|---|
| `orceld` | The kernel |
| `orcel` | The lifecycle CLI (install, verify, doctor, update, rollback, uninstall) |
| `orcel-mcp-host` | The MCP host of an installed version |
| `orcel-contain`, `orcel-contain.sha256` | The contained-tier helper and its pin, beside `orceld`, where orceld looks |
| `app/orcel-mcp/` | The MCP server |
| `bin/orcel-mcp` | A launcher that runs the MCP server from this folder without an install |
| `manifest.json` | What the installer verifies before it installs anything |
| `LICENSE`, `THIRD_PARTY_NOTICES.txt`, `README.md` | Licence, third-party notices and this file |

Not in it: a desktop app (waits on FD-03) and the document parser. The live browser is refused on macOS until SG-000115 is activated. Node.js 24 is needed, from `PATH`, for the MCP server.

**The per-user install is on (SG-000136), as an unsigned developer install.** The founder approved activating it on 2026-11-23. On macOS only these `orcel` commands run: `install`, `uninstall`, `update`, `rollback`, `self-check`, `doctor`, `mcp stdio`, `mcp serve`, `workspace`, `approvals`, `emergency-revoke`, `help` and `version`, for the user who runs them and without administrator rights. `orcel install`, `update` and `rollback` refuse to run as root or on a macOS older than 15. The build is still unsigned and not notarized. Not on macOS yet, and refused with a message that says so before anything is read or created: `orcel remote`, `exec`, `search`, `full-control`, `authority`, `audit`, `browser`, `state`, `start`, `stop`, `status`, `supervise`, `tunnel` and `app`. The Full User desktop lease (MAC-M2-01) is not there, so the Full User tools refuse. `orcel mcp serve` has not been tested on macOS. You can also run the folder without installing it, as below.

## Run it

```bash
shasum -a 256 -c SHA256SUMS-macos.txt
```

```bash
mkdir -p ~/orcel-dev && tar -xzf orcel-*-macos-*-unsigned-dev.tar.gz --strip-components=1 -C ~/orcel-dev
```

macOS quarantines downloaded files, and Gatekeeper refuses unsigned ones. Clear the attribute on that folder only, and only for an artifact from this repository's own CI. The checksum comes from the same download, so it shows integrity, not origin:

```bash
xattr -dr com.apple.quarantine ~/orcel-dev
```

orceld reads one JSON request per line on stdin. To check it runs:

```bash
mkdir -p ~/orcel-dev-ws && ORCEL_WORKSPACES_JSON="[{\"id\":\"dev\",\"root\":\"$HOME/orcel-dev-ws\"}]" python3 scripts/linux-orceld-probe.py exec ~/orcel-dev/orceld dev
```

The probe is in the repository's `scripts/`; it checks `system.status`.

## Connect a local MCP client

Point the client at the launcher by its full path, and name the folder Orcel may work in. For example, in Claude Code's `.mcp.json`:

```json
{ "mcpServers": { "orcel": { "type": "stdio", "command": "/Users/you/orcel-dev/bin/orcel-mcp", "env": { "ORCEL_WORKSPACE_ROOT": "/Users/you/orcel-dev-ws" } } } }
```

The client sees the same tool list as on Windows, and `orceld` refuses what it can't do on this OS. `orceld` stays the sole authority, and asks you before it writes. Only a short list of variables reaches the server (see the launcher), so a client's other environment doesn't. CI checks this through the launcher with a test client, not with Claude or Codex, and no approval is given there: a report stops at the prompt.

## Install it

From the unpacked folder:

```bash
~/orcel-dev/orcel install --source ~/orcel-dev
```

The install checks every file against `manifest.json` before it copies anything, puts the payload under `~/Library/Application Support/Orcel` (owner-only), and writes and loads a per-user launchd agent, `ai.orcel.orceld` in `~/Library/LaunchAgents`, that starts `orceld` when a client connects to its socket. Orcel never edits your shell's `PATH`: run the installed copy by its full path, `~/Library/Application\ Support/Orcel/bin/orcel`, or add that folder to `PATH` yourself. Then add the folder Orcel may work in with `orcel workspace add <id> <folder>`, run `orcel doctor`, and point a local MCP client at `orcel mcp stdio` by that full path. Approvals are always asked in macOS's own dialogs (Touch ID or your password for STRONG ones), never inside Orcel.

## Update and uninstall

To update the install, run `orcel update --source <newer-unpacked-folder>`: it verifies the new folder, switches to it, and restores the earlier version if the new one fails its own check. `orcel rollback` goes back to the version kept from before the last update. `orcel uninstall` unloads and removes the launchd agent and removes the binaries; your configuration, audit and approval history stay. `orcel uninstall --purge-data --yes` removes everything Orcel keeps in `~/Library/Application Support/Orcel` too, except that folder itself and its `lifecycle.lock`, which you can delete when no Orcel command runs.

Without the install, to update a folder you run directly, replace the folder with a newer tarball: the state and the workspace stay as they are. To remove it, remove the folder and the state in `~/Library/Application Support/Orcel`. The app API's directory, `orcel` under `getconf DARWIN_USER_TEMP_DIR`, can go too. Any secret you stored through Orcel, such as a search key, is in your keychain rather than in the state: remove it there. CI checks that a copy of the folder elsewhere writes to the same task journal. It doesn't check a replacement at the same path, or that nothing else is written, and a newer version reading older state isn't tested: CI uses the same version both times.

## Limits

- **Permission grants don't survive a rebuild.** macOS ties Accessibility and Screen Recording to a binary's signature, and an ad-hoc signature changes with each build, so a grant is lost on every rebuild.
- **Unqualified on macOS:** delivered capture and input (XP-07, XP-12) need interactive consent on a real Mac. Approvals were qualified on real hardware (XP-09), but the macOS product as a whole was not.
- CI checks that this tarball unpacks, holds exactly the expected files, carries a matching helper pin, that `orceld` answers `system.status`, and that a test client through `bin/orcel-mcp` lists tools, reads, is refused outside the workspace, stops at the approval, is refused an existing destination and a changed source, survives `orceld` being killed, and that a copy of the folder writes to the same task journal.
- CI also drives the per-user install from this tarball on macOS 15 and the latest hosted macOS through the `orcel` commands themselves, in a test `HOME` (`crates/orcel-lifecycle/tests/macos_package.rs`): `orcel install` (the launchd agent loaded), the installed `orcel self-check`, `orcel mcp stdio` answering a test client's `system_status` from the installed `orceld` with no Full User runtime session and refusing a Full User tool with its typed error, the install checks of `orcel doctor`, `orcel update` refusing a build that does not match its manifest, a successful `orcel update` and `orcel rollback`, `orcel uninstall` keeping the data, and a purge removing it. `orcel emergency-revoke` from the installed copy is shown failing closed with nobody at the runner, revoking nothing. No more than that, and none of it on a real Mac.
- **Unverified:** a real Mac, approving and cancelling with Touch ID, the agent's socket after a restart, Gatekeeper on a downloaded copy, the name macOS shows for Orcel in Privacy & Security, Intel Macs, and `orcel mcp serve` on macOS.
