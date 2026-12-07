//! Per-user install, uninstall, and install-state inspection.

use crate::layout::{
    write_json_atomic, CurrentRecord, InstallRecord, Layout, CURRENT_SCHEMA, INSTALL_SCHEMA,
};
use crate::manifest::{self, join_relative, Manifest, VerifiedRelease, MANIFEST_FILE};
use crate::platform::{self, Platform, MIN_NODE_MAJOR};
use crate::{nonce, LifecycleError};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub node: Option<PathBuf>,
    pub add_to_path: bool,
}

/// The Windows app in a release. It isn't a required file, so a release can come without it.
pub const APP_FILE: &str = "Orcel.Desktop.exe";

/// What an update or rollback did to the Start Menu entry. It's a convenience, so none of this
/// fails the update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "change", content = "detail")]
pub enum StartMenuChange {
    /// The version has the app, and the entry was added or rewritten to open it.
    Present,
    /// The version has no app, so Orcel's own entry was removed rather than left to fail.
    Removed,
    /// Nothing to do: no entry wanted, or none there for a version without the app.
    Unchanged,
    /// It couldn't be checked or changed, for example a shortcut of someone else's by that name.
    Problem(String),
}

/// What [`Installer::refresh_service_for_config`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRefresh {
    /// This platform has no on-demand `orceld` service (Windows).
    NoService,
    /// Orcel is not installed, so there is no service yet.
    NotInstalled,
    /// The service was written for the active version and loaded; none was
    /// loaded before, so nothing was restarted.
    Loaded,
    /// The service was written for the active version, and the one that was
    /// loaded was unloaded and loaded again: a restart.
    Restarted,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub version: String,
    pub root: PathBuf,
    pub version_dir: PathBuf,
    pub cli: PathBuf,
    pub node_path: PathBuf,
    pub path_entry_added: bool,
    /// Why there's no Start Menu entry, if `add_to_path` asked for one. Install doesn't fail for it.
    pub start_menu_problem: Option<String>,
    pub start_menu_added: bool,
    /// Whether this release has the app. Without it there's no Start Menu entry to open it.
    pub app_included: bool,
    pub repaired_existing: bool,
    pub retained_data: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct UninstallOptions {
    pub purge_data: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub removed: Vec<PathBuf>,
    pub retained: Vec<PathBuf>,
    pub purged: Vec<PathBuf>,
    pub path_entry_removed: bool,
    pub start_menu_removed: bool,
    /// Why the Start Menu entry couldn't be checked or removed. It doesn't stop an uninstall.
    pub start_menu_problem: Option<String>,
    pub relocated_cli: Option<PathBuf>,
    pub residual: Vec<PathBuf>,
}

/// The verified state of an existing install.
#[derive(Debug, Clone, Serialize)]
pub struct InstallState {
    pub root: PathBuf,
    pub active: CurrentRecord,
    pub record: InstallRecord,
    pub manifest: Manifest,
}

pub struct Installer<'a> {
    layout: Layout,
    platform: &'a dyn Platform,
}

impl<'a> Installer<'a> {
    pub fn new(layout: Layout, platform: &'a dyn Platform) -> Self {
        Self { layout, platform }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Validates the OS version (the Windows build on Windows) and refuses
    /// avoidable elevation.
    pub fn check_prerequisites_without_node(&self) -> Result<(), LifecycleError> {
        self.platform.check_os_version()?;
        if self.platform.is_avoidably_elevated()? {
            return Err(LifecycleError::prerequisite(
                "run Orcel lifecycle commands from a non-elevated prompt; administrator rights are not required",
            ));
        }
        Ok(())
    }

    /// Validates the platform and returns the verified Node.js runtime path.
    pub fn check_prerequisites(&self, node: Option<&Path>) -> Result<PathBuf, LifecycleError> {
        self.check_prerequisites_without_node()?;
        let node = match node {
            Some(path) => path.to_path_buf(),
            None => platform::find_node_on_path().ok_or_else(|| {
                LifecycleError::prerequisite(format!(
                    "Node.js {MIN_NODE_MAJOR} or later was not found on PATH; install it or pass --node <path>"
                ))
            })?,
        };
        let version = self.platform.node_version(&node)?;
        if version.major < MIN_NODE_MAJOR {
            return Err(LifecycleError::prerequisite(format!(
                "Node.js {version} is older than the required {MIN_NODE_MAJOR}"
            )));
        }
        Ok(node)
    }

    pub fn install(
        &self,
        source: &Path,
        options: &InstallOptions,
    ) -> Result<InstallReport, LifecycleError> {
        let node = self.check_prerequisites(options.node.as_deref())?;
        let release = manifest::verify_release(source)?;
        let version = release.manifest.version.clone();

        self.prepare_root()?;
        let existing: Option<CurrentRecord> = crate::layout::read_current(&self.layout)?;
        let previous_record: Option<InstallRecord> = crate::layout::read_install(&self.layout)?;
        let repaired_existing = match &existing {
            Some(current) if current.version != version => {
                return Err(LifecycleError::conflict(format!(
                    "Orcel {} is already installed; use `orcel update --source <release-dir>` to change versions",
                    current.version
                )));
            }
            Some(_) => true,
            None => false,
        };

        let version_dir = self.stage_version(&release)?;

        write_json_atomic(
            &self.layout.current_file(),
            &CurrentRecord {
                schema: CURRENT_SCHEMA.into(),
                version: version.clone(),
                manifest_sha256: release.manifest_sha256.clone(),
            },
        )?;
        self.replace_cli(&version_dir.join(crate::per_os::cli_file_name()))?;

        let already_added = previous_record
            .as_ref()
            .is_some_and(|record| record.path_entry_added);
        let path_entry_added = if options.add_to_path {
            self.platform.add_user_path(&self.layout.bin_dir())? || already_added
        } else {
            already_added
        };
        // A convenience: `orcel app` works without it, so its failure doesn't fail the install.
        let app_included = version_dir.join(APP_FILE).is_file();
        let (start_menu_added, start_menu_problem) = if options.add_to_path && app_included {
            match self.platform.add_start_menu_entry(&self.layout.bin_cli()) {
                Ok(()) => (true, None),
                Err(error) => (false, Some(error.message)),
            }
        } else {
            (false, None)
        };
        write_json_atomic(
            &self.layout.install_file(),
            &InstallRecord {
                schema: INSTALL_SCHEMA.into(),
                active: version.clone(),
                previous: previous_record.and_then(|record| record.previous),
                node_path: node.to_string_lossy().into_owned(),
                path_entry_added,
            },
        )?;

        self.protect_root()?;
        self.verify()?;
        self.refresh_service(&version_dir)?;
        crate::logs::transcript(
            &self.layout,
            &format!(
                "install {version} {}",
                if repaired_existing {
                    "repaired"
                } else {
                    "installed"
                }
            ),
        );

        Ok(InstallReport {
            version,
            root: self.layout.root.clone(),
            version_dir,
            cli: self.layout.bin_cli(),
            node_path: node,
            path_entry_added,
            start_menu_problem,
            start_menu_added,
            app_included,
            repaired_existing,
            retained_data: self.layout.retained_data(),
        })
    }

    pub(crate) fn prepare_root(&self) -> Result<(), LifecycleError> {
        if let Ok(metadata) = fs::symlink_metadata(&self.layout.root) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(LifecycleError::state(
                    "the Orcel install root is not a plain directory",
                ));
            }
        }
        fs::create_dir_all(&self.layout.root)
            .map_err(|error| LifecycleError::io("create install root", error))?;
        self.protect_root()?;
        self.platform.verify_tree_acl(&self.layout.root)?;
        for dir in [
            self.layout.versions_dir(),
            self.layout.bin_dir(),
            self.layout.state_dir(),
            self.layout.logs_dir(),
            self.layout.run_dir(),
        ] {
            fs::create_dir_all(&dir)
                .map_err(|error| LifecycleError::io(format!("create {}", dir.display()), error))?;
        }
        Ok(())
    }

    /// Applies the owner-only DACL to the install tree. The tree is walked
    /// first and any link or reparse point fails closed, so the recursive ACL
    /// reset can never be redirected outside the install root.
    pub(crate) fn protect_root(&self) -> Result<(), LifecycleError> {
        reject_links(&self.layout.root, true)?;
        self.platform.protect_tree(&self.layout.root)
    }

    /// Copies the verified release into a staging directory, re-verifies the
    /// copy, and activates it as `versions\<version>`.
    pub(crate) fn stage_version(
        &self,
        release: &VerifiedRelease,
    ) -> Result<PathBuf, LifecycleError> {
        let version = &release.manifest.version;
        let target = self.layout.version_dir(version);
        let staging = self
            .layout
            .versions_dir()
            .join(format!("{version}.staging-{}", nonce()));
        self.layout.ensure_beneath_root(&staging)?;
        let result = (|| {
            fs::create_dir_all(&staging)
                .map_err(|error| LifecycleError::io("create staging directory", error))?;
            for file in &release.manifest.files {
                let from = join_relative(&release.dir, &file.path);
                let to = join_relative(&staging, &file.path);
                if let Some(parent) = to.parent() {
                    fs::create_dir_all(parent).map_err(|error| {
                        LifecycleError::io(format!("create {}", parent.display()), error)
                    })?;
                }
                fs::copy(&from, &to)
                    .map_err(|error| LifecycleError::io(format!("copy {}", file.path), error))?;
            }
            fs::copy(release.dir.join(MANIFEST_FILE), staging.join(MANIFEST_FILE))
                .map_err(|error| LifecycleError::io("copy manifest", error))?;
            manifest::verify_payload(&staging, &release.manifest)
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }

        if target.exists() {
            if manifest::verify_payload(&target, &release.manifest).is_ok()
                && manifest::sha256_file(&target.join(MANIFEST_FILE))? == release.manifest_sha256
            {
                remove_path(&self.layout, &staging)?;
                return Ok(target);
            }
            let invalid = self
                .layout
                .versions_dir()
                .join(format!("{version}.invalid-{}", nonce()));
            fs::rename(&target, &invalid)
                .map_err(|error| LifecycleError::io("set aside invalid version", error))?;
            remove_path(&self.layout, &invalid)?;
        }
        fs::rename(&staging, &target)
            .map_err(|error| LifecycleError::io("activate staged version", error))?;
        Ok(target)
    }

    /// Points the on-demand `orceld` service (the launchd agent on macOS,
    /// none on Windows) at the `orceld` in `version_dir`, the active version.
    /// Returns whether an earlier service was loaded and so restarted.
    pub(crate) fn refresh_service(&self, version_dir: &Path) -> Result<bool, LifecycleError> {
        self.platform.refresh_service(
            &self.layout,
            &version_dir.join(crate::per_os::orceld_file_name()),
        )
    }

    /// Rewrites the on-demand `orceld` service for the active version after
    /// a saved configuration change (`orcel workspace add/remove`, `orcel
    /// approvals previews`), so an `orceld` it starts from now on has the new
    /// configuration. launchd has no environment file like Linux's
    /// `orceld.env`: the agent's plist carries the configured workspaces and
    /// previews, and it keeps the old ones until it is written again.
    ///
    /// The install is verified first, as every path that writes the agent
    /// does, and the agent is written and loaded through the same
    /// [`Platform::refresh_service`] (unloaded with `launchctl bootout`, then
    /// loaded with `bootstrap`). The caller holds the lifecycle lock.
    /// Windows has no such service and nothing happens there; with nothing
    /// installed there is no agent yet, and `orcel install` writes it.
    pub fn refresh_service_for_config(&self) -> Result<ServiceRefresh, LifecycleError> {
        if !self.platform.has_service() {
            return Ok(ServiceRefresh::NoService);
        }
        let state = match self.verify() {
            Ok(state) => state,
            Err(error) if error.kind == crate::ErrorKind::NotInstalled => {
                return Ok(ServiceRefresh::NotInstalled)
            }
            Err(error) => return Err(error),
        };
        let restarted = self.refresh_service(&self.layout.version_dir(&state.active.version))?;
        crate::logs::transcript(
            &self.layout,
            &format!(
                "service rewritten and {} for a configuration change ({})",
                if restarted { "restarted" } else { "loaded" },
                state.active.version
            ),
        );
        Ok(if restarted {
            ServiceRefresh::Restarted
        } else {
            ServiceRefresh::Loaded
        })
    }

    /// Replaces `bin\orcel.exe` (`bin/orcel` off Windows), renaming a possibly
    /// running copy aside first.
    pub(crate) fn replace_cli(&self, source: &Path) -> Result<(), LifecycleError> {
        let bin = self.layout.bin_dir();
        let target = self.layout.bin_cli();
        let cli = crate::per_os::cli_file_name();
        let incoming = bin.join(format!("{cli}.new-{}", nonce()));
        fs::copy(source, &incoming)
            .map_err(|error| LifecycleError::io("copy lifecycle CLI", error))?;
        if target.exists() {
            let aside = bin.join(format!("{cli}.old-{}", nonce()));
            fs::rename(&target, &aside)
                .map_err(|error| LifecycleError::io("move previous lifecycle CLI aside", error))?;
        }
        fs::rename(&incoming, &target)
            .map_err(|error| LifecycleError::io("activate lifecycle CLI", error))?;
        if let Ok(entries) = fs::read_dir(&bin) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{cli}.old-"))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    /// The `orceld` of the active version, after [`Installer::verify`]
    /// accepted the install: the only `orceld` a one-shot local request
    /// (emergency revoke) runs on Windows and macOS, never a binary found
    /// beside `orcel`.
    pub fn verified_orceld(&self) -> Result<PathBuf, LifecycleError> {
        let state = self.verify()?;
        Ok(self
            .layout
            .version_dir(&state.active.version)
            .join(crate::per_os::orceld_file_name()))
    }

    /// Verifies the pointer, the active payload, the CLI copy, and the ACLs.
    pub fn verify(&self) -> Result<InstallState, LifecycleError> {
        let active: CurrentRecord = crate::layout::read_current(&self.layout)?
            .ok_or_else(|| LifecycleError::not_installed("Orcel is not installed"))?;
        if active.schema != CURRENT_SCHEMA {
            return Err(LifecycleError::state(
                "current.json has an unsupported schema",
            ));
        }
        let record: InstallRecord = crate::layout::read_install(&self.layout)?
            .ok_or_else(|| LifecycleError::state("install.json is missing"))?;
        if record.schema != INSTALL_SCHEMA || record.active != active.version {
            return Err(LifecycleError::state(
                "install.json does not match the active version pointer",
            ));
        }
        let version_dir = self.layout.version_dir(&active.version);
        let manifest_path = version_dir.join(MANIFEST_FILE);
        let manifest_bytes = fs::read(&manifest_path).map_err(|error| {
            LifecycleError::state(format!("active manifest unreadable: {error}"))
        })?;
        if manifest::sha256_bytes(&manifest_bytes) != active.manifest_sha256 {
            return Err(LifecycleError::state(
                "active manifest does not match the version pointer",
            ));
        }
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|error| LifecycleError::state(format!("active manifest corrupt: {error}")))?;
        manifest.validate()?;
        if manifest.version != active.version {
            return Err(LifecycleError::state("active manifest version mismatch"));
        }
        manifest::verify_payload(&version_dir, &manifest)?;
        if manifest::sha256_file(&self.layout.bin_cli())?
            != manifest::sha256_file(&version_dir.join(crate::per_os::cli_file_name()))?
        {
            return Err(LifecycleError::state(format!(
                "{} does not match the active version",
                if cfg!(windows) {
                    "bin\\orcel.exe".to_owned()
                } else {
                    format!("bin/{}", crate::per_os::cli_file_name())
                }
            )));
        }
        self.platform.verify_tree_acl(&self.layout.root)?;
        Ok(InstallState {
            root: self.layout.root.clone(),
            active,
            record,
            manifest,
        })
    }

    /// Brings the Start Menu entry in line with the version now active in `version_dir`. The
    /// entry is wanted when Orcel's own is already there, or when install put Orcel on PATH,
    /// which it does only without `--no-path`; `install.json` can't take a new field without
    /// breaking a rollback to an older version, so the wish is read from these. A shortcut of
    /// someone else's by that name is never touched.
    pub fn reconcile_start_menu(
        &self,
        version_dir: &Path,
        path_entry_added: bool,
    ) -> StartMenuChange {
        let cli = self.layout.bin_cli();
        let app = version_dir.join(APP_FILE).is_file();
        let ours = match self.platform.has_start_menu_entry(&cli) {
            Ok(ours) => ours,
            // Something by that name that can't be read as Orcel's. It only matters when an entry
            // should be written there; it's never removed.
            Err(error) if app && path_entry_added => {
                return StartMenuChange::Problem(error.message)
            }
            Err(_) => return StartMenuChange::Unchanged,
        };
        let result = match (app, ours || path_entry_added) {
            (true, true) => self
                .platform
                .add_start_menu_entry(&cli)
                .map(|()| StartMenuChange::Present),
            (false, _) if ours => self.platform.remove_start_menu_entry(&cli).map(|removed| {
                if removed {
                    StartMenuChange::Removed
                } else {
                    StartMenuChange::Unchanged
                }
            }),
            _ => Ok(StartMenuChange::Unchanged),
        };
        result.unwrap_or_else(|error| StartMenuChange::Problem(error.message))
    }

    pub fn uninstall(&self, options: &UninstallOptions) -> Result<UninstallReport, LifecycleError> {
        // #369 item 3: the payload layout exists on Windows only. On Linux
        // and macOS the layout root is the live XDG or Application Support
        // state root, so `--purge-data` must never walk it; the platform
        // refuses first, as it does for install, update and rollback.
        self.platform.check_lifecycle_supported()?;
        let root_exists = self.layout.root.is_dir();
        let record: Option<InstallRecord> = if root_exists {
            // Tolerant read: uninstall only consults `path_entry_added` and
            // builds no path from the record, so a malformed record must not
            // strand the user with an install the CLI refuses to remove.
            crate::layout::read_json::<InstallRecord>(&self.layout.install_file()).unwrap_or(None)
        } else {
            None
        };
        let installed = root_exists
            && (self.layout.current_file().exists() || self.layout.install_file().exists());
        if !installed && !options.purge_data {
            return Err(LifecycleError::not_installed("Orcel is not installed"));
        }
        if self.layout.supervisor_record().exists() {
            return Err(LifecycleError::conflict(
                "a Orcel supervisor record exists; stop Orcel before uninstalling",
            ));
        }
        let seen = crate::lifecycle::observe(&self.layout)?;
        if seen.observed != crate::lifecycle::Observed::Gone {
            return Err(LifecycleError::conflict(format!(
                "Orcel may be running, so nothing was uninstalled. {}",
                seen.remedy
            )));
        }

        // The on-demand service first, so nothing starts the payload while it goes.
        let service_removed = self.platform.remove_service()?;
        if !options.purge_data {
            crate::logs::transcript(&self.layout, "uninstall started; user data retained");
        }
        // Before the CLI below moves.
        let start_menu = self
            .platform
            .remove_start_menu_entry(&self.layout.bin_cli());
        let mut report = UninstallReport {
            removed: service_removed,
            retained: Vec::new(),
            purged: Vec::new(),
            path_entry_removed: false,
            start_menu_removed: *start_menu.as_ref().unwrap_or(&false),
            start_menu_problem: start_menu.err().map(|error| error.message),
            relocated_cli: None,
            residual: Vec::new(),
        };

        if record
            .as_ref()
            .is_some_and(|record| record.path_entry_added)
        {
            report.path_entry_removed = self.platform.remove_user_path(&self.layout.bin_dir())?;
        }

        if let Ok(exe) = std::env::current_exe() {
            if orcel_policy::protected_state::path_within(&exe, &self.layout.root) {
                let name = format!("{}{}", nonce(), std::env::consts::EXE_SUFFIX);
                let relocated = std::env::temp_dir().join(format!("orcel-uninstalled-{name}"));
                match fs::rename(&exe, &relocated) {
                    Ok(()) => report.relocated_cli = Some(relocated),
                    Err(_) => report.residual.push(exe),
                }
            }
        }

        for path in self.layout.executable_state() {
            if path.exists() {
                match remove_path(&self.layout, &path) {
                    Ok(()) => report.removed.push(path),
                    Err(_) => report.residual.push(path),
                }
            }
        }

        // Last, and only if the rest went: while part of an interrupted migration's copies remain,
        // the marker is what keeps orceld from starting on them.
        let marker = orcel_platform::stores::MIGRATION_IN_PROGRESS.path(&self.layout.root);
        // The command holds the lock on this file, so it is never removed (`unix_lock`).
        #[cfg(unix)]
        let kept_lock = Some(self.layout.lifecycle_lock());
        #[cfg(not(unix))]
        let kept_lock: Option<PathBuf> = None;
        for path in self.layout.retained_data() {
            if !path.exists() {
                continue;
            }
            if kept_lock.as_ref() == Some(&path) {
                report.retained.push(path);
                continue;
            }
            if options.purge_data && path == marker {
                continue;
            }
            if options.purge_data {
                match remove_path(&self.layout, &path) {
                    Ok(()) => report.purged.push(path),
                    Err(_) => report.residual.push(path),
                }
            } else {
                report.retained.push(path);
            }
        }

        if options.purge_data && marker.exists() {
            if report.residual.is_empty() {
                match remove_path(&self.layout, &marker) {
                    Ok(()) => report.purged.push(marker),
                    Err(_) => report.residual.push(marker),
                }
            } else {
                report.residual.push(marker);
            }
        }

        if options.purge_data && root_exists && report.residual.is_empty() {
            match fs::remove_dir(&self.layout.root) {
                Ok(()) => report.purged.push(self.layout.root.clone()),
                Err(_) => {
                    // Name what's in the way: it isn't Orcel's, so a purge left it. The kept
                    // lock alone is as it should be.
                    let in_the_way: Option<Vec<PathBuf>> =
                        fs::read_dir(&self.layout.root).ok().map(|entries| {
                            entries
                                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                                .filter(|path| !report.retained.contains(path))
                                .collect()
                        });
                    let only_the_lock = !report.retained.is_empty()
                        && in_the_way.as_ref().is_some_and(Vec::is_empty);
                    if !only_the_lock {
                        report.residual.extend(in_the_way.unwrap_or_default());
                        report.residual.push(self.layout.root.clone());
                    }
                }
            }
        }
        Ok(report)
    }
}

/// Unix: whether an entry that could not be found is really gone (a dangling
/// link is there). The tree is in use while it is walked, and what an entry
/// was renamed to is checked by `unix_install::protect_tree`, which walks until
/// nothing changes and refuses links too. On Windows nothing is tolerated here.
fn gone_on_unix(path: &Path, error: &std::io::Error) -> bool {
    cfg!(unix)
        && error.kind() == std::io::ErrorKind::NotFound
        && fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn reject_links(dir: &Path, is_root: bool) -> Result<(), LifecycleError> {
    reject_links_in(dir, is_root, "the Orcel install tree")
}

/// [`reject_links`] for the tree named `tree` in its refusal, such as the
/// Full User authority folder.
pub(crate) fn reject_links_in(dir: &Path, is_root: bool, tree: &str) -> Result<(), LifecycleError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if !is_root && gone_on_unix(dir, &error) => return Ok(()),
        Err(error) => return Err(LifecycleError::io(format!("read {}", dir.display()), error)),
    };
    for entry in entries {
        let entry =
            entry.map_err(|error| LifecycleError::io(format!("read {}", dir.display()), error))?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if gone_on_unix(&path, &error) => continue,
            Err(error) => {
                return Err(LifecycleError::io(
                    format!("inspect {}", path.display()),
                    error,
                ))
            }
        };
        if metadata.file_type().is_symlink() || manifest::is_reparse_point(&metadata) {
            return Err(LifecycleError::state(format!(
                "{tree} contains a link or reparse point and will not be modified: {}",
                path.display()
            )));
        }
        if metadata.is_dir() {
            reject_links_in(&path, false, tree)?;
        }
    }
    Ok(())
}

fn remove_path(layout: &Layout, path: &Path) -> Result<(), LifecycleError> {
    layout.ensure_beneath_root(path)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LifecycleError::io(
                format!("inspect {}", path.display()),
                error,
            ))
        }
    };
    let result = if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    result.map_err(|error| LifecycleError::io(format!("remove {}", path.display()), error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{release_dir, release_dir_with_app, temp_dir, FakePlatform};

    fn options() -> InstallOptions {
        InstallOptions {
            node: Some(PathBuf::from("/fake/node")),
            add_to_path: true,
        }
    }

    #[test]
    fn a_folder_that_is_gone_is_skipped_on_unix_and_the_root_never_is() {
        let missing = temp_dir("reject-links").join("missing");
        assert!(reject_links(&missing, true).is_err());
        assert_eq!(reject_links(&missing, false).is_ok(), cfg!(unix));
        #[cfg(unix)]
        {
            // A dangling link cannot be found when followed, but it is there.
            std::os::unix::fs::symlink(missing.with_file_name("nowhere"), &missing).unwrap();
            assert!(reject_links(&missing, false).is_err());
        }
    }

    #[test]
    fn install_verifies_stages_and_records_state() {
        let platform = FakePlatform::default();
        let root = temp_dir("install-root").join("Orcel");
        let source = release_dir("0.2.0");
        let installer = Installer::new(Layout::new(&root), &platform);
        let report = installer.install(&source, &options()).unwrap();
        assert_eq!(report.version, "0.2.0");
        assert!(report.path_entry_added);
        assert!(!report.repaired_existing);
        let state = installer.verify().unwrap();
        assert_eq!(state.active.version, "0.2.0");
        assert!(root
            .join("bin")
            .join(crate::per_os::cli_file_name())
            .is_file());
        assert!(platform.protected_roots().contains(&root));
        let leftovers = fs::read_dir(root.join("versions"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(leftovers, vec!["0.2.0".to_string()]);
    }

    /// A configuration change rewrites the service only where there is one
    /// (the macOS launchd agent), for the active verified version; Windows
    /// has none and nothing is touched there.
    #[test]
    fn a_configuration_change_rewrites_the_service_only_where_there_is_one() {
        let source = release_dir("0.2.0");
        let windows = FakePlatform::default();
        let root = temp_dir("config-refresh-windows").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &windows);
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::NoService
        );
        installer.install(&source, &options()).unwrap();
        windows.refreshed.borrow_mut().clear();
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::NoService
        );
        assert!(windows.refreshed.borrow().is_empty());

        let mac = FakePlatform {
            service: true,
            ..FakePlatform::default()
        };
        let root = temp_dir("config-refresh-service").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &mac);
        // Nothing installed: no agent yet, and nothing is written.
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::NotInstalled
        );
        assert!(mac.refreshed.borrow().is_empty());
        installer.install(&source, &options()).unwrap();
        mac.refreshed.borrow_mut().clear();
        // The install loaded the agent, so the refresh restarts it.
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::Restarted
        );
        assert_eq!(
            *mac.refreshed.borrow(),
            vec![root
                .join("versions")
                .join("0.2.0")
                .join(crate::per_os::orceld_file_name())]
        );
        // An agent that was not loaded (booted out by hand, say) is loaded,
        // not restarted, and the next refresh restarts it.
        mac.service_loaded.set(false);
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::Loaded
        );
        assert_eq!(
            installer.refresh_service_for_config().unwrap(),
            ServiceRefresh::Restarted
        );
        // An install that fails verification is not written for.
        fs::write(
            root.join("versions")
                .join("0.2.0")
                .join(crate::per_os::orceld_file_name()),
            b"tampered",
        )
        .unwrap();
        mac.refreshed.borrow_mut().clear();
        assert!(installer.refresh_service_for_config().is_err());
        assert!(mac.refreshed.borrow().is_empty());
    }

    #[test]
    fn the_verified_orceld_is_the_active_version_s_and_a_tampered_one_is_refused() {
        let platform = FakePlatform::default();
        let root = temp_dir("verified-orceld").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        assert!(installer.verified_orceld().is_err(), "nothing installed");
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        let orceld = root
            .join("versions")
            .join("0.2.0")
            .join(crate::per_os::orceld_file_name());
        assert_eq!(installer.verified_orceld().unwrap(), orceld);
        fs::write(&orceld, b"tampered").unwrap();
        assert!(installer.verified_orceld().is_err());
    }

    #[test]
    fn tampered_release_installs_nothing() {
        let platform = FakePlatform::default();
        let root = temp_dir("install-tamper").join("Orcel");
        let source = release_dir("0.2.0");
        fs::write(source.join(crate::per_os::cli_file_name()), b"evil").unwrap();
        let installer = Installer::new(Layout::new(&root), &platform);
        assert!(installer.install(&source, &options()).is_err());
        assert!(!root.join("current.json").exists());
        assert!(!root.join("versions").join("0.2.0").exists());
    }

    #[test]
    fn elevated_old_windows_and_old_node_fail_closed() {
        let root = temp_dir("install-prereq").join("Orcel");
        let source = release_dir("0.2.0");
        for platform in [
            FakePlatform {
                elevated: true,
                ..FakePlatform::default()
            },
            FakePlatform {
                build: 17_134,
                ..FakePlatform::default()
            },
            FakePlatform {
                node_major: 18,
                ..FakePlatform::default()
            },
        ] {
            let installer = Installer::new(Layout::new(&root), &platform);
            let error = installer.install(&source, &options()).unwrap_err();
            assert_eq!(
                error.kind,
                crate::ErrorKind::Prerequisite,
                "{}",
                error.message
            );
            assert!(!root.exists());
        }
    }

    #[test]
    fn acl_verification_failure_aborts_install() {
        let platform = FakePlatform {
            acl_ok: false,
            ..FakePlatform::default()
        };
        let root = temp_dir("install-acl").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        assert!(installer
            .install(&release_dir("0.2.0"), &options())
            .is_err());
        assert!(!root.join("current.json").exists());
    }

    #[test]
    fn same_version_reinstall_repairs_and_other_version_is_refused() {
        let platform = FakePlatform::default();
        let root = temp_dir("install-repair").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        fs::write(
            root.join("versions")
                .join("0.2.0")
                .join(crate::per_os::orceld_file_name()),
            b"x",
        )
        .unwrap();
        assert!(installer.verify().is_err());
        let report = installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        assert!(report.repaired_existing);
        installer.verify().unwrap();
        let error = installer
            .install(&release_dir("0.3.0"), &options())
            .unwrap_err();
        assert_eq!(error.kind, crate::ErrorKind::Conflict);
    }

    #[test]
    fn uninstall_retains_user_data_by_default() {
        let platform = FakePlatform::default();
        let root = temp_dir("uninstall").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        fs::write(root.join("state").join("config.json"), b"{}").unwrap();
        fs::write(root.join("audit.jsonl"), b"{}\n").unwrap();
        fs::write(root.join("trust.jsonl"), b"{}\n").unwrap();

        let report = installer.uninstall(&UninstallOptions::default()).unwrap();
        assert!(report.path_entry_removed);
        assert!(!root.join("versions").exists());
        assert!(!root.join("bin").exists());
        assert!(!root.join("current.json").exists());
        assert!(root.join("state").join("config.json").is_file());
        assert!(root.join("audit.jsonl").is_file());
        assert!(root.join("trust.jsonl").is_file());
        assert!(report.retained.contains(&root.join("state")));
        assert!(report.purged.is_empty());
        assert_eq!(
            installer
                .uninstall(&UninstallOptions::default())
                .unwrap_err()
                .kind,
            crate::ErrorKind::NotInstalled
        );
    }

    #[test]
    fn purge_removes_data_only_when_requested() {
        let platform = FakePlatform::default();
        let root = temp_dir("purge").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        fs::write(root.join("approval-history.jsonl"), b"{}\n").unwrap();
        fs::write(root.join("approval-history.jsonl.lock"), b"").unwrap();
        let quarantined = root.join("approval-history.jsonl.quarantine-1-abcdef012345");
        fs::write(&quarantined, b"{}\n").unwrap();
        let report = installer
            .uninstall(&UninstallOptions { purge_data: true })
            .unwrap();
        assert!(report.residual.is_empty(), "{:?}", report.residual);
        assert!(!root.exists());
        assert!(report.purged.contains(&root.join("approval-history.jsonl")));
        assert!(report
            .purged
            .contains(&root.join("approval-history.jsonl.lock")));
        assert!(report.purged.contains(&quarantined));
    }

    /// Every store Orcel keeps at the root: what uninstall says it kept, and what a purge removes.
    #[test]
    fn every_store_is_retained_and_then_purged() {
        let platform = FakePlatform::default();
        let root = temp_dir("purge-all").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        // Every registered store, so one registered later is checked too, and one sibling of
        // each kind the naming rule gives a file store.
        let mut stores: Vec<String> = orcel_platform::stores::STORES
            .iter()
            .map(|store| match store.kind {
                orcel_platform::stores::Kind::File => store.relative.to_owned(),
                orcel_platform::stores::Kind::Dir => format!("{}/inside", store.relative),
                orcel_platform::stores::Kind::NumberedDirs => format!("{}1/inside", store.relative),
            })
            .collect();
        stores.extend(
            [
                ".report-tasks.key.tmp-1-2",
                ".remote_leases.json.tmp-1-2",
                ".executable_registry.json.tmp-1-2",
                ".current.json.tmp-1-2",
                ".install.json.tmp-1-2",
                "report-tasks.jsonl.lock",
                "mutations.jsonl.rewrite",
                "approval-history.jsonl.quarantine-1-abc",
                "approval-history.jsonl.recovering-1",
            ]
            .map(String::from),
        );
        let stores: Vec<&str> = stores.iter().map(String::as_str).collect();
        for store in stores.iter().copied() {
            let path = root.join(store);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"x").unwrap();
        }
        // Each is the person's, kept and reported, or a program file's, removed.
        let layout = Layout::new(&root);
        let retained = layout.retained_data();
        let removed = layout.executable_state();
        for store in stores.iter().copied() {
            let path = root.join(store);
            assert!(
                retained
                    .iter()
                    .chain(&removed)
                    .any(|listed| path.starts_with(listed)),
                "{store} is neither kept nor removed"
            );
        }
        let payload_leftover = root.join(".current.json.tmp-1-2");
        assert!(removed.contains(&payload_leftover), "{removed:?}");
        let report = installer
            .uninstall(&UninstallOptions { purge_data: true })
            .unwrap();
        assert!(report.residual.is_empty(), "{:?}", report.residual);
        // All but the lifecycle lock, which is never removed where it is a file.
        #[cfg(unix)]
        {
            assert_eq!(report.retained, [layout.lifecycle_lock()]);
            assert!(layout.lifecycle_lock().exists());
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        }
        #[cfg(not(unix))]
        assert!(!root.exists());
    }

    /// A purge removes what's known to be Orcel's. Anything else stays, and is reported.
    #[test]
    fn a_purge_leaves_and_reports_what_it_doesnt_recognise() {
        let platform = FakePlatform::default();
        let root = temp_dir("purge-unknown").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        fs::write(root.join("somebody-elses.txt"), b"keep").unwrap();
        let report = installer
            .uninstall(&UninstallOptions { purge_data: true })
            .unwrap();
        assert!(report.residual.contains(&root), "{:?}", report.residual);
        assert!(
            report.residual.contains(&root.join("somebody-elses.txt")),
            "{:?}",
            report.residual
        );
        assert_eq!(fs::read(root.join("somebody-elses.txt")).unwrap(), b"keep");
    }

    /// A similar name isn't migration's staging.
    #[test]
    fn a_purge_only_takes_real_staging_folders() {
        let platform = FakePlatform::default();
        let root = temp_dir("purge-similar").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        for name in [
            "legacy-import-my-notes.txt",
            "legacy-import-",
            "legacy-importer",
        ] {
            fs::write(root.join(name), b"keep").unwrap();
        }
        fs::create_dir_all(root.join("legacy-import-7")).unwrap();
        let report = installer
            .uninstall(&UninstallOptions { purge_data: true })
            .unwrap();
        for name in [
            "legacy-import-my-notes.txt",
            "legacy-import-",
            "legacy-importer",
        ] {
            assert_eq!(fs::read(root.join(name)).unwrap(), b"keep", "{name}");
        }
        assert!(!root.join("legacy-import-7").exists());
        assert!(report.residual.contains(&root));
    }

    /// While something couldn't be removed, the marker stays and keeps the gate closed.
    #[test]
    fn a_partial_purge_keeps_the_migration_marker() {
        let platform = FakePlatform::default();
        let root = temp_dir("purge-partial").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        let marker = root.join("legacy-migration-in-progress");
        fs::write(&marker, b"").unwrap();
        // A store that can't be removed: a non-empty read-only folder on Unix, an open file on
        // Windows.
        fs::write(root.join("trust.jsonl"), b"x").unwrap();
        #[cfg(windows)]
        let _held = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(root.join("trust.jsonl"))
                .unwrap()
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let held = root.join("browser-profile");
            fs::create_dir_all(&held).unwrap();
            fs::write(held.join("file"), b"x").unwrap();
            fs::set_permissions(&held, fs::Permissions::from_mode(0o500)).unwrap();
        }
        let report = installer
            .uninstall(&UninstallOptions { purge_data: true })
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                root.join("browser-profile"),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        assert!(!report.residual.is_empty());
        assert!(marker.exists());
        assert!(report.residual.contains(&marker));
    }

    /// Without `--purge-data`, nothing goes, and everything is reported.
    #[test]
    fn a_plain_uninstall_keeps_and_reports_every_store() {
        let platform = FakePlatform::default();
        let root = temp_dir("uninstall-plain").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        let stores = [
            "secrets/service.name.dpapi",
            "executable_registry.json",
            "remote_leases.json",
            "contained-runs/old/left",
            "legacy-migration-in-progress",
            "legacy-import-1/key",
        ];
        for store in stores {
            let path = root.join(store);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"x").unwrap();
        }
        let report = installer
            .uninstall(&UninstallOptions { purge_data: false })
            .unwrap();
        for store in stores {
            let path = root.join(store);
            assert_eq!(fs::read(&path).unwrap(), b"x", "{store}");
            assert!(
                report.retained.iter().any(|kept| path.starts_with(kept)),
                "{store} isn't reported as kept"
            );
        }
    }

    #[test]
    fn the_start_menu_entry_follows_install_and_uninstall() {
        let platform = FakePlatform::default();
        let root = temp_dir("start-menu").join("Orcel");
        let layout = Layout::new(&root);
        let installer = Installer::new(layout.clone(), &platform);
        let report = installer
            .install(&release_dir_with_app("0.2.0"), &options())
            .unwrap();
        assert!(report.app_included);
        assert!(report.start_menu_added);
        assert_eq!(*platform.start_menu.borrow(), Some(layout.bin_cli()));
        let report = installer.uninstall(&UninstallOptions::default()).unwrap();
        assert!(report.start_menu_removed);
        assert_eq!(*platform.start_menu.borrow(), None);
    }

    #[test]
    fn a_start_menu_failure_doesnt_fail_the_install() {
        let platform = FakePlatform {
            start_menu_fails: true,
            ..FakePlatform::default()
        };
        let root = temp_dir("start-menu-fails").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        let report = installer
            .install(&release_dir_with_app("0.2.0"), &options())
            .unwrap();
        assert!(!report.start_menu_added);
        assert!(report.start_menu_problem.is_some());
    }

    #[test]
    fn update_and_rollback_bring_the_start_menu_in_line_with_the_version() {
        let root = temp_dir("start-menu-reconcile").join("Orcel");
        let layout = Layout::new(&root);
        let cli = layout.bin_cli();
        let with_app = root.join("versions").join("0.3.0");
        let without_app = root.join("versions").join("0.2.0");
        fs::create_dir_all(&with_app).unwrap();
        fs::create_dir_all(&without_app).unwrap();
        fs::write(with_app.join(APP_FILE), b"app").unwrap();
        let entry = |platform: &FakePlatform| platform.start_menu.borrow().clone();
        // (version has the app, Orcel's entry is there, install put Orcel on PATH) -> outcome.
        let cases = [
            (true, false, true, StartMenuChange::Present, true),
            (true, false, false, StartMenuChange::Unchanged, false),
            (true, true, false, StartMenuChange::Present, true),
            (false, true, true, StartMenuChange::Removed, false),
            (false, true, false, StartMenuChange::Removed, false),
            (false, false, true, StartMenuChange::Unchanged, false),
        ];
        for (app, ours, on_path, expected, after) in cases {
            let platform = FakePlatform::default();
            if ours {
                *platform.start_menu.borrow_mut() = Some(cli.clone());
            }
            let installer = Installer::new(layout.clone(), &platform);
            let dir = if app { &with_app } else { &without_app };
            let change = installer.reconcile_start_menu(dir, on_path);
            assert_eq!(
                change, expected,
                "app {app}, ours {ours}, on PATH {on_path}"
            );
            assert_eq!(
                entry(&platform).is_some(),
                after,
                "app {app}, ours {ours}, on PATH {on_path}"
            );
        }
        // Someone else's shortcut by that name, or a Start Menu that can't be written, is
        // reported and doesn't fail anything.
        let platform = FakePlatform {
            start_menu_fails: true,
            ..FakePlatform::default()
        };
        let change =
            Installer::new(layout.clone(), &platform).reconcile_start_menu(&with_app, true);
        assert!(matches!(change, StartMenuChange::Problem(_)), "{change:?}");
    }

    #[test]
    fn a_release_without_the_app_gets_no_start_menu_entry() {
        // Its click would only say there's no app.
        let platform = FakePlatform::default();
        let root = temp_dir("start-menu-no-app").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        let report = installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        assert!(!report.app_included);
        assert!(!report.start_menu_added);
        assert!(report.start_menu_problem.is_none());
        assert_eq!(*platform.start_menu.borrow(), None);
    }

    #[test]
    fn no_path_leaves_the_start_menu_alone() {
        let platform = FakePlatform::default();
        let root = temp_dir("start-menu-none").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        let report = installer
            .install(
                &release_dir("0.2.0"),
                &InstallOptions {
                    add_to_path: false,
                    ..options()
                },
            )
            .unwrap();
        assert!(!report.start_menu_added);
        assert_eq!(*platform.start_menu.borrow(), None);
    }

    #[test]
    fn running_supervisor_blocks_uninstall() {
        let platform = FakePlatform::default();
        let root = temp_dir("uninstall-running").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        fs::write(root.join("run").join("supervisor.json"), b"{}").unwrap();
        let error = installer
            .uninstall(&UninstallOptions::default())
            .unwrap_err();
        assert_eq!(error.kind, crate::ErrorKind::Conflict);
        assert!(root.join("versions").join("0.2.0").is_dir());
    }

    /// SG-000135 OB-09: a supervisor without a record blocks it too.
    #[cfg(windows)]
    #[test]
    fn ob09_an_unrecorded_supervisor_blocks_uninstall() {
        use crate::runtime::{stop_event_name, StopEvent};
        let platform = FakePlatform::default();
        let root = temp_dir("uninstall-unrecorded").join("Orcel");
        let installer = Installer::new(Layout::new(&root), &platform);
        installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap();
        let event = StopEvent::create(&stop_event_name(&root)).unwrap();
        let uninstall = || installer.uninstall(&UninstallOptions::default());
        let error = uninstall().unwrap_err();
        assert_eq!(error.kind, crate::ErrorKind::Conflict);
        assert!(error.message.contains("without a record"));
        assert!(root.join("versions").join("0.2.0").is_dir());
        drop(event);
        assert!(uninstall().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn link_inside_install_tree_blocks_acl_reset() {
        let platform = FakePlatform::default();
        let base = temp_dir("install-inner-link");
        let root = base.join("Orcel");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("state")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("state").join("escape")).unwrap();
        let installer = Installer::new(Layout::new(&root), &platform);
        let error = installer
            .install(&release_dir("0.2.0"), &options())
            .unwrap_err();
        assert!(error.message.contains("reparse point"), "{}", error.message);
        assert!(platform.protected_roots().is_empty());
    }

    #[test]
    fn install_root_must_not_be_a_link() {
        #[cfg(unix)]
        {
            let platform = FakePlatform::default();
            let base = temp_dir("install-link");
            let real = base.join("real");
            fs::create_dir_all(&real).unwrap();
            std::os::unix::fs::symlink(&real, base.join("Orcel")).unwrap();
            let installer = Installer::new(Layout::new(base.join("Orcel")), &platform);
            assert!(installer
                .install(&release_dir("0.2.0"), &options())
                .is_err());
        }
    }
}
