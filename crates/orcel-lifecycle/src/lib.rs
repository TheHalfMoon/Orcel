//! Orcel per-user installation and lifecycle management.
//!
//! This crate backs the human-invoked `orcel` CLI. It is never reachable from
//! the MCP surface and adds no agent capability.

pub mod authority_grant;
pub mod config;
pub mod console;
pub mod doctor;
pub mod full_control;
pub mod health;
pub mod install;
pub mod ipc;
pub mod launchd;
pub mod layout;
pub mod legacy_state;
pub mod lifecycle;
pub mod linux;
pub mod logs;
pub mod manifest;
pub mod mcp;
pub mod mcp_host;
pub mod orceld_path;
pub mod per_os;
pub mod platform;
pub mod remote;
#[cfg(windows)]
pub mod runtime;
#[cfg(windows)]
pub mod start_menu;
pub mod tunnel_route;
#[cfg(unix)]
pub mod unix_install;
#[cfg(unix)]
pub mod unix_lock;
// Compiled on every OS so its decisions are tested on Windows too.
#[cfg_attr(not(unix), allow(dead_code))]
mod unix_lock_rules;
pub mod update;
pub mod version;

use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Usage,
    Prerequisite,
    Manifest,
    NotInstalled,
    Conflict,
    State,
    Platform,
    Io,
    Internal,
}

impl ErrorKind {
    /// Process exit code for this failure class.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Usage => 2,
            Self::Prerequisite => 3,
            Self::Manifest => 4,
            Self::NotInstalled => 5,
            Self::Conflict => 6,
            Self::State => 7,
            Self::Platform => 8,
            Self::Io => 9,
            Self::Internal => 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LifecycleError {
    pub kind: ErrorKind,
    pub message: String,
}

impl LifecycleError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Usage, message)
    }
    pub fn prerequisite(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Prerequisite, message)
    }
    pub fn manifest(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Manifest, message)
    }
    pub fn not_installed(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotInstalled, message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, message)
    }
    pub fn state(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::State, message)
    }
    pub fn platform(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Platform, message)
    }
    pub fn io(context: impl fmt::Display, error: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, format!("{context}: {error}"))
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LifecycleError {}

/// A process-unique suffix for temporary and staging names.
pub fn nonce() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!(
        "{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

/// Why the per-user install is refused on this OS (neither Windows nor
/// macOS).
#[cfg(all(not(windows), not(target_os = "macos")))]
const UNSUPPORTED: &str = "Orcel installation is supported on Windows and macOS only";

/// The host platform for the running build. On Windows, the Windows
/// per-user install. On macOS, the per-user install under
/// `~/Library/Application Support/Orcel` with its launchd agent
/// (`unix_install::MacosPlatform`), activated by the founder's approval of
/// the macOS M1 grain (SG-000136): an unsigned, not notarized development
/// build. Elsewhere every host query fails closed.
#[cfg(windows)]
pub fn host_platform() -> Box<dyn platform::Platform> {
    Box::new(platform::WindowsPlatform::default())
}

#[cfg(target_os = "macos")]
pub fn host_platform() -> Box<dyn platform::Platform> {
    Box::new(unix_install::MacosPlatform::default())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn host_platform() -> Box<dyn platform::Platform> {
    Box::new(UnsupportedPlatform)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
struct UnsupportedPlatform;

#[cfg(all(not(windows), not(target_os = "macos")))]
impl platform::Platform for UnsupportedPlatform {
    fn windows_build(&self) -> Result<u32, LifecycleError> {
        Err(LifecycleError::prerequisite(UNSUPPORTED))
    }
    fn is_avoidably_elevated(&self) -> Result<bool, LifecycleError> {
        Err(LifecycleError::prerequisite(UNSUPPORTED))
    }
    fn protect_tree(&self, _root: &std::path::Path) -> Result<(), LifecycleError> {
        Err(LifecycleError::platform("owner-only ACLs require Windows"))
    }
    fn verify_tree_acl(&self, _root: &std::path::Path) -> Result<(), LifecycleError> {
        Err(LifecycleError::platform("owner-only ACLs require Windows"))
    }
    fn add_user_path(&self, _dir: &std::path::Path) -> Result<bool, LifecycleError> {
        Err(LifecycleError::platform(
            "the user PATH is managed on Windows only",
        ))
    }
    fn remove_user_path(&self, _dir: &std::path::Path) -> Result<bool, LifecycleError> {
        Err(LifecycleError::platform(
            "the user PATH is managed on Windows only",
        ))
    }
    fn add_start_menu_entry(&self, _cli: &std::path::Path) -> Result<(), LifecycleError> {
        Err(LifecycleError::platform(
            "the Start Menu is on Windows only",
        ))
    }
    fn remove_start_menu_entry(&self, _cli: &std::path::Path) -> Result<bool, LifecycleError> {
        Err(LifecycleError::platform(
            "the Start Menu is on Windows only",
        ))
    }
    fn has_start_menu_entry(&self, _cli: &std::path::Path) -> Result<bool, LifecycleError> {
        Ok(false)
    }
    fn node_version(&self, node: &std::path::Path) -> Result<version::Version, LifecycleError> {
        platform::run_node_version(node)
    }
    fn os(&self) -> per_os::Os {
        per_os::Os::CURRENT
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::manifest::{
        sha256_bytes, ConfigSchemaRange, Manifest, ManifestFile, MANIFEST_FILE, MANIFEST_SCHEMA,
        REQUIRED_FILES,
    };
    use crate::platform::Platform;
    use crate::version::Version;
    use crate::LifecycleError;
    use std::cell::RefCell;
    use std::fs;
    use std::path::{Path, PathBuf};

    pub fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orcel-lifecycle-{label}-{}", crate::nonce()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Writes a synthetic release: every required file plus one nested
    /// dependency file, and a matching manifest. It has no Windows app.
    pub fn release_dir(version: &str) -> PathBuf {
        release_with(version, "release", &[])
    }

    /// As `release_dir`, with the Windows app.
    pub fn release_dir_with_app(version: &str) -> PathBuf {
        release_with(version, "release-app", &[crate::install::APP_FILE])
    }

    fn release_with(version: &str, label: &str, extra: &[&str]) -> PathBuf {
        let dir = temp_dir(&format!("{label}-{version}"));
        let mut files = Vec::new();
        let mut paths = REQUIRED_FILES
            .iter()
            .map(|path| path.to_string())
            .collect::<Vec<_>>();
        paths.push("app/orcel-mcp/node_modules/zod/package.json".into());
        paths.extend(extra.iter().map(|path| path.to_string()));
        for path in paths {
            let contents = format!("{path} for {version}").into_bytes();
            let target = crate::manifest::join_relative(&dir, &path);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, &contents).unwrap();
            files.push(ManifestFile {
                path,
                size: contents.len() as u64,
                sha256: sha256_bytes(&contents),
            });
        }
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            version: version.into(),
            config_schema: ConfigSchemaRange { min: 1, max: 1 },
            files,
        };
        fs::write(
            dir.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        dir
    }

    /// Deterministic platform double for logic tests. It records calls and
    /// reports configured outcomes; it never touches real ACLs or PATH.
    pub struct FakePlatform {
        pub build: u32,
        pub elevated: bool,
        pub node_major: u64,
        pub acl_ok: bool,
        pub path: RefCell<Vec<PathBuf>>,
        pub protected: RefCell<Vec<PathBuf>>,
        pub start_menu: RefCell<Option<PathBuf>>,
        pub start_menu_fails: bool,
        /// The OS whose words and version check apply (Windows by default).
        pub os: crate::per_os::Os,
        /// What `sw_vers -productVersion` says when `os` is macOS.
        pub macos_version: String,
        /// Whether this double has a service that carries the configuration
        /// (the macOS launchd agent), and the `orceld` paths it was pointed at.
        pub service: bool,
        pub refreshed: RefCell<Vec<PathBuf>>,
        /// Whether that service is loaded: every refresh loads it, and a test
        /// clears it to stand for an agent that was not loaded.
        pub service_loaded: std::cell::Cell<bool>,
        /// What `begin_runtime_session` returns instead of the real (Windows)
        /// session: `None` keeps the trait's default.
        pub runtime_session: Option<Option<crate::full_control::RuntimeSessionRecord>>,
    }

    impl Default for FakePlatform {
        fn default() -> Self {
            Self {
                build: 22_631,
                elevated: false,
                node_major: 24,
                acl_ok: true,
                path: RefCell::new(Vec::new()),
                protected: RefCell::new(Vec::new()),
                start_menu: RefCell::new(None),
                start_menu_fails: false,
                os: crate::per_os::Os::Windows,
                macos_version: "15.8.2".into(),
                service: false,
                refreshed: RefCell::new(Vec::new()),
                service_loaded: std::cell::Cell::new(false),
                runtime_session: None,
            }
        }
    }

    impl FakePlatform {
        pub fn protected_roots(&self) -> Vec<PathBuf> {
            self.protected.borrow().clone()
        }
    }

    impl Platform for FakePlatform {
        fn windows_build(&self) -> Result<u32, LifecycleError> {
            Ok(self.build)
        }
        fn is_avoidably_elevated(&self) -> Result<bool, LifecycleError> {
            Ok(self.elevated)
        }
        fn protect_tree(&self, root: &Path) -> Result<(), LifecycleError> {
            self.protected.borrow_mut().push(root.to_path_buf());
            // As the real platforms leave it: owner-only, so the macOS
            // private-root check (`Layout::ensure_private_root`) accepts a
            // root this double "protected".
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                    .map_err(|error| LifecycleError::io("protect the test root", error))?;
            }
            Ok(())
        }
        fn verify_tree_acl(&self, _root: &Path) -> Result<(), LifecycleError> {
            if self.acl_ok {
                Ok(())
            } else {
                Err(LifecycleError::platform("unexpected principal BU"))
            }
        }
        fn add_user_path(&self, dir: &Path) -> Result<bool, LifecycleError> {
            let mut path = self.path.borrow_mut();
            if path.iter().any(|entry| entry == dir) {
                return Ok(false);
            }
            path.push(dir.to_path_buf());
            Ok(true)
        }
        fn remove_user_path(&self, dir: &Path) -> Result<bool, LifecycleError> {
            let mut path = self.path.borrow_mut();
            let before = path.len();
            path.retain(|entry| entry != dir);
            Ok(path.len() != before)
        }
        fn add_start_menu_entry(&self, cli: &Path) -> Result<(), LifecycleError> {
            if self.start_menu_fails {
                return Err(LifecycleError::platform("no Start Menu here"));
            }
            *self.start_menu.borrow_mut() = Some(cli.to_path_buf());
            Ok(())
        }
        fn has_start_menu_entry(&self, cli: &Path) -> Result<bool, LifecycleError> {
            Ok(self.start_menu.borrow().as_deref() == Some(cli))
        }
        fn remove_start_menu_entry(&self, cli: &Path) -> Result<bool, LifecycleError> {
            let mut entry = self.start_menu.borrow_mut();
            if entry.as_deref() == Some(cli) {
                *entry = None;
                return Ok(true);
            }
            Ok(false)
        }
        fn node_version(&self, _node: &Path) -> Result<Version, LifecycleError> {
            Version::parse(&format!("{}.0.0", self.node_major))
        }
        fn os(&self) -> crate::per_os::Os {
            self.os
        }
        fn has_service(&self) -> bool {
            self.service
        }
        fn begin_runtime_session(
            &self,
            layout: &crate::layout::Layout,
        ) -> Result<Option<crate::full_control::RuntimeSessionRecord>, LifecycleError> {
            match &self.runtime_session {
                Some(session) => Ok(session.clone()),
                None => crate::full_control::begin_runtime_session(layout).map(Some),
            }
        }
        fn refresh_service(
            &self,
            _layout: &crate::layout::Layout,
            orceld: &Path,
        ) -> Result<bool, LifecycleError> {
            self.refreshed.borrow_mut().push(orceld.to_path_buf());
            Ok(self.service_loaded.replace(true))
        }
        fn os_version(&self) -> Result<crate::platform::OsVersion, LifecycleError> {
            use crate::platform::OsVersion;
            match self.os {
                crate::per_os::Os::MacOs => {
                    crate::platform::parse_macos_version(&self.macos_version)
                        .map(|(version, major)| OsVersion::MacOs { version, major })
                }
                _ => Ok(OsVersion::Windows { build: self.build }),
            }
        }
    }
}
