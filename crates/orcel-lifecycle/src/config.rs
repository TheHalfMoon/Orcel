//! User configuration in `state\config.json`: workspaces and the tunnel
//! profile. The tunnel runtime key is never stored here; it lives in
//! `state\secrets\tunnel-runtime-key` and is passed to the tunnel client by
//! file reference only.

use crate::layout::{read_json, write_bytes_atomic, write_json_atomic, Layout};
use crate::per_os::Os;
use crate::LifecycleError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONFIG_SCHEMA: &str = "orcel-config-v1";
/// Configuration schema version written by this build.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
const MAX_WORKSPACES: usize = 64;
const MAX_KEY_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEntry {
    pub id: String,
    pub root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelSettings {
    pub client: PathBuf,
    pub tunnel_id: String,
    /// SG-000135 OB-09: the one tool-surface profile the tunnel serves,
    /// chosen by the owner at `orcel tunnel setup --profile`: `core` (the
    /// default, and omitted when saved) or `browser_full`.
    #[serde(
        default = "default_tunnel_profile",
        skip_serializing_if = "is_default_tunnel_profile"
    )]
    pub profile: String,
}

fn default_tunnel_profile() -> String {
    orcel_policy::remote_session::REMOTE_PROFILE_CORE.to_owned()
}

// serde's skip_serializing_if hands the field by reference.
#[allow(clippy::ptr_arg)]
fn is_default_tunnel_profile(profile: &String) -> bool {
    profile == orcel_policy::remote_session::REMOTE_PROFILE_CORE
}

/// What approval prompts show of the content they approve: the person's saved choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalPreviews {
    /// A bounded preview, hidden when the content matches a credential pattern (the default).
    Content,
    /// Sizes only: prompts never show any of the content.
    Sizes,
}

impl ApprovalPreviews {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Sizes => "sizes",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "content" => Some(Self::Content),
            "sizes" => Some(Self::Sizes),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema: String,
    pub config_schema: u32,
    pub workspaces: Vec<WorkspaceEntry>,
    pub tunnel: Option<TunnelSettings>,
    /// Absent until the person chooses; absent means content previews. Left out of the file
    /// while unset, so a configuration saved without a choice reads the same in older builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_previews: Option<ApprovalPreviews>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: CONFIG_SCHEMA.into(),
            config_schema: CONFIG_SCHEMA_VERSION,
            workspaces: Vec::new(),
            tunnel: None,
            approval_previews: None,
        }
    }
}

impl Config {
    /// Loads the configuration; an absent file is an empty configuration.
    pub fn load(layout: &Layout) -> Result<Self, LifecycleError> {
        let config: Config = read_json(&layout.config_file())?.unwrap_or_default();
        config.validate_shape()?;
        Ok(config)
    }

    pub fn save(&self, layout: &Layout) -> Result<(), LifecycleError> {
        self.validate_shape()?;
        layout.ensure_private_root()?;
        std::fs::create_dir_all(layout.state_dir())
            .map_err(|error| LifecycleError::io("create state directory", error))?;
        write_json_atomic(&layout.config_file(), self)
    }

    fn validate_shape(&self) -> Result<(), LifecycleError> {
        if self.schema != CONFIG_SCHEMA {
            return Err(LifecycleError::state(
                "config.json has an unsupported schema",
            ));
        }
        if self.config_schema != CONFIG_SCHEMA_VERSION {
            return Err(LifecycleError::state(format!(
                "config.json schema version {} is not supported by this build (supports {CONFIG_SCHEMA_VERSION})",
                self.config_schema
            )));
        }
        if self.workspaces.len() > MAX_WORKSPACES {
            return Err(LifecycleError::state("too many workspaces configured"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for workspace in &self.workspaces {
            validate_workspace_id(&workspace.id)?;
            if !ids.insert(workspace.id.to_ascii_lowercase()) {
                return Err(LifecycleError::state(format!(
                    "duplicate workspace id {}",
                    workspace.id
                )));
            }
            if !workspace.root.is_absolute() {
                return Err(LifecycleError::state(format!(
                    "workspace {} root is not absolute",
                    workspace.id
                )));
            }
        }
        if let Some(tunnel) = &self.tunnel {
            validate_tunnel_id(&tunnel.tunnel_id)?;
            if !crate::tunnel_route::is_tunnel_profile(&tunnel.profile) {
                return Err(LifecycleError::state(
                    "tunnel profile must be core or browser_full",
                ));
            }
            if !tunnel.client.is_absolute() {
                return Err(LifecycleError::state("tunnel client path is not absolute"));
            }
        }
        Ok(())
    }

    /// Validates the workspace set exactly as the policy kernel will: every
    /// root must resolve to a directory that does not overlap Orcel
    /// protected state.
    pub fn check_workspaces_with_policy(&self) -> Result<(), LifecycleError> {
        if self.workspaces.is_empty() {
            return Err(LifecycleError::state(
                "no workspace is configured; run `orcel workspace add <id> <directory>`",
            ));
        }
        orcel_policy::PolicyEngine::new(
            self.workspaces
                .iter()
                .map(|workspace| orcel_policy::Workspace {
                    id: workspace.id.clone(),
                    root: workspace.root.clone(),
                })
                .collect(),
        )
        .map(|_| ())
        .map_err(|error| LifecycleError::state(error.message))
    }

    pub fn add_workspace(
        &mut self,
        id: &str,
        root: &Path,
    ) -> Result<WorkspaceEntry, LifecycleError> {
        validate_workspace_id(id)?;
        if self
            .workspaces
            .iter()
            .any(|workspace| workspace.id.eq_ignore_ascii_case(id))
        {
            return Err(LifecycleError::conflict(format!(
                "workspace {id} already exists"
            )));
        }
        let root = std::fs::canonicalize(root).map_err(|error| {
            LifecycleError::usage(format!("workspace directory cannot be resolved: {error}"))
        })?;
        let entry = WorkspaceEntry {
            id: id.to_string(),
            root: display_path(&root),
        };
        let mut candidate = self.clone();
        candidate.workspaces.push(entry.clone());
        candidate.check_workspaces_with_policy()?;
        *self = candidate;
        Ok(entry)
    }

    pub fn remove_workspace(&mut self, id: &str) -> Result<WorkspaceEntry, LifecycleError> {
        let index = self
            .workspaces
            .iter()
            .position(|workspace| workspace.id.eq_ignore_ascii_case(id))
            .ok_or_else(|| LifecycleError::usage(format!("workspace {id} is not configured")))?;
        Ok(self.workspaces.remove(index))
    }

    /// `ORCEL_WORKSPACES_JSON` for `orceld` and `orcel-mcp`.
    pub fn workspaces_json(&self) -> String {
        serde_json::to_string(
            &self
                .workspaces
                .iter()
                .map(|workspace| serde_json::json!({"id": workspace.id, "root": workspace.root}))
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".into())
    }

    pub fn default_workspace(&self) -> Option<&str> {
        self.workspaces
            .first()
            .map(|workspace| workspace.id.as_str())
    }
}

/// Removes the Windows verbatim prefix for display and configuration while
/// keeping the same location.
pub fn display_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

pub fn validate_workspace_id(id: &str) -> Result<(), LifecycleError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(LifecycleError::usage(
            "workspace id must be 1-64 characters of letters, digits, '-' or '_', starting with a letter or digit",
        ))
    }
}

pub fn validate_tunnel_id(id: &str) -> Result<(), LifecycleError> {
    let valid = id.strip_prefix("tunnel_").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    });
    if valid {
        Ok(())
    } else {
        Err(LifecycleError::usage(
            "tunnel id must match tunnel_<32 lowercase letters or digits>",
        ))
    }
}

/// Validates runtime key material without echoing it: 1-4096 printable,
/// non-whitespace ASCII bytes.
pub fn validate_runtime_key(key: &str) -> Result<(), LifecycleError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(LifecycleError::usage("runtime key is empty or too long"));
    }
    if !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(LifecycleError::usage(
            "runtime key must be printable ASCII without whitespace",
        ));
    }
    Ok(())
}

/// Stores the runtime key in the protected secrets directory.
pub fn store_runtime_key(layout: &Layout, key: &str) -> Result<(), LifecycleError> {
    validate_runtime_key(key)?;
    layout.ensure_private_root()?;
    std::fs::create_dir_all(layout.secrets_dir())
        .map_err(|error| LifecycleError::io("create secrets directory", error))?;
    write_bytes_atomic(&layout.runtime_key_file(), key.as_bytes())
}

/// The runtime key file's bytes now: `None` only when there is no such file.
/// Any other read error is an error, never an absent key: a rollback would
/// then delete a key it could not read.
pub fn read_runtime_key(path: &Path) -> Result<Option<Vec<u8>>, LifecycleError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LifecycleError::io(
            format!("read the runtime key file {}", path.display()),
            error,
        )),
    }
}

/// The current key's bytes, for a setup that may replace them. A current key
/// that cannot be read refuses, and says which file and what to do.
pub fn key_to_replace(layout: &Layout) -> Result<Option<Vec<u8>>, LifecycleError> {
    let path = layout.runtime_key_file();
    read_runtime_key(&path).map_err(|error| {
        LifecycleError::new(
            error.kind,
            format!(
                "{}. Nothing was changed: the current key could not be put back if the setup failed. Make {} a plain file you can read, or move it away, then run `orcel tunnel setup` again",
                error.message,
                path.display()
            ),
        )
    })
}

/// Stores `key` and returns the previous key file's bytes. A current key that
/// cannot be read refuses before anything is written.
pub fn replace_runtime_key(layout: &Layout, key: &str) -> Result<Option<Vec<u8>>, LifecycleError> {
    let previous = key_to_replace(layout)?;
    store_runtime_key(layout, key)?;
    Ok(previous)
}

/// Puts back what [`replace_runtime_key`] returned: the previous key's bytes,
/// or no key file when there was none.
pub fn restore_runtime_key(layout: &Layout, previous: Option<&[u8]>) -> Result<(), LifecycleError> {
    let path = layout.runtime_key_file();
    match previous {
        Some(bytes) => write_bytes_atomic(&path, bytes),
        None => std::fs::remove_file(&path)
            .or_else(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(error),
            })
            .map_err(|error| LifecycleError::io("remove the new runtime key", error)),
    }
}

fn is_setup_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SG-000135 OB-09: the id of the saved tunnel setup, which a launch pin
/// names. It is beside the configuration and not in it, so a build that does
/// not know it reads the configuration as before. `None` when there is none
/// yet; one that is malformed is an error.
pub fn read_setup_id(layout: &Layout) -> Result<Option<String>, LifecycleError> {
    let path = layout.tunnel_setup_id();
    let text = match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_default(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(setup_id_error(
                layout,
                LifecycleError::io("read the tunnel setup id", error),
            ))
        }
    };
    if is_setup_id(&text) {
        Ok(Some(text))
    } else {
        Err(LifecycleError::state(format!(
            "the tunnel setup id {} is malformed; {} (a start makes a new one)",
            path.display(),
            Os::CURRENT.restart_tunnel()
        )))
    }
}

/// Saves a new random setup id: what was launched under an earlier one is not
/// served any more.
pub fn renew_setup_id(layout: &Layout) -> Result<String, LifecycleError> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random)
        .map_err(|error| LifecycleError::platform(format!("read the OS random source: {error}")))?;
    let id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    layout.ensure_private_root()?;
    std::fs::create_dir_all(layout.state_dir())
        .map_err(|error| LifecycleError::io("create state directory", error))?;
    write_bytes_atomic(&layout.tunnel_setup_id(), id.as_bytes())
        .map_err(|error| setup_id_error(layout, error))?;
    Ok(id)
}

/// An id that cannot be read or replaced: which file, and what helps. It holds
/// nothing but the id, and the next start makes a new one.
fn setup_id_error(layout: &Layout, error: LifecycleError) -> LifecycleError {
    LifecycleError::new(
        error.kind,
        format!(
            "{}. Make {} a file you can read and replace, or move it away (a start makes a new one)",
            error.message,
            layout.tunnel_setup_id().display()
        ),
    )
}

/// The saved setup id, made now when there is none or it is malformed (an
/// install from before setup ids). For a supervisor that has taken its stop
/// event, so in its logon session nothing else runs that is pinned to an id.
pub fn ensure_setup_id(layout: &Layout) -> Result<String, LifecycleError> {
    ensure_with(read_setup_id(layout), || renew_setup_id(layout))
}

/// What [`ensure_setup_id`] does with what was `read`: an id is kept, none or
/// a malformed one is renewed, and one that could not be read is never
/// replaced (whatever it holds, it could be put back).
fn ensure_with(
    read: Result<Option<String>, LifecycleError>,
    renew: impl FnOnce() -> Result<String, LifecycleError>,
) -> Result<String, LifecycleError> {
    match read {
        Ok(Some(id)) => Ok(id),
        Ok(None) => renew(),
        Err(error) if error.kind == crate::ErrorKind::State => renew(),
        Err(error) => Err(error),
    }
}

/// Builds the closed `orcel-tunnel` configuration for the active version.
pub fn tunnel_config(
    layout: &Layout,
    config: &Config,
    active_version: &str,
) -> Result<orcel_tunnel::TunnelConfig, LifecycleError> {
    let tunnel = config.tunnel.as_ref().ok_or_else(|| {
        LifecycleError::state("the tunnel is not configured; run `orcel tunnel setup`")
    })?;
    let tunnel_config = orcel_tunnel::TunnelConfig {
        tunnel_client: tunnel.client.clone(),
        tunnel_id: tunnel.tunnel_id.clone(),
        runtime_key_file: layout.runtime_key_file(),
        mcp_command: layout
            .version_dir(active_version)
            .join(crate::per_os::mcp_host_file_name()),
        health_url_file: layout.health_url_file(),
        workspace_roots: config
            .workspaces
            .iter()
            .map(|workspace| workspace.root.clone())
            .collect(),
        launch_pin: None,
    };
    tunnel_config
        .validate()
        .map_err(|message| LifecycleError::state(format!("tunnel configuration: {message}")))?;
    Ok(tunnel_config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preview_choice_is_saved_only_once_made_and_unknown_values_refuse() {
        let unset = serde_json::to_string(&Config::default()).unwrap();
        assert!(!unset.contains("approval_previews"), "{unset}");
        let old: Config = serde_json::from_str(
            r#"{"schema":"orcel-config-v1","config_schema":1,"workspaces":[],"tunnel":null}"#,
        )
        .unwrap();
        assert_eq!(old.approval_previews, None);
        let sizes = Config {
            approval_previews: Some(ApprovalPreviews::Sizes),
            ..Config::default()
        };
        let saved = serde_json::to_string(&sizes).unwrap();
        assert!(saved.contains(r#""approval_previews":"sizes""#), "{saved}");
        assert_eq!(serde_json::from_str::<Config>(&saved).unwrap(), sizes);
        assert!(serde_json::from_str::<Config>(
            r#"{"schema":"orcel-config-v1","config_schema":1,"workspaces":[],"tunnel":null,"approval_previews":"all"}"#,
        )
        .is_err());
        assert_eq!(
            ApprovalPreviews::parse("sizes"),
            Some(ApprovalPreviews::Sizes)
        );
        assert_eq!(ApprovalPreviews::parse("Sizes"), None);
    }
    use crate::test_support::temp_dir;

    /// Only a missing key file is an absent key. A key that cannot be read
    /// (here a folder at its path, on every OS) refuses, and replacing it
    /// then changes nothing, so no rollback can delete it.
    #[test]
    fn an_unreadable_runtime_key_is_never_taken_as_absent() {
        let dir = temp_dir("runtime-key-read");
        let layout = Layout::new(&dir);
        let path = layout.runtime_key_file();
        assert_eq!(read_runtime_key(&path).unwrap(), None, "no folder yet");
        std::fs::create_dir_all(layout.secrets_dir()).unwrap();
        assert_eq!(read_runtime_key(&path).unwrap(), None);
        std::fs::write(&path, b"old-key").unwrap();
        assert_eq!(read_runtime_key(&path).unwrap().unwrap(), b"old-key");

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"kept").unwrap();
        let error = read_runtime_key(&path).unwrap_err();
        assert_eq!(error.kind, crate::ErrorKind::Io);
        let shown = path.display().to_string();
        assert!(error.message.contains(&shown), "{}", error.message);
        for refused in [
            key_to_replace(&layout),
            replace_runtime_key(&layout, "new-key"),
        ] {
            let error = refused.unwrap_err();
            assert_eq!(error.kind, crate::ErrorKind::Io);
            for said in [
                &*shown,
                "Nothing was changed",
                "move it away",
                "`orcel tunnel setup` again",
            ] {
                assert!(error.message.contains(said), "{said}: {}", error.message);
            }
        }
        assert_eq!(std::fs::read(path.join("inside")).unwrap(), b"kept");
        let left: Vec<_> = std::fs::read_dir(layout.secrets_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(left, [path], "nothing else was written");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Replacing a key gives back exactly the old file's bytes (not trimmed,
    /// not the new ones), and a rollback restores them; with no old key it
    /// leaves no key file.
    #[test]
    fn a_replaced_runtime_key_is_restored_byte_for_byte() {
        let dir = temp_dir("runtime-key-restore");
        // Made private by the code under test; macOS refuses a wider one.
        let layout = Layout::new(dir.join("Orcel"));
        let path = layout.runtime_key_file();
        // No key before.
        let previous = replace_runtime_key(&layout, "first-key").unwrap();
        assert_eq!(previous, None);
        assert_eq!(std::fs::read(&path).unwrap(), b"first-key");
        restore_runtime_key(&layout, previous.as_deref()).unwrap();
        assert!(!path.exists());
        restore_runtime_key(&layout, None).unwrap();
        // A key before, in bytes this build would not write itself.
        let old: &[u8] = b"old-key \xff\r\n";
        std::fs::write(&path, old).unwrap();
        let previous = replace_runtime_key(&layout, "new-key").unwrap();
        assert_eq!(previous.as_deref(), Some(old));
        assert_eq!(std::fs::read(&path).unwrap(), b"new-key");
        restore_runtime_key(&layout, previous.as_deref()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), old);
        // A key that setup refuses replaces nothing.
        assert!(replace_runtime_key(&layout, "two words").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), old);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// SG-000135 OB-09: each setup id is new and random, an absent or
    /// malformed one is made by a start, an existing one is kept, one that
    /// cannot be read is never replaced, and the configuration of a build that
    /// does not know it is untouched.
    #[test]
    fn ob09_the_setup_id_is_made_kept_and_renewed() {
        let dir = temp_dir("setup-id");
        let layout = Layout::new(dir.join("Orcel"));
        assert_eq!(read_setup_id(&layout).unwrap(), None);
        let first = ensure_setup_id(&layout).unwrap();
        assert!(is_setup_id(&first), "{first}");
        assert_eq!(read_setup_id(&layout).unwrap().as_deref(), Some(&*first));
        assert_eq!(ensure_setup_id(&layout).unwrap(), first);
        let second = renew_setup_id(&layout).unwrap();
        assert_ne!(first, second);
        assert_eq!(ensure_setup_id(&layout).unwrap(), second);
        let path = layout.tunnel_setup_id();
        for bad in [
            "",
            "x",
            &first[1..],
            &first.to_uppercase(),
            &format!("{first}\n"),
        ] {
            std::fs::write(&path, bad).unwrap();
            let error = read_setup_id(&layout).unwrap_err();
            assert!(error.message.contains("malformed"), "{}", error.message);
            let made = ensure_setup_id(&layout).unwrap();
            assert!(is_setup_id(&made) && made != first && made != second);
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let shown = path.display().to_string();
        for refused in [ensure_setup_id(&layout), renew_setup_id(&layout)] {
            let error = refused.unwrap_err();
            assert_eq!(error.kind, crate::ErrorKind::Io);
            for said in [&*shown, "or move it away", "a start makes a new one"] {
                assert!(error.message.contains(said), "{}", error.message);
            }
        }
        assert!(path.is_dir());
        assert!(!layout.config_file().exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// SG-000135 OB-09: an id that could not be read is never replaced, for
    /// any error of reading it; only none or a malformed one is renewed.
    #[test]
    fn ob09_an_unreadable_setup_id_is_never_replaced() {
        let renewed = std::cell::Cell::new(0);
        let renew = || {
            renewed.set(renewed.get() + 1);
            Ok("new".to_owned())
        };
        let io = |kind| {
            let error = std::io::Error::from(kind);
            LifecycleError::io("read the tunnel setup id", error)
        };
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
            std::io::ErrorKind::IsADirectory,
        ] {
            let error = ensure_with(Err(io(kind)), renew).unwrap_err();
            assert_eq!(error.kind, crate::ErrorKind::Io);
        }
        for kind in [crate::ErrorKind::Platform, crate::ErrorKind::Internal] {
            let error = LifecycleError::new(kind, "no");
            assert!(ensure_with(Err(error), renew).is_err());
        }
        assert_eq!(renewed.get(), 0);
        assert_eq!(ensure_with(Ok(Some("old".into())), renew).unwrap(), "old");
        assert_eq!(renewed.get(), 0);
        assert_eq!(ensure_with(Ok(None), renew).unwrap(), "new");
        let malformed = LifecycleError::state("malformed");
        assert_eq!(ensure_with(Err(malformed), renew).unwrap(), "new");
        assert_eq!(renewed.get(), 2);
    }

    #[test]
    fn ids_are_validated() {
        for id in ["default", "repo-1", "A_b"] {
            validate_workspace_id(id).unwrap();
        }
        for id in ["", "-x", "a b", "a/b", "é", &"a".repeat(65)] {
            assert!(validate_workspace_id(id).is_err(), "{id:?}");
        }
        validate_tunnel_id("tunnel_0123456789abcdefghijklmnopqrstuv").unwrap();
        for id in [
            "tunnel_0123456789ABCDEFGHIJKLMNOPQRSTUV",
            "tunnel_short",
            "tunnel-0123456789abcdefghijklmnopqrstuv",
        ] {
            assert!(validate_tunnel_id(id).is_err(), "{id:?}");
        }
    }

    #[test]
    fn runtime_keys_are_validated_without_whitespace() {
        validate_runtime_key("sk-abc_DEF.123").unwrap();
        for key in ["", "has space", "tab\t", "new\nline", "caf\u{e9}"] {
            assert!(validate_runtime_key(key).is_err(), "{key:?}");
        }
        assert!(validate_runtime_key(&"k".repeat(4097)).is_err());
    }

    #[test]
    fn workspace_add_applies_policy_admission_and_round_trips() {
        let base = temp_dir("config");
        let layout = Layout::new(base.join("Orcel"));
        let project = base.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let mut config = Config::default();
        config.add_workspace("default", &project).unwrap();
        assert!(config.add_workspace("DEFAULT", &project).is_err());
        assert!(config
            .add_workspace("missing", &base.join("missing"))
            .is_err());
        config.save(&layout).unwrap();
        let loaded = Config::load(&layout).unwrap();
        assert_eq!(loaded, config);
        let parsed: serde_json::Value = serde_json::from_str(&loaded.workspaces_json()).unwrap();
        assert_eq!(parsed[0]["id"], "default");
        assert_eq!(loaded.default_workspace(), Some("default"));
        let mut loaded = loaded;
        loaded.remove_workspace("default").unwrap();
        assert!(loaded.check_workspaces_with_policy().is_err());
    }

    #[test]
    fn unsupported_schema_version_fails_closed() {
        let base = temp_dir("config-schema");
        let layout = Layout::new(base.join("Orcel"));
        std::fs::create_dir_all(layout.state_dir()).unwrap();
        std::fs::write(
            layout.config_file(),
            br#"{"schema":"orcel-config-v1","config_schema":2,"workspaces":[],"tunnel":null}"#,
        )
        .unwrap();
        let error = Config::load(&layout).unwrap_err();
        assert!(error.message.contains("not supported"));
    }

    #[test]
    fn verbatim_prefix_is_removed_for_display() {
        assert_eq!(
            display_path(Path::new(r"\\?\C:\work")),
            PathBuf::from(r"C:\work")
        );
        assert_eq!(
            display_path(Path::new(r"\\?\UNC\server\share")),
            PathBuf::from(r"\\server\share")
        );
    }

    /// SG-000135 OB-09: a tunnel saved before profiles existed loads as
    /// `core`, `core` is not written out, `browser_full` round-trips, and any
    /// other profile is refused.
    #[test]
    fn ob09_the_tunnel_profile_defaults_to_core_and_only_core_or_browser_full_load() {
        let legacy: TunnelSettings = serde_json::from_str(
            r#"{"client":"C:\\tunnel-client.exe","tunnel_id":"tunnel_0123456789abcdefghijklmnopqrstuv"}"#,
        )
        .unwrap();
        assert_eq!(legacy.profile, "core");
        let written = serde_json::to_value(&legacy).unwrap();
        assert!(written.get("profile").is_none(), "{written}");
        let browser = TunnelSettings {
            profile: "browser_full".into(),
            ..legacy.clone()
        };
        let text = serde_json::to_string(&browser).unwrap();
        assert_eq!(
            serde_json::from_str::<TunnelSettings>(&text).unwrap(),
            browser
        );
        for (profile, ok) in [
            ("core", true),
            ("browser_full", true),
            ("browser_structured", false),
            ("desktop_structured", false),
            ("", false),
        ] {
            let config = Config {
                tunnel: Some(TunnelSettings {
                    client: std::env::temp_dir().join("tunnel-client.exe"),
                    profile: profile.into(),
                    ..legacy.clone()
                }),
                ..Config::default()
            };
            assert_eq!(config.validate_shape().is_ok(), ok, "{profile}");
        }
    }
}
