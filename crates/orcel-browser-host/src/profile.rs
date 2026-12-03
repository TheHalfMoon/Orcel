//! SG-000074 dedicated ephemeral automation profile.
//!
//! Every host launch owns a fresh profile directory under Orcel state. The
//! directory carries a marker binding the engine fingerprint, so a foreign
//! or personal directory is never adopted. Profiles are deleted on clean
//! shutdown; there is no persistent profile mode in this grain.

use crate::error::{HostError, UnavailableReason};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const MARKER_FILE: &str = "orcel-browser-profile.json";
const MARKER_SCHEMA: &str = "orcel-browser-profile/1";

/// A Orcel-owned ephemeral automation profile directory.
pub struct AutomationProfile {
    dir: PathBuf,
    identity: String,
}

impl AutomationProfile {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Delete the profile directory. Best-effort removal failure is
    /// reported so cleanup gaps are visible, never silent.
    pub fn destroy(self) -> Result<(), HostError> {
        fs::remove_dir_all(&self.dir).map_err(HostError::from)
    }
}

/// Create a fresh ephemeral profile under `state_root`. The caller owns
/// `state_root`; personal and foreign directories are never adopted.
pub fn setup_ephemeral_profile(
    state_root: &Path,
    engine_fingerprint: &str,
) -> Result<AutomationProfile, HostError> {
    if !state_root.is_absolute() {
        return Err(HostError::Invalid(
            "profile state root must be absolute".into(),
        ));
    }
    let nonce: u64 = random_nonce();
    let dir = state_root.join(format!("browser-profile-{nonce:016x}"));
    if dir.exists() {
        return Err(HostError::Invalid(
            "profile directory already exists".into(),
        ));
    }
    fs::create_dir_all(&dir)?;
    let identity = profile_identity(engine_fingerprint, &dir);
    let marker = serde_json::json!({
        "schema": MARKER_SCHEMA,
        "engine_fingerprint": engine_fingerprint,
        "identity": identity,
    });
    fs::write(dir.join(MARKER_FILE), serde_json::to_vec(&marker).unwrap())?;
    Ok(AutomationProfile { dir, identity })
}

/// Mark a fresh, empty profile directory (SG-000108 product caller: the
/// host's own `ephemeral_profile_dir`) with this engine's marker, so
/// `adopt_profile` can re-check it before the launch (A9). A directory with
/// anything in it is refused.
#[cfg(any(
    test,
    all(
        windows,
        any(feature = "live-browser-test", feature = "live-browser-dev")
    )
))]
pub fn mark_profile(dir: &Path, engine_fingerprint: &str) -> Result<AutomationProfile, HostError> {
    if !dir.is_absolute() || fs::read_dir(dir)?.next().is_some() {
        return Err(HostError::Invalid(
            "only a fresh, empty profile directory is marked".into(),
        ));
    }
    let identity = profile_identity(engine_fingerprint, dir);
    let marker = serde_json::json!({
        "schema": MARKER_SCHEMA,
        "engine_fingerprint": engine_fingerprint,
        "identity": identity,
    });
    fs::write(dir.join(MARKER_FILE), serde_json::to_vec(&marker).unwrap())?;
    Ok(AutomationProfile {
        dir: dir.to_path_buf(),
        identity,
    })
}

/// WPB-01b: the engine fingerprint a marked profile directory was made
/// for, read only (`None` for an unmarked directory or a marker that is
/// not Orcel's). It decides which engine to prefer, never whether the
/// directory is adopted: `adopt_profile` still checks the marker in full.
#[cfg(any(
    test,
    all(
        windows,
        any(feature = "live-browser-test", feature = "live-browser-dev")
    )
))]
pub fn marked_engine(dir: &Path) -> Option<String> {
    let raw = read_marker(dir)?;
    let marker: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    if marker.get("schema").and_then(|v| v.as_str()) != Some(MARKER_SCHEMA) {
        return None;
    }
    marker
        .get("engine_fingerprint")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// Adopt an existing directory only if it carries our marker for this
/// engine. Anything else is refused, never repaired.
pub fn adopt_profile(dir: &Path, engine_fingerprint: &str) -> Result<AutomationProfile, HostError> {
    let raw = read_marker(dir).ok_or(HostError::Unavailable(UnavailableReason::LaunchFailed))?;
    let marker: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| HostError::Unavailable(UnavailableReason::LaunchFailed))?;
    if marker.get("schema").and_then(|v| v.as_str()) != Some(MARKER_SCHEMA) {
        return Err(HostError::Unavailable(UnavailableReason::LaunchFailed));
    }
    if marker.get("engine_fingerprint").and_then(|v| v.as_str()) != Some(engine_fingerprint) {
        return Err(HostError::Unavailable(UnavailableReason::LaunchFailed));
    }
    let identity = marker
        .get("identity")
        .and_then(|v| v.as_str())
        .ok_or(HostError::Unavailable(UnavailableReason::LaunchFailed))?;
    if identity != profile_identity(engine_fingerprint, dir) {
        return Err(HostError::Unavailable(UnavailableReason::LaunchFailed));
    }
    Ok(AutomationProfile {
        dir: dir.to_path_buf(),
        identity: identity.to_owned(),
    })
}

/// The most bytes a profile marker may hold. Orcel's own marker is a small
/// JSON object; anything larger is not Orcel's.
const MARKER_MAX_BYTES: u64 = 4096;

/// WPB-01b review: the bytes of `dir`'s marker file, read only from a
/// regular file that is not a link or another reparse point, and never more
/// than `MARKER_MAX_BYTES` (a larger file is not read to its end). Anything
/// else is `None`, which callers treat as "not Orcel's marker".
fn read_marker(dir: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let path = dir.join(MARKER_FILE);
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || is_reparse_point(&meta) {
        return None;
    }
    let file = fs::File::open(&path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut raw = Vec::new();
    file.take(MARKER_MAX_BYTES + 1).read_to_end(&mut raw).ok()?;
    if raw.len() as u64 > MARKER_MAX_BYTES {
        return None;
    }
    Some(raw)
}

/// Whether `meta` (from `symlink_metadata`) is a Windows reparse point.
#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Elsewhere a link is already not a regular file to `symlink_metadata`.
#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn profile_identity(engine_fingerprint: &str, dir: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"orcel-browser-profile/1");
    hasher.update(engine_fingerprint.as_bytes());
    hasher.update(dir.to_string_lossy().as_bytes());
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_nonce() -> u64 {
    // No randomness authority is needed: uniqueness across launches comes
    // from time plus process identity. Collisions fail closed at creation.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    now.wrapping_add((std::process::id() as u128) << 64) as u64
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_a_fresh_empty_directory_is_marked_and_then_adopted() {
        let dir = std::env::temp_dir().join(format!("orcel-mark-{:016x}", random_nonce()));
        fs::create_dir_all(&dir).unwrap();
        let marked = mark_profile(&dir, "Edge:1:x").unwrap();
        let adopted = adopt_profile(&dir, "Edge:1:x").unwrap();
        assert_eq!(marked.identity(), adopted.identity());
        assert!(
            adopt_profile(&dir, "Edge:2:x").is_err(),
            "another engine's marker"
        );
        assert!(
            mark_profile(&dir, "Edge:1:x").is_err(),
            "not empty any more"
        );
        assert!(mark_profile(Path::new("relative"), "Edge:1:x").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    use super::*;

    fn temp_root(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("orcel-host-profile-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ephemeral_profile_round_trip_and_destroy() {
        let root = temp_root("roundtrip");
        let profile = setup_ephemeral_profile(&root, "engine-fp").unwrap();
        assert!(profile.dir().join(MARKER_FILE).is_file());
        let adopted = adopt_profile(profile.dir(), "engine-fp").unwrap();
        assert_eq!(adopted.identity(), profile.identity());
        let dir = profile.dir().to_path_buf();
        profile.destroy().unwrap();
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    /// WPB-01b: the engine a marked profile was made for is read back;
    /// an unmarked or foreign directory names none.
    #[test]
    fn wpb01b_the_marked_engine_is_read_back_and_nothing_else() {
        let root = temp_root("wpb01b-marked");
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();
        assert_eq!(marked_engine(&data), None);
        mark_profile(&data, "Chromium:C:/chrome/chrome.exe").unwrap();
        assert_eq!(
            marked_engine(&data).as_deref(),
            Some("Chromium:C:/chrome/chrome.exe")
        );
        fs::write(data.join(MARKER_FILE), b"{\"engine_fingerprint\":\"x\"}").unwrap();
        assert_eq!(marked_engine(&data), None, "not Orcel's marker schema");
        fs::write(data.join(MARKER_FILE), b"not json").unwrap();
        assert_eq!(marked_engine(&data), None);
        let _ = fs::remove_dir_all(&root);
    }

    /// WPB-01b review: a marker larger than `MARKER_MAX_BYTES` is not
    /// Orcel's, even when it is otherwise a valid marker for the directory.
    #[test]
    fn wpb01b_an_oversized_marker_is_neither_read_nor_adopted() {
        let root = temp_root("wpb01b-oversized");
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();
        let fingerprint = "Edge:C:/edge/msedge.exe";
        mark_profile(&data, fingerprint).unwrap();
        assert!(adopt_profile(&data, fingerprint).is_ok());
        let marker_file = data.join(MARKER_FILE);
        let mut marker: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker_file).unwrap()).unwrap();
        marker["pad"] = serde_json::json!(" ".repeat(MARKER_MAX_BYTES as usize));
        fs::write(&marker_file, serde_json::to_vec(&marker).unwrap()).unwrap();
        assert!(fs::metadata(&marker_file).unwrap().len() > MARKER_MAX_BYTES);
        assert_eq!(marked_engine(&data), None);
        assert!(matches!(
            adopt_profile(&data, fingerprint),
            Err(HostError::Unavailable(UnavailableReason::LaunchFailed))
        ));
        // A marker that is not a regular file (here a directory) is neither.
        fs::remove_file(&marker_file).unwrap();
        fs::create_dir_all(&marker_file).unwrap();
        assert_eq!(marked_engine(&data), None);
        assert!(adopt_profile(&data, fingerprint).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    /// WPB-01b review: a marker that is a symbolic link is not followed,
    /// even to a valid marker for the directory.
    #[cfg(unix)]
    #[test]
    fn wpb01b_a_symlinked_marker_is_neither_read_nor_adopted() {
        let root = temp_root("wpb01b-symlink");
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();
        let fingerprint = "Chromium:/opt/chrome/chrome";
        mark_profile(&data, fingerprint).unwrap();
        let marker_file = data.join(MARKER_FILE);
        let elsewhere = root.join("marker-elsewhere.json");
        fs::rename(&marker_file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &marker_file).unwrap();
        assert_eq!(marked_engine(&data), None);
        assert!(matches!(
            adopt_profile(&data, fingerprint),
            Err(HostError::Unavailable(UnavailableReason::LaunchFailed))
        ));
        // The same marker as a regular file is Orcel's.
        fs::remove_file(&marker_file).unwrap();
        fs::rename(&elsewhere, &marker_file).unwrap();
        assert_eq!(marked_engine(&data).as_deref(), Some(fingerprint));
        assert!(adopt_profile(&data, fingerprint).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn foreign_directory_is_never_adopted() {
        let root = temp_root("foreign");
        assert!(adopt_profile(&root, "engine-fp").is_err());
        fs::write(root.join(MARKER_FILE), b"{}").unwrap();
        assert!(adopt_profile(&root, "engine-fp").is_err());
        let profile = setup_ephemeral_profile(&root, "engine-a").unwrap();
        assert!(adopt_profile(profile.dir(), "engine-b").is_err());
        let dir = profile.dir().to_path_buf();
        profile.destroy().unwrap();
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn relative_state_root_is_refused() {
        assert!(setup_ephemeral_profile(Path::new("relative"), "fp").is_err());
    }
}
