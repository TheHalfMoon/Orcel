//! The empty hooks folder every provider Git command names in
//! `core.hooksPath`, so Git finds no hook to run.
//!
//! Review of #885: the folder is created inside Orcel's own private state
//! folder (`orcel_platform::stores::GIT_HOOKS`, which only the user, `SYSTEM` and
//! Administrators can reach), not in the shared temporary folder. Nothing a
//! lease root can name, and nothing in the workspace, can create, name or
//! fill it. A fresh folder is made for each command and removed after it;
//! the spawn gate admits a `core.hooksPath` only when it names exactly the
//! folder made for that command ([`crate::classes::Bound::hooks`]).

use crate::GitProviderError;
use orcel_contracts::FailureCode;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn failure(message: String) -> GitProviderError {
    GitProviderError::new(FailureCode::ProviderUnavailable, message)
}

/// One empty hooks folder, removed when dropped.
pub(crate) struct HooksDir {
    path: PathBuf,
    text: String,
}

impl HooksDir {
    pub(crate) fn create() -> Result<Self, GitProviderError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let state = orcel_platform::paths::state_root()
            .map_err(|error| failure(format!("Orcel's state folder: {error}")))?;
        let parent = orcel_platform::stores::GIT_HOOKS.path(&state);
        orcel_platform::paths::ensure_private_dir(&parent)
            .map_err(|error| failure(format!("Orcel's Git hooks folder: {error}")))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| failure(format!("read clock for hooks isolation: {error}")))?
            .as_nanos();
        for _ in 0..16u32 {
            let path = parent.join(format!(
                "{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    let path = fs::canonicalize(&path).map_err(|error| {
                        failure(format!("canonicalize the empty hooks folder: {error}"))
                    })?;
                    let text = plain_text(&path);
                    return Ok(Self { path, text });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(failure(format!("create the empty hooks folder: {error}")));
                }
            }
        }
        Err(failure(
            "could not allocate a unique empty hooks folder".to_owned(),
        ))
    }

    /// The folder as the `core.hooksPath` value names it.
    pub(crate) fn value(&self) -> &str {
        &self.text
    }
}

/// `\\?\C:\x` as `C:\x` (Git does not understand verbatim paths).
fn plain_text(path: &std::path::Path) -> String {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_owned(),
        _ => text.into_owned(),
    }
}

impl Drop for HooksDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hooks_folder_is_fresh_empty_and_in_orcels_state() {
        let state = orcel_platform::paths::state_root().expect("state root");
        let one = HooksDir::create().expect("hooks folder");
        let two = HooksDir::create().expect("hooks folder");
        assert_ne!(one.value(), two.value());
        let path = PathBuf::from(one.value());
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&path).expect("list").count(), 0);
        let state = fs::canonicalize(state).expect("state");
        let state = plain_text(&state);
        assert!(
            one.value().starts_with(&state),
            "{} is not in {state}",
            one.value()
        );
        drop(one);
        assert!(!path.exists(), "removed after the command");
    }
}
