//! The one Git program every provider command runs, resolved once to an
//! absolute path, and the fixed environment it runs with.
//!
//! No program search: a bare `git` would be looked up through `PATH` (and,
//! on Windows, folders such as the current one), so a program of that name
//! placed earlier on the search path would run instead, and push would hand
//! it a credential. Instead:
//!
//! - Windows: Git for Windows' launcher under the Program Files folders
//!   (`Program Files\Git\cmd\git.exe`, the administrator-installed
//!   location Full Control also uses). The Program Files folders come from
//!   Windows (`SHGetKnownFolderPath`), never from the environment. The file
//!   and every folder from the Program Files folder down to it must be a
//!   plain file or folder, never a link or junction, and the installation,
//!   the launcher and the Git it starts must be owned by `SYSTEM`,
//!   Administrators or TrustedInstaller and changeable by no one else, the
//!   user included. A per-user install is not used.
//! - Linux and macOS: the first of a fixed list (`/usr/bin/git`,
//!   `/usr/local/bin/git`, `/opt/homebrew/bin/git`) whose resolved file and
//!   every folder above it are owned by root and writable by no one else.
//!
//! If none qualifies, every Git operation is refused. The child gets a
//! fixed, minimal `PATH` (Git's own folders and the system's), never the
//! caller's.

use crate::GitProviderError;
use orcel_contracts::FailureCode;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static PINNED: OnceLock<Result<PathBuf, String>> = OnceLock::new();

/// The pinned Git program, resolved on first use.
pub fn git_program() -> Result<&'static Path, GitProviderError> {
    match PINNED.get_or_init(resolve) {
        Ok(path) => Ok(path.as_path()),
        Err(why) => Err(GitProviderError::new(
            FailureCode::ProviderUnavailable,
            why.clone(),
        )),
    }
}

#[cfg(windows)]
fn resolve() -> Result<PathBuf, String> {
    let mut reasons: Vec<String> = Vec::new();
    // Review of #885: the Program Files folders as Windows knows them, never
    // from an environment variable.
    for base in orcel_platform::paths::program_files_folders() {
        let install = base.join("Git");
        let candidate = install.join("cmd").join("git.exe");
        if !candidate.is_file() {
            continue;
        }
        // The Program Files folder itself and everything below it down to
        // the program: no link or junction that could lead elsewhere.
        let mut plain = true;
        let mut at = Some(candidate.as_path());
        while let Some(path) = at {
            if crate::is_link(path) || orcel_platform::paths::is_junction(path) {
                plain = false;
                break;
            }
            if path == base {
                break;
            }
            at = path.parent();
        }
        if !plain {
            reasons.push(format!("{} is reached through a link", candidate.display()));
            continue;
        }
        // The installation, the launcher and the Git it starts: owned by an
        // administrative principal and changeable by no one else, the user
        // included.
        let mingw = install.join("mingw64");
        let mut checked = vec![install.clone(), install.join("cmd"), candidate.clone()];
        // Review of #885: and the folders Git starts its own commands from.
        for extra in [
            mingw.clone(),
            mingw.join("bin"),
            mingw.join("bin").join("git.exe"),
            mingw.join("libexec"),
            mingw.join("libexec").join("git-core"),
        ] {
            // Review of #885: skipped only when it is not there; any other
            // error refuses (the check below then reports it).
            match std::fs::symlink_metadata(&extra) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => checked.push(extra),
            }
        }
        match checked
            .iter()
            .try_for_each(|path| orcel_platform::paths::check_admin_only(path))
        {
            Ok(()) => return Ok(candidate),
            Err(why) => reasons.push(why),
        }
    }
    let mut message = "Git is not installed in a trusted location (Git for Windows under Program Files, owned by and changeable only by administrators); Orcel runs no other Git".to_owned();
    if !reasons.is_empty() {
        message.push_str(": ");
        message.push_str(&reasons.join("; "));
    }
    Err(message)
}

#[cfg(not(windows))]
fn resolve() -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    for candidate in [
        "/usr/bin/git",
        "/usr/local/bin/git",
        "/opt/homebrew/bin/git",
    ] {
        let Ok(resolved) = std::fs::canonicalize(candidate) else {
            continue;
        };
        if !resolved.is_file() {
            continue;
        }
        // The file and every folder above it: owned by root, writable by
        // no group and no one else.
        let trusted = resolved.ancestors().all(|path| {
            std::fs::metadata(path)
                .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
        });
        if trusted {
            return Ok(resolved);
        }
    }
    Err("Git is not installed in a trusted location (a root-owned /usr/bin/git, /usr/local/bin/git or /opt/homebrew/bin/git); Orcel runs no other Git".to_owned())
}

/// The fixed `PATH` the Git child gets: Git's own folders and the
/// system's, never the caller's.
#[cfg(windows)]
fn fixed_path(program: &Path) -> OsString {
    let root = system_root();
    let mut folders: Vec<PathBuf> = Vec::new();
    // `...\Git\cmd\git.exe`: the installation is two folders up.
    if let Some(install) = program.parent().and_then(Path::parent) {
        folders.push(install.join("cmd"));
        folders.push(install.join("mingw64").join("bin"));
        folders.push(install.join("usr").join("bin"));
    }
    folders.push(root.join("System32"));
    folders.push(root);
    std::env::join_paths(folders).unwrap_or_default()
}

#[cfg(not(windows))]
fn fixed_path(_program: &Path) -> OsString {
    OsString::from("/usr/bin:/bin")
}

#[cfg(windows)]
fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute() && root.join("System32").is_dir())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// After `env_clear`: the fixed environment every Git child gets besides
/// Orcel's own `GIT_*` settings. Only the temporary folders are taken from
/// the caller.
pub(crate) fn apply_env(command: &mut Command, program: &Path) {
    command.env("PATH", fixed_path(program));
    #[cfg(windows)]
    {
        let root = system_root();
        command
            .env("SystemRoot", &root)
            .env("WINDIR", &root)
            .env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    for name in ["TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

/// [`apply_env`] as name and value pairs, for callers that build the
/// environment themselves.
pub(crate) fn env_pairs(program: &Path) -> Vec<(String, String)> {
    let mut command = Command::new(program);
    command.env_clear();
    apply_env(&mut command, program);
    command
        .get_envs()
        .filter_map(|(name, value)| {
            Some((
                name.to_string_lossy().into_owned(),
                value?.to_string_lossy().into_owned(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_program_is_absolute_and_the_path_is_fixed() {
        let program = git_program().expect("Git in a trusted location");
        assert!(program.is_absolute(), "{}", program.display());
        assert!(program.is_file());
        let pairs = env_pairs(program);
        let path = pairs
            .iter()
            .find(|(name, _)| name == "PATH")
            .map(|(_, value)| value.clone())
            .expect("PATH");
        let caller = std::env::var("PATH").unwrap_or_default();
        assert_ne!(path, caller, "the caller's PATH is never passed on");
        assert!(!pairs.iter().any(|(name, _)| name == "Path"));
    }
}
