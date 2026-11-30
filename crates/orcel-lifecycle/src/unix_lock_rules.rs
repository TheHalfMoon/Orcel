//! Which folders the Linux and macOS lifecycle lock ([`crate::unix_lock`])
//! may work in, as pure decisions on an owner, a mode and the user a command
//! runs as. Kept apart from the lock so the decisions and their messages are
//! tested on every OS.
//!
//! - **The state root** must be the user's own. Root is no exception: what it
//!   made there would lock the owner out.
//! - **The nearest existing folder above a missing root**, where the lock
//!   would create the root:
//!   - for root, it must be root's, so `sudo orcel` with the person's `HOME`,
//!     or root in a container with a person's `HOME`, leaves nothing owned by
//!     root in a person's folder;
//!   - for anyone else, it must be the user's own, or root's and not writable
//!     by others unless it is sticky (as XP-01 accepts `/tmp`), so a first run
//!     with `HOME=/tmp` or `XDG_STATE_HOME=/tmp/x` works. The 0700 root keeps
//!     other users out;
//!   - for the owner's own folder (root's own, for root), one that others
//!     (o+w) can write must be sticky: a person's own 0777 folder, or for
//!     root a root-owned 0777 one, is refused, because there any user could
//!     remove a folder the lock just made and put a link in its place. A
//!     folder only its group can also write (0775, as Fedora's umask 002
//!     makes `~/.local/state`) is accepted, for a person in their own folder
//!     and for root in a root-owned one alike: a member of that group can
//!     then only keep the command from running there, because each folder
//!     the lock makes below it must be the user's own and is never followed
//!     as a link (see below), as with any group-writable home folder.
//! - **The folders the lock makes** below that folder, the root among them,
//!   are made one level at a time, each by its name in the folder opened
//!   before it (`mkdirat`, then `openat` without following a link), starting
//!   from the judged folder, opened once and checked to be the one judged.
//!   Each must then be a folder of the user's own, whoever made it: another
//!   user who makes one first (`/tmp/x`), or puts a link there, gets the lock
//!   refused, with nothing made below it. That user can still keep Orcel
//!   from starting there. Links on the way to the judged folder are followed,
//!   as for any path; nothing below it is.
//! - **Not judged here:** extended ACLs (macOS) and any folder above the
//!   nearest existing one. Before a command writes state, XP-01's check
//!   ([`crate::layout::Layout::ensure_private_root`] on macOS, orceld's own
//!   on every Unix) refuses a root or an ancestor that another user can
//!   change, an ACL grant included.

use std::path::Path;

/// The sticky bit: others may add entries, not remove or rename ours.
const STICKY: u32 = 0o1000;
/// Writable by the group or by others.
const GROUP_OR_OTHER_WRITE: u32 = 0o022;
/// Writable by others (anyone who is neither the owner nor in the group).
const OTHER_WRITE: u32 = 0o002;

/// Whether a command that runs as `uid` may use the existing state root
/// `root` of `owner`; the reason, ending in what to do, when it may not.
pub(crate) fn judge_root(root: &Path, owner: u32, uid: u32) -> Result<(), String> {
    if owner == uid {
        return Ok(());
    }
    let what = format!(
        "the Orcel state folder {} belongs to another user (uid {owner}, and this command runs as uid {uid}), so nothing was changed",
        root.display()
    );
    Err(if uid == 0 {
        format!("{what}; run it as that user, not as root (for example without sudo)")
    } else if owner == 0 {
        let hint = match shell_quoted(root) {
            Some(quoted) => format!(
                ": while no Orcel command runs, give it back with `sudo chown -R {uid} {quoted}`"
            ),
            None => String::new(),
        };
        format!("{what}; an earlier run as root (for example with sudo) may have made it{hint}")
    } else {
        what
    })
}

/// `path` as one POSIX shell word in single quotes, each `'` written as
/// `'\''`; `None` for a path that is not UTF-8 or holds a control character,
/// which a hint would not show faithfully.
fn shell_quoted(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(format!("'{}'", text.replace('\'', r"'\''")))
}

/// Whether a command that runs as `uid` may create the missing state root
/// `root` under `folder`, the nearest folder above it that exists, of `owner`
/// with mode bits `mode` (the sticky bit included); the reason when not.
pub(crate) fn judge_above(
    root: &Path,
    folder: &Path,
    owner: u32,
    mode: u32,
    uid: u32,
) -> Result<(), String> {
    // Whoever can write a folder that is not sticky can swap what is made in
    // it for a link, or for a folder of theirs.
    let not_sticky = mode & STICKY == 0;
    let ours = owner == uid;
    let allowed = if ours {
        // The group is the owner's choice (umask 002); others are anyone.
        !(not_sticky && mode & OTHER_WRITE != 0)
    } else {
        // A person under a folder of root's: the group counts too.
        uid != 0 && owner == 0 && !(not_sticky && mode & GROUP_OR_OTHER_WRITE != 0)
    };
    if allowed {
        return Ok(());
    }
    let what = format!(
        "the Orcel state folder {} is missing and would be made in {}",
        root.display(),
        folder.display()
    );
    Err(if ours {
        let hint = match shell_quoted(folder) {
            Some(quoted) => format!("remove that access with `chmod o-w {quoted}`, or "),
            None => String::new(),
        };
        format!(
            "{what}, which others can write and which is not sticky, where another user could put a link in place of a folder made there, so nothing was created; {hint}set XDG_STATE_HOME or HOME to a folder that others cannot write"
        )
    } else if uid == 0 {
        format!(
            "{what}, which belongs to another user (uid {owner}), so nothing was created; run it as that user, not as root (for example without sudo)"
        )
    } else if owner == 0 {
        format!(
            "{what}, which others can write and which is not sticky, so nothing was created; set XDG_STATE_HOME or HOME to a folder of your own"
        )
    } else {
        format!(
            "{what}, which belongs to another user (uid {owner}, and this command runs as uid {uid}), so nothing was created"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "/home/ana/.local/state/orcel";

    #[test]
    fn only_the_owner_uses_the_state_root() {
        let root = Path::new(ROOT);
        for (owner, uid, allowed) in [
            (501, 501, true),
            (0, 0, true),
            // sudo in a person's folder, a person in root's, and two people.
            (501, 0, false),
            (0, 501, false),
            (501, 502, false),
        ] {
            let result = judge_root(root, owner, uid);
            assert_eq!(result.is_ok(), allowed, "{owner} {uid}");
            if let Err(message) = result {
                assert!(message.contains("another user"), "{message}");
                assert!(message.contains("nothing was changed"), "{message}");
                assert_eq!(
                    message.contains("run it as that user"),
                    uid == 0,
                    "{message}"
                );
                assert_eq!(
                    message.contains("sudo chown -R 501"),
                    owner == 0,
                    "{message}"
                );
            }
        }
    }

    /// The chown hint is one shell word whatever the path holds, and is left
    /// out for a path it cannot show faithfully.
    #[test]
    fn the_chown_hint_quotes_the_path_for_the_shell() {
        let message = judge_root(Path::new("/home/an'a/My State"), 0, 501).unwrap_err();
        assert!(
            message.ends_with(r"`sudo chown -R 501 '/home/an'\''a/My State'`"),
            "{message}"
        );
        assert_eq!(
            shell_quoted(Path::new("/x/'$(id)'")).unwrap(),
            r"'/x/'\''$(id)'\'''"
        );
        let message = judge_root(Path::new("/home/ana\n/state"), 0, 501).unwrap_err();
        assert!(!message.contains("chown"), "{message}");
        assert!(message.contains("an earlier run as root"), "{message}");
    }

    /// Root, also in a container: only under a folder of root's.
    #[test]
    fn root_creates_the_state_root_only_under_a_folder_of_roots() {
        let (root, folder) = (Path::new(ROOT), Path::new("/home/ana"));
        assert!(judge_above(root, folder, 0, 0o755, 0).is_ok());
        assert!(judge_above(root, folder, 0, 0o1777, 0).is_ok());
        // Root's own folder that only its group can also write.
        assert!(judge_above(root, folder, 0, 0o775, 0).is_ok());
        // Root's own folder that others can write without the sticky bit.
        for mode in [0o777, 0o757, 0o703] {
            let message = judge_above(root, folder, 0, mode, 0).unwrap_err();
            assert!(message.contains("is not sticky"), "{message}");
            assert!(message.contains("nothing was created"), "{message}");
            assert!(!message.contains("another user ("), "{message}");
        }
        for mode in [0o700, 0o755, 0o1777] {
            let message = judge_above(root, folder, 1000, mode, 0).unwrap_err();
            assert!(message.contains("run it as that user"), "{message}");
            assert!(message.contains("nothing was created"), "{message}");
            assert!(message.contains("/home/ana"), "{message}");
        }
    }

    /// A first run with `HOME=/tmp` or `XDG_STATE_HOME=/tmp/x`: `/tmp` is
    /// root's and sticky.
    #[test]
    fn anyone_else_may_create_it_in_their_own_or_a_safe_folder_of_roots() {
        let root = Path::new("/tmp/x/orcel");
        let tmp = Path::new("/tmp");
        for (owner, mode, allowed) in [
            (1000, 0o700, true),
            (1000, 0o755, true),
            (1000, 0o1777, true),
            // Their own and group-writable (Fedora's umask 002).
            (1000, 0o775, true),
            (1000, 0o770, true),
            // Their own, but others can write it and it is not sticky.
            (1000, 0o777, false),
            (1000, 0o757, false),
            (1000, 0o703, false),
            // /tmp, and a root-owned folder nobody else can write.
            (0, 0o1777, true),
            (0, 0o755, true),
            // Root's and writable by its group or others without the sticky bit.
            (0, 0o777, false),
            (0, 0o775, false),
            (0, 0o757, false),
            // Another person's, sticky or not.
            (1001, 0o1777, false),
            (1001, 0o755, false),
        ] {
            let result = judge_above(root, tmp, owner, mode, 1000);
            assert_eq!(result.is_ok(), allowed, "{owner} {mode:o}");
            if let Err(message) = result {
                assert!(message.contains("nothing was created"), "{message}");
                assert!(!message.contains("run it as that user"), "{message}");
                let foreign = message.contains("belongs to another user");
                assert_eq!(foreign, owner != 0 && owner != 1000, "{message}");
                assert_eq!(
                    message.contains("`chmod o-w '/tmp'`"),
                    owner == 1000,
                    "{message}"
                );
                assert!(message.contains("not sticky") || foreign, "{message}");
            }
        }
    }
}
