//! Founder decision of 2026-12-02: Git is restored where it can be
//! authorized and enforced, split into operation classes that are each
//! authorized on their own. This supersedes, for engineering, the decision of
//! 2026-11-23 that kept every Git operation off until Git runs inside an OS
//! sandbox.
//!
//! Six classes, each with its own scope and approval rule:
//!
//! | Class | Scope | Approval |
//! |---|---|---|
//! | read | `git.read` | none: the caller's read access admits it |
//! | workspace modification | `git.workspace` | a fresh OS approval dialog on every call |
//! | commit | `git.commit` | a fresh OS approval dialog on every call |
//! | push (and fetch) | `git.push` | a fresh OS approval dialog on every call |
//! | merge | `git.merge` | not offered: needs OS confinement first |
//! | destructive | `git.destructive` | not offered: needs OS confinement first |
//!
//! The approval is the existing one: orceld's approval broker, whose prompt
//! is the Windows approval dialog, single-use and bound to the digest of
//! exactly what runs. Nothing in Orcel's own interface approves. A standing
//! approval never stands in for a Git class (the dispatcher and the grant
//! offer none for Git).
//!
//! Two gates enforce the classes. Every request names one Git operation, and
//! [`request_class`] says which class it belongs to; orceld refuses a Git
//! request whose class is not offered before any policy, lease, approval or
//! journal step. Every Git process the provider starts passes [`admit_for`]
//! first, at the one place each process starts: only the exact forms listed
//! here run, of the class of the request they serve, with nothing before the
//! subcommand but Orcel's own `-c` overrides, and a form of the merge or
//! destructive class is refused there whatever asked for it. Git is never given a shell, a command line
//! from a caller, or a subcommand a caller names.

use crate::GitProviderError;
use orcel_contracts::FailureCode;

/// Whether Git runs inside an OS sandbox (a restricted token, an AppContainer
/// or an equivalent the owner sets up). It does not yet; the classes that
/// need it stay off. One compiled constant decides: no environment
/// variable, configuration, request field, policy or Cargo feature reaches
/// it. Setting it up is on the founder action list.
const OS_CONFINED: bool = false;

/// One separately authorized class of Git operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GitOperationClass {
    /// Status, diff, log, previews and the state reads approvals are bound
    /// to. Changes nothing.
    Read,
    /// Stage, unstage and create a branch (without a checkout): the index
    /// and local refs, never a working tree file.
    WorkspaceModification,
    /// Record the staged change as a new commit on the current branch.
    Commit,
    /// Push one approved ref fast-forward to one approved remote, and fetch
    /// one approved ref into a remote-tracking ref: the exchanges with a
    /// remote.
    Push,
    /// Merge, pull, cherry-pick, revert, apply.
    Merge,
    /// Reset --hard, clean, branch delete, force push, history rewrite and
    /// anything else that discards work.
    Destructive,
}

/// How a class is approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassApproval {
    /// Nothing is asked.
    None,
    /// A fresh approval in the OS approval dialog on every call, single-use
    /// and bound to the action's digest. Nothing stands in for it.
    EveryCall,
    /// Not offered: no Orcel Git operation of this class runs.
    NotOffered,
}

impl GitOperationClass {
    /// Every class.
    pub const ALL: [Self; 6] = [
        Self::Read,
        Self::WorkspaceModification,
        Self::Commit,
        Self::Push,
        Self::Merge,
        Self::Destructive,
    ];

    /// The class's own scope, as approvals, the audit chain and status
    /// reports name it.
    pub fn scope(self) -> &'static str {
        match self {
            Self::Read => "git.read",
            Self::WorkspaceModification => "git.workspace",
            Self::Commit => "git.commit",
            Self::Push => "git.push",
            Self::Merge => "git.merge",
            Self::Destructive => "git.destructive",
        }
    }

    /// The class in words, for the approval dialog.
    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "read the repository",
            Self::WorkspaceModification => "change the index or a local branch",
            Self::Commit => "commit",
            Self::Push => "exchange with a remote",
            Self::Merge => "merge",
            Self::Destructive => "discard or rewrite work",
        }
    }

    /// Whether the class needs Git to run inside an OS sandbox before any
    /// of its operations is offered.
    pub fn needs_os_confinement(self) -> bool {
        matches!(self, Self::Merge | Self::Destructive)
    }

    /// Whether any Orcel Git operation of this class runs now. The merge
    /// and destructive classes need OS confinement, which is not in place,
    /// and even then stay off until a reviewed change adds an operation.
    pub fn offered(self) -> bool {
        match self {
            Self::Read | Self::WorkspaceModification | Self::Commit | Self::Push => true,
            Self::Merge | Self::Destructive => false,
        }
    }

    /// How the class is approved. The match is exhaustive on purpose: a new
    /// class does not compile until someone decides how it is approved.
    pub fn approval(self) -> ClassApproval {
        if !self.offered() {
            return ClassApproval::NotOffered;
        }
        match self {
            Self::Read => ClassApproval::None,
            Self::WorkspaceModification | Self::Commit | Self::Push => ClassApproval::EveryCall,
            Self::Merge | Self::Destructive => ClassApproval::NotOffered,
        }
    }

    /// Refuses a class that is not offered.
    pub fn require_offered(self) -> Result<(), GitProviderError> {
        if self.offered() {
            return Ok(());
        }
        Err(GitProviderError::new(
            FailureCode::CapabilityDenied,
            not_offered_message(self),
        ))
    }
}

/// What a refused class answers.
pub fn not_offered_message(class: GitOperationClass) -> String {
    format!(
        "Orcel does not offer Git operations of the {} class ({}): they need Git to run inside an OS sandbox first",
        class.scope(),
        class.label()
    )
}

/// Whether Git runs inside an OS sandbox now (it does not; see
/// [`GitOperationClass::needs_os_confinement`]).
pub fn os_confined() -> bool {
    OS_CONFINED
}

/// The class of one Git request: the Safe-mode capabilities (`git.*`) and
/// Full Control's Git operations (`fc.git`). `None` for anything that is no
/// Git operation Orcel offers, which orceld refuses.
pub fn request_class(capability: &str, operation: &str) -> Option<GitOperationClass> {
    use GitOperationClass::*;
    let class = match (capability, operation) {
        ("git.status", "status")
        | ("git.diff", "diff")
        | ("git.log", "log")
        | ("git.fetch.preview", "preview")
        | ("git.push.preview", "preview")
        | ("fc.git", "git_status")
        | ("fc.git", "git_diff")
        | ("fc.git", "git_log") => Read,
        ("git.stage", "stage")
        | ("git.unstage", "unstage")
        | ("git.branch.create", "create")
        | ("fc.git", "git_add")
        | ("fc.git", "git_unstage")
        | ("fc.git", "git_branch_create") => WorkspaceModification,
        ("git.commit", "commit") | ("fc.git", "git_commit") => Commit,
        ("git.push", "push") | ("git.fetch", "fetch") => Push,
        ("git.merge", _) | ("git.pull", _) | ("git.cherry-pick", _) | ("git.revert", _) => Merge,
        ("git.push", "force-push")
        | ("git.push", "delete")
        | ("git.reset", _)
        | ("git.clean", _)
        | ("git.branch.delete", _)
        | ("git.rebase", _)
        | ("git.history", _) => Destructive,
        _ => return None,
    };
    Some(class)
}

/// What only the call site knows about one command: the values Orcel itself
/// made for it. The gate admits a form that names one of them only when it
/// names exactly that value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bound<'a> {
    /// The empty hooks folder Orcel created for this command, in its private
    /// state folder (`core.hooksPath`).
    pub hooks: Option<&'a str>,
    /// Orcel's own pinned address for the remote host
    /// (`http.curloptResolve`, `+host:port:address`).
    pub resolve: Option<&'a str>,
    /// The branch this operation has just created (its full ref) and the
    /// commit it was created at: the only branch `HEAD` may be pointed at,
    /// and the only one the operation may remove again, while it still holds
    /// that commit.
    pub created: Option<(&'a str, &'a str)>,
}

/// The `-c` overrides that may stand before the subcommand: only Orcel's
/// own, each with its own value, and the values only the call site knows
/// exactly as it made them. Anything else is refused.
fn admitted_override(pair: &str, bound: &Bound<'_>) -> bool {
    const EXACT: &[&str] = &[
        "safe.bareRepository=explicit",
        "diff.ignoreSubmodules=all",
        "status.submoduleSummary=false",
        "submodule.recurse=false",
        "status.showUntrackedFiles=no",
        "core.fsmonitor=false",
        "core.pager=cat",
        "core.protectNTFS=true",
        "core.protectHFS=true",
        "log.showSignature=false",
        "gc.auto=0",
        "maintenance.auto=false",
        "core.alternateRefsCommand=",
        "rerere.enabled=false",
        "rerere.autoUpdate=false",
        "core.untrackedCache=false",
        "commit.gpgSign=false",
        "tag.gpgSign=false",
        "credential.helper=",
        "core.askPass=",
        "protocol.https.allow=always",
        "protocol.http.allow=never",
        "protocol.ssh.allow=never",
        "protocol.git.allow=never",
        "protocol.file.allow=never",
        "protocol.ext.allow=never",
        "http.followRedirects=false",
        "http.sslVerify=true",
        "http.proxy=",
        "https.proxy=",
        "http.saveCookies=false",
        "http.cookieFile=NUL",
        "http.cookieFile=/dev/null",
        "push.followTags=false",
        "push.gpgSign=false",
        "push.pushOption=",
    ];
    if EXACT.contains(&pair) {
        return true;
    }
    if let Some(hooks) = pair.strip_prefix("core.hooksPath=") {
        return !hooks.is_empty() && bound.hooks == Some(hooks);
    }
    if let Some(resolve) = pair.strip_prefix("http.curloptResolve=") {
        return resolve.starts_with('+') && bound.resolve == Some(resolve);
    }
    // A filter driver, switched off: its programs empty, not required.
    if let Some(rest) = pair.strip_prefix("filter.") {
        let Some((key, value)) = rest.split_once('=') else {
            return false;
        };
        let Some((driver, variable)) = key.rsplit_once('.') else {
            return false;
        };
        return !driver.is_empty()
            && matches!(
                (variable, value),
                ("clean", "") | ("smudge", "") | ("process", "") | ("required", "false")
            );
    }
    false
}

/// A word that is a value, never an option: not empty, no leading `-`, no
/// whitespace or control character.
fn plain(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && !word.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn object_id(word: &str) -> bool {
    matches!(word.len(), 40 | 64) && word.bytes().all(|b| b.is_ascii_hexdigit())
}

fn absent_id(word: &str) -> bool {
    matches!(word.len(), 40 | 64) && word.bytes().all(|b| b == b'0')
}

/// A full ref name under `namespace` that names exactly one ref: no
/// pattern, revision or range syntax and nothing Git's own ref-name rules
/// refuse, so it can never match more than the one ref it spells.
fn under(word: &str, namespace: &str) -> bool {
    plain(word) && word.len() > namespace.len() && word.starts_with(namespace) && one_ref(word)
}

fn one_ref(word: &str) -> bool {
    !word.contains(['*', '^', '~', ':', '?', '[', '\\'])
        && !word.contains("..")
        && !word.contains("@{")
        && !word.ends_with('/')
        && !word.ends_with('.')
        && word.split('/').all(|part| {
            !part.is_empty() && part != "@" && !part.starts_with('.') && !part.ends_with(".lock")
        })
}

/// A pathspec the provider itself writes after `--`: `:(literal)` and a
/// path, so Git reads no other magic and no option.
fn literal_pathspec(word: &str) -> bool {
    word.strip_prefix(":(literal)")
        .is_some_and(|path| !path.is_empty() && !path.contains('\0'))
}

fn literal_pathspecs(words: &[&str]) -> bool {
    !words.is_empty() && words.iter().all(|word| literal_pathspec(word))
}

/// A repository-relative path the provider checked, after `--`: relative,
/// inside the repository, with no pathspec magic.
fn checked_path(word: &str) -> bool {
    let bytes = word.as_bytes();
    !word.is_empty()
        && !word.starts_with([':', '/', '\\'])
        && !(bytes.len() >= 2 && bytes[1] == b':')
        && !word.contains('\0')
        && word.split(['/', '\\']).all(|part| part != "..")
}

fn https_url(word: &str) -> bool {
    plain(word) && word.starts_with("https://")
}

/// One ref onto another, each side one exact ref: never forced (`+`), never
/// a deletion (empty source), never a pattern.
fn refspec(word: &str, destination: &str) -> bool {
    word.split_once(':')
        .is_some_and(|(source, target)| under(source, "refs/") && under(target, destination))
}

const STATE_MARKERS: [&str; 7] = [
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_LOG",
    "rebase-merge",
    "rebase-apply",
    "sequencer",
];

const LOG_FORMAT: &str = "--format=%H%x09%h%x09%an%x09%aI%x09%s";

fn log_count(word: &str) -> bool {
    word.strip_prefix("--max-count=")
        .and_then(|count| count.parse::<u32>().ok())
        .is_some_and(|count| (1..=100).contains(&count))
        && !word.contains('+')
}

/// The class of one Git command, from the subcommand on. Only exact forms
/// pass: every form Orcel runs is listed whole, each option matched exactly
/// and in place, and nothing follows `--` but the paths the provider wrote.
/// A form not listed never runs.
fn command_class(command: &[&str], bound: &Bound<'_>) -> Result<GitOperationClass, String> {
    use GitOperationClass::*;
    let class = match command {
        // Read.
        ["status", "--porcelain=v2", "--branch", "--untracked-files=all", "--ignore-submodules=all"] => {
            Read
        }
        ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=3", "--ignore-submodules=all"]
        | ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=3", "--ignore-submodules=all", "--cached"]
        | ["diff", "--cached", "--name-only", "--no-ext-diff", "--no-textconv", "--no-color"] => {
            Read
        }
        ["log", count, "--date=iso-strict", format, "--no-decorate"]
            if log_count(count) && *format == LOG_FORMAT =>
        {
            Read
        }
        ["rev-parse", "--show-toplevel"]
        | ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir"] => Read,
        ["rev-parse", "--verify", revision] if plain(revision) => Read,
        ["rev-parse", "--git-path", marker] if STATE_MARKERS.contains(marker) => Read,
        ["ls-files", "--stage", "-z"] => Read,
        ["ls-files", "-z", "--", paths @ ..] | ["ls-files", "--stage", "-z", "--", paths @ ..]
            if literal_pathspecs(paths) =>
        {
            Read
        }
        ["ls-files", "--stage", "--", path] if literal_pathspec(path) => Read,
        ["check-ignore", "-z", "--stdin"] => Read,
        ["config", "--list", "--show-scope", "--no-includes", "-z"]
        | ["config", "--list", "--show-scope", "--includes", "-z"] => Read,
        ["config", "--local", "--get", "user.name" | "user.email"] => Read,
        ["branch", "--show-current"] => Read,
        ["show-ref", "--verify", reference] if under(reference, "refs/") => Read,
        ["symbolic-ref", "-q", reference] if under(reference, "refs/") => Read,
        ["for-each-ref", "--format=%(refname:lstrip=2)", "refs/heads"] => Read,
        ["for-each-ref", "--format=%(refname)%00%(objectname)", reference]
            if under(reference, "refs/heads/") =>
        {
            Read
        }
        ["cat-file", "commit", object] if object_id(object) => Read,
        ["hash-object", "--no-filters", "--", path] if checked_path(path) => Read,
        ["check-attr", "filter", "--", path] if checked_path(path) => Read,
        ["check-ref-format", "--branch", name] if plain(name) => Read,
        ["ls-remote", url, reference] if https_url(url) && under(reference, "refs/") => Read,

        // Workspace modification: the index and local branches only.
        ["add", "--", paths @ ..] if literal_pathspecs(paths) => WorkspaceModification,
        ["restore", "--staged", "--", paths @ ..] if literal_pathspecs(paths) => {
            WorkspaceModification
        }
        // Pointing HEAD at the branch this operation has just created, and
        // no other.
        ["symbolic-ref", "-m", _message, "HEAD", reference]
            if under(reference, "refs/heads/")
                && bound
                    .created
                    .is_some_and(|(created, _)| created == *reference) =>
        {
            WorkspaceModification
        }
        // Creating a branch that does not exist: the all-zero old value
        // makes Git refuse, under the ref's lock, if it exists.
        ["update-ref", "--no-deref", "--create-reflog", "-m", _message, reference, new, old]
            if under(reference, "refs/heads/")
                && object_id(new)
                && absent_id(old)
                && new.len() == old.len() =>
        {
            WorkspaceModification
        }
        // Undoing that creation: only the branch this operation created, and
        // Git deletes it, under its lock, only while it still points at the
        // commit the creation used. An all-zero old value would mean "any
        // value" to Git, so it is never admitted here.
        ["update-ref", "--no-deref", "-d", reference, old]
            if under(reference, "refs/heads/")
                && object_id(old)
                && !absent_id(old)
                && bound.created == Some((*reference, *old)) =>
        {
            WorkspaceModification
        }

        // Commit: what is staged, no hook, no signing program, no message
        // editor.
        ["commit", "--no-gpg-sign", "--no-verify", "-m", _message] => Commit,

        // Push and fetch: one ref, fast-forward only.
        ["push", "--no-follow-tags", "--no-recurse-submodules", "--no-verify", url, spec]
            if https_url(url) && refspec(spec, "refs/heads/") =>
        {
            Push
        }
        ["fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", url, spec]
            if https_url(url) && refspec(spec, "refs/remotes/") =>
        {
            Push
        }
        // The evidence of a push in Orcel's own remote-tracking namespace:
        // a compare-and-swap, under the ref's lock, from the value read
        // before the push.
        ["update-ref", "--no-deref", "-m", _message, reference, new, old]
            if under(reference, "refs/remotes/orcel/")
                && object_id(new)
                && (object_id(old) || absent_id(old))
                && new.len() == old.len() =>
        {
            Push
        }

        // The merge and destructive classes, whatever their form.
        ["merge" | "pull" | "cherry-pick" | "revert" | "am" | "apply" | "merge-file"
        | "merge-tree" | "read-tree", ..] => Merge,
        ["reset" | "clean" | "rebase" | "filter-branch" | "filter-repo" | "reflog" | "gc"
        | "prune" | "replace" | "checkout" | "switch" | "stash" | "rm" | "mv" | "worktree"
        | "update-index" | "notes" | "tag" | "repack" | "maintenance" | "submodule", ..] => {
            Destructive
        }
        [sub, ..] => {
            return Err(format!(
                "{sub:?} in this form is not a Git command Orcel runs"
            ))
        }
        [] => return Err("no subcommand".to_owned()),
    };
    Ok(class)
}

/// The gate every Git process passes where it starts: `args` is the whole
/// argument list after the program, and `bound` the values Orcel made for
/// this one command. Before the subcommand only `-c <key>=<value>` pairs
/// that are Orcel's own overrides may stand, and no global option. The
/// command must be one of the exact forms listed in [`command_class`], and
/// its class must be offered. Returns that class.
pub fn admit_argv(args: &[&str], bound: &Bound<'_>) -> Result<GitOperationClass, GitProviderError> {
    let refuse = |why: String| {
        GitProviderError::new(
            FailureCode::CapabilityDenied,
            format!("Orcel does not run this Git command: {why}"),
        )
    };
    let mut at = 0;
    while at < args.len() && args[at].starts_with('-') {
        if args[at] != "-c" {
            return Err(refuse(format!(
                "the global option {:?} is not one Orcel uses",
                args[at]
            )));
        }
        match args.get(at + 1) {
            Some(pair) if admitted_override(pair, bound) => at += 2,
            _ => return Err(refuse("a -c override that is not Orcel's own".to_owned())),
        }
    }
    let class = command_class(&args[at..], bound).map_err(refuse)?;
    class.require_offered()?;
    Ok(class)
}

/// [`admit_argv`], and the command's class must be `expected`: the class of
/// the request the provider is serving at that call site. A read inside a
/// commit says `Read`; a commit's own command says `Commit`. Any mismatch is
/// refused.
pub fn admit_for(
    args: &[&str],
    expected: GitOperationClass,
    bound: &Bound<'_>,
) -> Result<(), GitProviderError> {
    let class = admit_argv(args, bound)?;
    if class != expected {
        return Err(GitProviderError::new(
            FailureCode::CapabilityDenied,
            format!(
                "Orcel does not run this Git command: it is of the {} class, and the request it serves is of the {} class",
                class.scope(),
                expected.scope()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use GitOperationClass::*;

    #[test]
    fn each_class_has_its_own_scope_and_approval() {
        let scopes: std::collections::BTreeSet<_> =
            GitOperationClass::ALL.iter().map(|c| c.scope()).collect();
        assert_eq!(scopes.len(), 6);
        assert_eq!(Read.approval(), ClassApproval::None);
        for class in [WorkspaceModification, Commit, Push] {
            assert_eq!(class.approval(), ClassApproval::EveryCall, "{class:?}");
            assert!(class.offered());
            assert!(!class.needs_os_confinement());
        }
        for class in [Merge, Destructive] {
            assert_eq!(class.approval(), ClassApproval::NotOffered, "{class:?}");
            assert!(!class.offered());
            assert!(class.needs_os_confinement());
            let error = class.require_offered().unwrap_err();
            assert_eq!(error.code, FailureCode::CapabilityDenied);
            assert!(error.message.contains(class.scope()), "{}", error.message);
        }
    }
}
