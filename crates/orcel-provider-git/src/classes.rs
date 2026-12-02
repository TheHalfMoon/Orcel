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
//! journal step. Every Git process the provider starts passes [`admit_argv`]
//! first, at the one place each process starts: only the subcommands and
//! forms listed here run, with nothing before the subcommand but Orcel's own
//! `-c` overrides, and a form of the merge or destructive class is refused
//! there whatever asked for it. Git is never given a shell, a command line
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

/// The Git subcommands a provider runs, each with the class its form belongs
/// to. A subcommand not listed never runs.
fn subcommand_class(sub: &str, rest: &[&str]) -> Result<GitOperationClass, String> {
    use GitOperationClass::*;
    // The options: what stands before `--`, without the value of `-m` (a
    // message or reflog text, never an option).
    let mut options: Vec<&str> = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match *word {
            "--" => break,
            "-m" => {
                options.push("-m");
                words.next();
            }
            other => options.push(other),
        }
    }
    let has = |flags: &[&str]| options.iter().any(|arg| flags.contains(arg));
    let starts = |prefixes: &[&str]| {
        options
            .iter()
            .any(|arg| prefixes.iter().any(|prefix| arg.starts_with(prefix)))
    };
    let class = match sub {
        "rev-parse" | "check-ignore" | "ls-files" | "status" | "diff" | "log" | "cat-file"
        | "show-ref" | "check-attr" | "check-ref-format" | "for-each-ref" | "ls-remote" => Read,
        // Only reads of the configuration.
        "config" => {
            if has(&["--list", "-l", "--get", "--get-all"])
                && !has(&[
                    "--add",
                    "--unset",
                    "--unset-all",
                    "--replace-all",
                    "--rename-section",
                    "--remove-section",
                    "--edit",
                    "-e",
                    "set",
                    "unset",
                ])
            {
                Read
            } else {
                return Err("a Git configuration write".to_owned());
            }
        }
        // Only the name of the current branch.
        "branch" => {
            if rest == ["--show-current"] {
                Read
            } else if has(&[
                "-d", "-D", "--delete", "-m", "-M", "--move", "-f", "--force",
            ]) {
                Destructive
            } else {
                return Err("a Git branch form Orcel does not use".to_owned());
            }
        }
        // Hashing without writing the object.
        "hash-object" => {
            if has(&["-w", "--stdin-paths"]) {
                return Err("a Git object write".to_owned());
            }
            Read
        }
        "symbolic-ref" => {
            if has(&["-d", "--delete"]) {
                Destructive
            } else if has(&["-m"]) || options.iter().filter(|arg| !arg.starts_with('-')).count() > 1
            {
                WorkspaceModification
            } else {
                Read
            }
        }
        // Creating or moving a ref to a given value. Deleting one is
        // destructive, except the one undo the provider uses: removing a
        // branch the same call just created, only while it still holds the
        // object it was created at (`update-ref --no-deref -d <ref> <oid>`).
        "update-ref" => {
            if has(&["--stdin"]) {
                return Err("a Git ref transaction from input".to_owned());
            }
            if has(&["-d"]) {
                let undo = rest.len() == 4
                    && rest[0] == "--no-deref"
                    && rest[1] == "-d"
                    && rest[2].starts_with("refs/heads/")
                    && is_object_id(rest[3]);
                if undo {
                    WorkspaceModification
                } else {
                    Destructive
                }
            } else {
                WorkspaceModification
            }
        }
        "add" => {
            if has(&["-f", "--force", "-A", "--all", "-u", "--update", "--chmod"])
                || starts(&["--chmod=", "--pathspec-from-file"])
            {
                return Err("a Git add form Orcel does not use".to_owned());
            }
            WorkspaceModification
        }
        // The index only; restoring the working tree discards work.
        "restore" => {
            if has(&["--worktree", "-W", "--source", "-s"]) || starts(&["--source="]) {
                Destructive
            } else if has(&["--staged", "-S"]) {
                WorkspaceModification
            } else {
                Destructive
            }
        }
        "commit" => {
            if has(&["--amend", "--fixup", "--squash"]) || starts(&["--fixup=", "--squash="]) {
                Destructive
            } else if has(&["-a", "--all", "-i", "--include", "-o", "--only"])
                || starts(&["--pathspec-from-file"])
            {
                return Err("a Git commit form that stages files itself".to_owned());
            } else {
                Commit
            }
        }
        "push" => {
            let refspecs: Vec<&&str> = rest
                .iter()
                .filter(|arg| !arg.starts_with('-'))
                .skip(1)
                .collect();
            if has(&[
                "-f",
                "--force",
                "-d",
                "--delete",
                "--mirror",
                "--all",
                "--branches",
                "--prune",
                "--tags",
                "--force-if-includes",
            ]) || starts(&["--force-with-lease", "--force-if-includes"])
                || refspecs
                    .iter()
                    .any(|spec| spec.starts_with('+') || spec.starts_with(':'))
            {
                Destructive
            } else {
                Push
            }
        }
        "fetch" => {
            let refspecs: Vec<&&str> = rest
                .iter()
                .filter(|arg| !arg.starts_with('-'))
                .skip(1)
                .collect();
            if has(&[
                "-f",
                "--force",
                "-p",
                "--prune",
                "-P",
                "--prune-tags",
                "--refetch",
            ]) || refspecs.iter().any(|spec| spec.starts_with('+'))
            {
                Destructive
            } else {
                Push
            }
        }
        "merge" | "pull" | "cherry-pick" | "revert" | "am" | "apply" | "merge-file"
        | "merge-tree" | "read-tree" => Merge,
        "reset" | "clean" | "rebase" | "filter-branch" | "filter-repo" | "reflog" | "gc"
        | "prune" | "replace" | "checkout" | "switch" | "stash" | "rm" | "mv" | "worktree"
        | "update-index" | "notes" | "tag" | "repack" | "maintenance" | "submodule" => Destructive,
        _ => return Err(format!("the Git subcommand {sub:?} is not one Orcel runs")),
    };
    Ok(class)
}

fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The gate every Git process passes where it starts: `args` is the whole
/// argument list after the program. Before the subcommand only `-c
/// <key>=<value>` pairs (Orcel's own overrides) may stand; no `-C`,
/// `--git-dir`, `--work-tree`, `--exec-path`, `--namespace`,
/// `--config-env` or other global option that would move Git elsewhere. The
/// subcommand and its form must be listed in [`subcommand_class`], and the
/// form's class must be offered. Returns that class.
pub fn admit_argv(args: &[&str]) -> Result<GitOperationClass, GitProviderError> {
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
            Some(pair) if pair.contains('=') && !pair.starts_with('=') => at += 2,
            _ => return Err(refuse("a -c override without key=value".to_owned())),
        }
    }
    let Some(sub) = args.get(at) else {
        return Err(refuse("no subcommand".to_owned()));
    };
    let class = subcommand_class(sub, &args[at + 1..]).map_err(refuse)?;
    class.require_offered()?;
    Ok(class)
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
