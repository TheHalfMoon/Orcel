//! Founder decision of 2026-12-02: Git restored in separately authorized
//! operation classes, confined to the repository it reports.
//!
//! - every operation class: its scope, its approval rule, the requests that
//!   belong to it, and the commands its operations run (offered classes run
//!   with real Git; the merge and destructive classes are refused at the
//!   spawn gate whatever form they take);
//! - the spawn gate (review of #885): only the exact forms Orcel runs, no
//!   other spelling of an option, and only a command of the class of the
//!   request it serves;
//! - every refused repository configuration, with real Git and a real
//!   program that leaves a marker: the provider refuses the repository
//!   before any Git command runs in it, and nothing ran.

use orcel_contracts::FailureCode;
use orcel_provider_git::{
    admit_argv, admit_for, request_class, ClassApproval, GitOperationClass, GitProvider,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use GitOperationClass::*;

fn temp_root(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "orcel-git-classes-{name}-{nanos}-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).expect("root");
    root
}

fn git(cwd: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .expect("git")
        .success()
}

/// A workspace holding one repository, `repo`, with one commit.
fn workspace() -> (PathBuf, PathBuf) {
    let root = temp_root("ws");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("repo");
    assert!(git(&repo, &["init", "-q", "-b", "main"]));
    assert!(git(&repo, &["config", "user.name", "Orcel Test"]));
    assert!(git(
        &repo,
        &["config", "user.email", "orcel@example.invalid"]
    ));
    fs::write(repo.join("a.txt"), "one\n").expect("a");
    assert!(git(&repo, &["add", "a.txt"]));
    assert!(git(&repo, &["commit", "-q", "-m", "initial"]));
    (root, repo)
}

#[test]
fn every_class_has_its_own_scope_and_approval_rule() {
    let scopes: Vec<&str> = GitOperationClass::ALL.iter().map(|c| c.scope()).collect();
    assert_eq!(
        scopes,
        [
            "git.read",
            "git.workspace",
            "git.commit",
            "git.push",
            "git.merge",
            "git.destructive"
        ]
    );
    assert_eq!(Read.approval(), ClassApproval::None);
    for class in [WorkspaceModification, Commit, Push] {
        assert!(class.offered(), "{class:?}");
        assert_eq!(class.approval(), ClassApproval::EveryCall, "{class:?}");
    }
    for class in [Merge, Destructive] {
        assert!(!class.offered(), "{class:?}");
        assert!(class.needs_os_confinement(), "{class:?}");
        assert_eq!(class.approval(), ClassApproval::NotOffered, "{class:?}");
    }
    assert!(!orcel_provider_git::classes::os_confined());
}

#[test]
fn every_request_belongs_to_one_class() {
    for (capability, operation, class) in [
        ("git.status", "status", Read),
        ("git.diff", "diff", Read),
        ("git.log", "log", Read),
        ("git.fetch.preview", "preview", Read),
        ("git.push.preview", "preview", Read),
        ("fc.git", "git_status", Read),
        ("fc.git", "git_diff", Read),
        ("fc.git", "git_log", Read),
        ("git.stage", "stage", WorkspaceModification),
        ("git.unstage", "unstage", WorkspaceModification),
        ("git.branch.create", "create", WorkspaceModification),
        ("fc.git", "git_add", WorkspaceModification),
        ("fc.git", "git_unstage", WorkspaceModification),
        ("fc.git", "git_branch_create", WorkspaceModification),
        ("git.commit", "commit", Commit),
        ("fc.git", "git_commit", Commit),
        ("git.push", "push", Push),
        ("git.fetch", "fetch", Push),
        ("git.merge", "merge", Merge),
        ("git.pull", "pull", Merge),
        ("git.cherry-pick", "pick", Merge),
        ("git.revert", "revert", Merge),
        ("git.push", "force-push", Destructive),
        ("git.push", "delete", Destructive),
        ("git.reset", "hard", Destructive),
        ("git.clean", "clean", Destructive),
        ("git.branch.delete", "delete", Destructive),
        ("git.rebase", "rebase", Destructive),
        ("git.history", "rewrite", Destructive),
    ] {
        assert_eq!(
            request_class(capability, operation),
            Some(class),
            "{capability}/{operation}"
        );
    }
    // No class: nothing that is not a listed Git operation, and no shell.
    for (capability, operation) in [
        ("git.shell", "run"),
        ("git.exec", "exec"),
        ("git.status", "run"),
        ("git.commit", "amend"),
        ("fc.git", "git_reset"),
        ("fc.git", "run"),
        ("fc.process", "run"),
    ] {
        assert_eq!(
            request_class(capability, operation),
            None,
            "{capability}/{operation}"
        );
    }
}

fn admitted(args: &[&str]) -> Result<GitOperationClass, FailureCode> {
    admit_argv(args).map_err(|error| error.code)
}

/// Orcel's own overrides, as a provider command starts with them.
const NEUTRAL: [&str; 6] = [
    "-c",
    "core.hooksPath=/x",
    "-c",
    "gc.auto=0",
    "-c",
    "filter.lfs.clean=",
];

fn with(args: &[&str]) -> Result<GitOperationClass, FailureCode> {
    let mut all: Vec<&str> = NEUTRAL.to_vec();
    all.extend_from_slice(args);
    admitted(&all)
}

const URL: &str = "https://example.invalid/r.git";
const LOG_FORMAT: &str = "--format=%H%x09%h%x09%an%x09%aI%x09%s";

#[test]
fn the_spawn_gate_admits_exactly_the_forms_orcel_runs() {
    let oid = "a".repeat(40);
    let zero = "0".repeat(40);
    let oid = oid.as_str();
    let zero = zero.as_str();
    for (args, class) in [
        (
            &[
                "status",
                "--porcelain=v2",
                "--branch",
                "--untracked-files=all",
                "--ignore-submodules=all",
            ][..],
            Read,
        ),
        (
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--unified=3",
                "--ignore-submodules=all",
                "--cached",
            ][..],
            Read,
        ),
        (
            &[
                "diff",
                "--cached",
                "--name-only",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
            ][..],
            Read,
        ),
        (
            &[
                "log",
                "--max-count=5",
                "--date=iso-strict",
                LOG_FORMAT,
                "--no-decorate",
            ][..],
            Read,
        ),
        (&["rev-parse", "--show-toplevel"][..], Read),
        (&["rev-parse", "--verify", "HEAD"][..], Read),
        (&["rev-parse", "--git-path", "MERGE_HEAD"][..], Read),
        (
            &["config", "--list", "--show-scope", "--no-includes", "-z"][..],
            Read,
        ),
        (&["config", "--local", "--get", "user.name"][..], Read),
        (&["ls-files", "--stage", "-z"][..], Read),
        (
            &["ls-files", "-z", "--", ":(literal)a", ":(literal)b"][..],
            Read,
        ),
        (&["check-ignore", "-z", "--stdin"][..], Read),
        (&["branch", "--show-current"][..], Read),
        (&["symbolic-ref", "-q", "refs/remotes/o/main"][..], Read),
        (&["cat-file", "commit", oid][..], Read),
        (&["hash-object", "--no-filters", "--", "a.txt"][..], Read),
        (&["check-attr", "filter", "--", "a.txt"][..], Read),
        (&["check-ref-format", "--branch", "topic"][..], Read),
        (&["ls-remote", URL, "refs/heads/main"][..], Read),
        (&["add", "--", ":(literal)-f"][..], WorkspaceModification),
        (
            &["restore", "--staged", "--", ":(literal)a"][..],
            WorkspaceModification,
        ),
        (
            &["symbolic-ref", "-m", "--hard", "HEAD", "refs/heads/x"][..],
            WorkspaceModification,
        ),
        (
            &[
                "update-ref",
                "--no-deref",
                "--create-reflog",
                "-m",
                "-d",
                "refs/heads/x",
                oid,
                zero,
            ][..],
            WorkspaceModification,
        ),
        (
            &["update-ref", "--no-deref", "-d", "refs/heads/x", oid][..],
            WorkspaceModification,
        ),
        (
            &["commit", "--no-gpg-sign", "--no-verify", "-m", "--amend"][..],
            Commit,
        ),
        (
            &[
                "push",
                "--no-follow-tags",
                "--no-recurse-submodules",
                "--no-verify",
                URL,
                "refs/heads/a:refs/heads/a",
            ][..],
            Push,
        ),
        (
            &[
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                URL,
                "refs/heads/a:refs/remotes/o/a",
            ][..],
            Push,
        ),
        (
            &[
                "update-ref",
                "--no-deref",
                "-m",
                "orcel push evidence",
                "refs/remotes/orcel/p/a",
                oid,
                zero,
            ][..],
            Push,
        ),
    ] {
        assert_eq!(with(args), Ok(class), "{args:?}");
    }
}

#[test]
fn the_spawn_gate_refuses_the_merge_and_destructive_classes() {
    for args in [
        &["merge", "topic"][..],
        &["pull"][..],
        &["cherry-pick", "abc"][..],
        &["revert", "abc"][..],
        &["am"][..],
        &["apply", "x.patch"][..],
        &["reset", "--hard", "HEAD~1"][..],
        &["reset", "--", "a"][..],
        &["clean", "-fdx"][..],
        &["branch", "-D", "x"][..],
        &["branch", "--delete", "x"][..],
        &["branch", "-m", "x", "y"][..],
        &["push", "--force", URL, "a:a"][..],
        &["push", "-f", URL, "a:a"][..],
        &["push", "--force-with-lease", URL, "a:a"][..],
        &["push", "--force-with-lease=a", URL, "a:a"][..],
        &["push", URL, "+a:a"][..],
        &["push", URL, ":a"][..],
        &["push", "--delete", URL, "a"][..],
        &["push", "--mirror", URL][..],
        &["push", "--all", URL][..],
        &["push", "--prune", URL, "a:a"][..],
        &["fetch", "--prune", URL, "a:b"][..],
        &["fetch", URL, "+a:b"][..],
        &["fetch", "--force", URL, "a:b"][..],
        &["commit", "--amend", "-m", "x"][..],
        &["commit", "--fixup=abc"][..],
        &["rebase", "main"][..],
        &["filter-branch"][..],
        &["filter-repo"][..],
        &["reflog", "expire", "--all"][..],
        &["gc", "--prune=now"][..],
        &["prune"][..],
        &["update-ref", "-d", "refs/heads/main"][..],
        &["update-ref", "--no-deref", "-d", "refs/tags/v1", "aaaa"][..],
        &["symbolic-ref", "--delete", "HEAD"][..],
        &["restore", "--worktree", "--", ":(literal)a"][..],
        &["restore", "--staged", "--worktree", "--", ":(literal)a"][..],
        &["restore", "--", ":(literal)a"][..],
        &["checkout", "--", "a"][..],
        &["switch", "-f", "main"][..],
        &["stash", "drop"][..],
        &["rm", "a"][..],
        &["worktree", "remove", "x"][..],
        &["tag", "-d", "v1"][..],
        &["submodule", "update"][..],
    ] {
        assert_eq!(with(args), Err(FailureCode::CapabilityDenied), "{args:?}");
    }
}

/// Review of #885: every way of spelling an option Git accepts that is not
/// the exact form Orcel runs is refused, whatever it would do.
#[test]
fn the_spawn_gate_refuses_every_other_spelling() {
    let oid = "a".repeat(40);
    let other = "b".repeat(40);
    let zero = "0".repeat(40);
    let (oid, other, zero) = (oid.as_str(), other.as_str(), zero.as_str());
    let refused: &[&[&str]] = &[
        // Unambiguous prefixes of long options.
        &["commit", "--amen", "-m", "x"],
        &[
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "--amen",
            "-m",
            "x",
        ],
        &["push", "--del", URL, "refs/heads/a"],
        &["push", "--mirr", URL],
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            "--del",
            URL,
            "refs/heads/a:refs/heads/a",
        ],
        &["fetch", "--refe", URL, "refs/heads/a:refs/remotes/o/a"],
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--refe",
            URL,
            "refs/heads/a:refs/remotes/o/a",
        ],
        &[
            "diff",
            "--no-ext-diff",
            "--no-textc",
            "--no-color",
            "--unified=3",
            "--ignore-submodules=all",
        ],
        // Bundled short flags.
        &["commit", "-am", "x"],
        &["commit", "--no-gpg-sign", "--no-verify", "-am", "x"],
        &["add", "-Af"],
        &["add", "-Af", "--", ":(literal)a"],
        &["ls-files", "-sz"],
        // Options that write elsewhere, run a program or open an editor.
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--unified=3",
            "--ignore-submodules=all",
            "--output=/x",
        ],
        &[
            "log",
            "--max-count=5",
            "--output=x",
            "--date=iso-strict",
            LOG_FORMAT,
            "--no-decorate",
        ],
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            "--receive-pack=x",
            URL,
            "refs/heads/a:refs/heads/a",
        ],
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            "--exec=x",
            URL,
            "refs/heads/a:refs/heads/a",
        ],
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--upload-pack=x",
            URL,
            "refs/heads/a:refs/remotes/o/a",
        ],
        &["ls-remote", "--upload-pack=x", URL, "refs/heads/a"],
        &["add", "-p", "--", ":(literal)a"],
        &["add", "-i"],
        &["add", "--interactive"],
        &["add", "--patch", "--", ":(literal)a"],
        &["add", "-e"],
        &["add", "--edit"],
        &["restore", "--staged", "-p", "--", ":(literal)a"],
        &["commit", "--no-gpg-sign", "--no-verify", "-e", "-m", "x"],
        &[
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "--edit",
            "-m",
            "x",
        ],
        &["commit", "--no-gpg-sign", "--no-verify", "-p", "-m", "x"],
        &["commit", "--no-gpg-sign", "--no-verify", "-i", "-m", "x"],
        &["cat-file", "--filters", "a.txt"],
        &["cat-file", "--textconv", oid],
        &[
            "diff",
            "--no-ext-diff",
            "--textconv",
            "--no-color",
            "--unified=3",
            "--ignore-submodules=all",
        ],
        // `--no-` forms and `--opt=value` spellings that are not listed.
        &[
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "--no-edit",
            "-m",
            "x",
        ],
        &[
            "status",
            "--porcelain=v1",
            "--branch",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ],
        &[
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=normal",
            "--ignore-submodules=all",
        ],
        &[
            "log",
            "--max-count=500",
            "--date=iso-strict",
            LOG_FORMAT,
            "--no-decorate",
        ],
        &[
            "log",
            "--max-count=5",
            "--date=iso-strict",
            "--format=%G?",
            "--no-decorate",
        ],
        // After `--`: only the provider's own literal pathspecs.
        &["add", "--", "a"],
        &["add", "--", ":(glob)*"],
        &["add", "--", ":(literal)a", "-f"],
        &["add", "--"],
        &["ls-files", "-z", "--", "-x"],
        &["restore", "--staged", "--", "a"],
        // A ref moved rather than created, or created over an old value.
        &["update-ref", "refs/heads/main", oid],
        &[
            "update-ref",
            "--no-deref",
            "-m",
            "x",
            "refs/heads/main",
            oid,
        ],
        &[
            "update-ref",
            "--no-deref",
            "-m",
            "x",
            "refs/heads/main",
            oid,
            other,
        ],
        &[
            "update-ref",
            "--no-deref",
            "--create-reflog",
            "-m",
            "x",
            "refs/heads/main",
            oid,
            other,
        ],
        &[
            "update-ref",
            "--no-deref",
            "--create-reflog",
            "-m",
            "x",
            "refs/tags/v1",
            oid,
            zero,
        ],
        &[
            "update-ref",
            "--no-deref",
            "-m",
            "x",
            "refs/remotes/other/a",
            oid,
            zero,
        ],
        &["update-ref", "--no-deref", "-d", "refs/heads/x", "HEAD"],
        &["update-ref", "--stdin"],
        // Refspecs that force, delete or land elsewhere.
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            URL,
            "+refs/heads/a:refs/heads/a",
        ],
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            URL,
            ":refs/heads/a",
        ],
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            URL,
            "refs/heads/a:refs/heads/main",
        ],
        &[
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--no-verify",
            "ssh://h/r.git",
            "refs/heads/a:refs/heads/a",
        ],
        // Configuration writes and object writes.
        &["config", "core.pager", "x"],
        &["config", "--list", "--add", "a.b", "c"],
        &["config", "--local", "--get", "core.pager"],
        &["hash-object", "-w", "a"],
        &["hash-object", "-w", "--no-filters", "--", "a"],
        &["add", "-f", "--", ":(literal)a"],
        &["add", "-A"],
        &["add", "--pathspec-from-file=x"],
        &["commit", "-a", "-m", "x"],
        &["branch", "x"],
    ];
    for args in refused {
        assert_eq!(with(args), Err(FailureCode::CapabilityDenied), "{args:?}");
    }
    // Before the subcommand: nothing but Orcel's own overrides.
    for args in [
        &["-C", "/elsewhere", "status"][..],
        &["--git-dir=/elsewhere/.git", "status"][..],
        &["--work-tree", "/elsewhere", "status"][..],
        &["--exec-path=/x", "status"][..],
        &["--namespace=x", "log"][..],
        &["--config-env=core.pager=X", "log"][..],
        &["-c", "novalue", "status"][..],
        &["-c", "core.pager=less", "branch", "--show-current"][..],
        &["-c", "alias.x=!sh", "branch", "--show-current"][..],
        &["-c", "core.sshCommand=x", "branch", "--show-current"][..],
        &["-c", "filter.x.clean=x", "branch", "--show-current"][..],
        &["-c", "core.hooksPath=", "branch", "--show-current"][..],
        &["-c"][..],
        &[][..],
        &["daemon"][..],
        &["upload-pack", "."][..],
        &["credential", "fill"][..],
        &["difftool"][..],
        &["help", "-w", "log"][..],
        &["bash"][..],
        &["!sh"][..],
    ] {
        assert_eq!(
            admitted(args),
            Err(FailureCode::CapabilityDenied),
            "{args:?}"
        );
    }
}

/// Review of #885: each call site names the class of the request it serves,
/// and a command of another class is refused there.
#[test]
fn the_spawn_gate_refuses_a_command_of_another_class_than_the_request() {
    let commit = ["commit", "--no-gpg-sign", "--no-verify", "-m", "x"];
    let read = ["branch", "--show-current"];
    let push = [
        "push",
        "--no-follow-tags",
        "--no-recurse-submodules",
        "--no-verify",
        URL,
        "refs/heads/a:refs/heads/a",
    ];
    let stage = ["add", "--", ":(literal)a"];
    assert!(admit_for(&commit, Commit).is_ok());
    assert!(admit_for(&read, Read).is_ok());
    assert!(admit_for(&push, Push).is_ok());
    assert!(admit_for(&stage, WorkspaceModification).is_ok());
    for (args, expected) in [
        (&commit[..], WorkspaceModification),
        (&commit[..], Read),
        (&read[..], Commit),
        (&push[..], Read),
        (&push[..], Commit),
        (&stage[..], Read),
        (&stage[..], Commit),
    ] {
        let error = admit_for(args, expected).expect_err("a class mismatch");
        assert_eq!(error.code, FailureCode::CapabilityDenied, "{args:?}");
    }
}

/// The offered classes with real Git: read, change the index and a branch,
/// commit. Push and fetch run against scripted transports in
/// `sg000016_fetch.rs` and `sg000017_push.rs`.
#[test]
fn the_offered_local_classes_run_with_real_git() {
    let (root, _repo) = workspace();
    let provider = GitProvider::new(&root).expect("provider");
    // Read.
    let status = provider.status("repo").expect("status");
    assert_eq!(status["repository_root"], "repo");
    let log = provider.log("repo", 5).expect("log");
    assert_eq!(log["commits"].as_array().map(Vec::len), Some(1));
    provider.diff("repo", false).expect("diff");
    // Workspace modification: stage a change, then create a branch.
    fs::write(root.join("repo").join("a.txt"), "two\n").expect("change");
    let paths = vec!["a.txt".to_owned()];
    let state = provider.path_state("repo", &paths).expect("path state");
    provider.stage("repo", &paths, &state).expect("stage");
    let staged = provider.diff("repo", true).expect("staged diff");
    assert!(staged["diff"].as_str().is_some_and(|d| d.contains("+two")));
    // Commit.
    let staged = provider.staged_state("repo").expect("staged state");
    let committed = provider.commit("repo", "second", &staged).expect("commit");
    assert_eq!(committed["previous_head"], staged.head.as_str());
    let state = provider.branch_state("repo").expect("branch state");
    let created = provider
        .create_branch("repo", "topic", &state)
        .expect("branch");
    assert_eq!(created["branch"], "topic");
    let _ = fs::remove_dir_all(root);
}

/// A real program that appends to `marker` when it runs: a shell script
/// Git can start directly or through its shell. Returns its path as Git
/// configuration names it (forward slashes).
fn marker_helper(root: &Path, marker: &Path) -> String {
    let helper = root.join("helper.sh");
    let marker = marker.display().to_string().replace('\\', "/");
    fs::write(&helper, format!("#!/bin/sh\necho ran >> '{marker}'\n")).expect("helper");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    helper.display().to_string().replace('\\', "/")
}

/// Every configuration the gate refuses, as the repository's own
/// configuration sets it. Each program-valued key names a real program that
/// leaves a marker when it runs (a control run of plain Git shows that it
/// does); the provider refuses the repository for a read, a log and the
/// state an approval is bound to, and the marker shows that nothing ran.
#[test]
fn every_refused_configuration_refuses_the_repository() {
    let (root, repo) = workspace();
    let config = repo.join(".git").join("config");
    let original = fs::read_to_string(&config).expect("config");
    let marker = root.join("ran");
    let helper = marker_helper(&root, &marker);

    // Control: plain Git runs the helper, so a marker would show a run.
    assert!(git(
        &repo,
        &["-c", &format!("alias.probe=!{helper}"), "probe"]
    ));
    assert!(marker.exists(), "control: the helper leaves its marker");
    fs::remove_file(&marker).expect("reset marker");

    let provider = GitProvider::new(&root).expect("provider");
    provider.status("repo").expect("a clean repository is read");
    let cases: &[&str] = &[
        // Hooks.
        "[hook \"x\"]\n\tcommand = {P}\n\tevent = post-index-change\n",
        "[hook \"x\"]\n\tcommand = {P}\n\tevent = reference-transaction\n",
        "[core]\n\thooksPath = elsewhere\n",
        // Configuration includes.
        "[include]\n\tpath = ../elsewhere.cfg\n",
        "[includeIf \"gitdir:/\"]\n\tpath = ../elsewhere.cfg\n",
        // External diff and text conversion.
        "[diff]\n\texternal = {P}\n",
        "[diff \"x\"]\n\tcommand = {P}\n",
        "[diff \"x\"]\n\ttextconv = {P}\n",
        "[diff]\n\ttool = x\n",
        "[diff]\n\tguitool = x\n",
        "[diff]\n\torderFile = ../elsewhere\n",
        "[difftool \"x\"]\n\tcmd = {P}\n",
        "[interactive]\n\tdiffFilter = {P}\n",
        // Merge drivers and tools.
        "[merge \"x\"]\n\tdriver = {P}\n",
        "[merge]\n\ttool = x\n",
        "[merge]\n\tguitool = x\n",
        "[mergetool \"x\"]\n\tcmd = {P}\n",
        // Credential helpers and prompts.
        "[credential]\n\thelper = {P}\n",
        "[credential \"https://example.invalid\"]\n\thelper = {P}\n",
        "[core]\n\taskPass = {P}\n",
        // Aliases.
        "[alias]\n\tst = !{P}\n",
        // The file system monitor.
        "[core]\n\tfsmonitor = {P}\n",
        "[core]\n\tfsmonitor = true\n",
        "[core]\n\tuseBuiltinFSMonitor = true\n",
        "[fsmonitor]\n\tsocketDir = ../elsewhere\n",
        // Transports and their commands.
        "[core]\n\tsshCommand = {P}\n",
        "[core]\n\tgitProxy = {P}\n",
        "[remote \"o\"]\n\tuploadpack = {P}\n",
        "[remote \"o\"]\n\treceivepack = {P}\n",
        "[remote \"o\"]\n\tvcs = x\n",
        "[remote \"o\"]\n\tproxy = http://proxy.invalid\n",
        "[remote \"o\"]\n\turl = //host/share/r.git\n",
        "[protocol]\n\tallow = always\n",
        "[url \"https://elsewhere.invalid/\"]\n\tinsteadOf = https://example.invalid/\n",
        "[http]\n\tproxy = http://proxy.invalid\n",
        "[https]\n\tproxy = http://proxy.invalid\n",
        "[uploadpack]\n\tpackObjectsHook = {P}\n",
        "[receivepack]\n\tx = y\n",
        "[fetch]\n\tbundleURI = https://example.invalid/b\n",
        "[bundle]\n\tversion = 1\n",
        // Editors, pagers, signing and other programs.
        "[core]\n\teditor = {P}\n",
        "[core]\n\tpager = {P}\n",
        "[pager]\n\tlog = {P}\n",
        "[sequence]\n\teditor = {P}\n",
        "[gpg]\n\tprogram = {P}\n",
        "[core]\n\talternateRefsCommand = {P}\n",
        "[trailer \"x\"]\n\tcommand = {P}\n",
        "[guitool \"x\"]\n\tcmd = {P}\n",
        "[browser \"x\"]\n\tcmd = {P}\n",
        "[web]\n\tbrowser = x\n",
        "[man]\n\tviewer = x\n",
        "[instaweb]\n\thttpd = {P}\n",
        "[sendemail]\n\tsmtpServer = {P}\n",
        "[trace2]\n\teventTarget = ../elsewhere\n",
        "[rerere]\n\tenabled = true\n",
        // Other places: another worktree, environment, files outside, who
        // may write.
        "[core]\n\tworktree = ../elsewhere\n",
        "[core]\n\tunsetEnvVars = PATH\n",
        "[core]\n\tvirtualFilesystem = {P}\n",
        "[core]\n\texcludesFile = ../elsewhere\n",
        "[core]\n\tattributesFile = ../elsewhere\n",
        "[core]\n\tsharedRepository = world\n",
        "[mailmap]\n\tfile = ../elsewhere\n",
        "[commit]\n\ttemplate = ../elsewhere\n",
        "[blame]\n\tignoreRevsFile = ../elsewhere\n",
        "[init]\n\ttemplateDir = ../elsewhere\n",
        // Submodules.
        "[submodule \"x\"]\n\turl = https://example.invalid/x.git\n",
        "[submodule \"x\"]\n\tupdate = !{P}\n",
        // Repository extensions not known to keep Git here.
        "[extensions]\n\trefStorage = reftable\n",
        "[extensions]\n\torcelUnknown = true\n",
        // A network share or device path as any value.
        "[user]\n\tname = \\\\\\\\host\\\\share\n",
    ];
    // A change the configured programs would see (diff, status, filters).
    fs::write(repo.join("a.txt"), "changed\n").expect("change");
    for case in cases {
        let case = case.replace("{P}", &helper);
        fs::write(&config, format!("{original}{case}")).expect("write config");
        match provider.status("repo") {
            Ok(_) => panic!("accepted: {case:?}"),
            Err(error) => assert_eq!(error.code, FailureCode::CapabilityDenied, "{case:?}"),
        }
        assert!(provider.diff("repo", false).is_err(), "{case:?}");
        assert!(provider.log("repo", 1).is_err(), "{case:?}");
        assert!(provider.branch_state("repo").is_err(), "{case:?}");
        assert!(
            !marker.exists(),
            "a refused configuration's program ran: {case:?}"
        );
    }
    fs::write(&config, &original).expect("restore config");
    provider.status("repo").expect("restored");

    // A `.gitmodules` file refuses the repository too.
    fs::write(
        repo.join(".gitmodules"),
        "[submodule \"x\"]\n\tpath = x\n\turl = https://example.invalid/x.git\n",
    )
    .expect("gitmodules");
    assert!(provider.status("repo").is_err());
    fs::remove_file(repo.join(".gitmodules")).expect("remove");

    // Filters stay neutralized, not refused: a configured driver never runs.
    fs::write(
        &config,
        format!("{original}[filter \"x\"]\n\tclean = {helper}\n\tsmudge = {helper}\n\tprocess = {helper}\n"),
    )
    .expect("filter config");
    fs::write(repo.join(".gitattributes"), "*.txt filter=x\n").expect("attributes");
    fs::write(repo.join("a.txt"), "changed again\n").expect("change");
    provider.status("repo").expect("status with a filter");
    provider.diff("repo", false).expect("diff with a filter");
    assert!(!marker.exists(), "a filter driver ran");
    let _ = fs::remove_dir_all(root);
}
