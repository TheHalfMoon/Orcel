//! Founder decision of 2026-12-02: Git restored in separately authorized
//! operation classes, confined to the repository it reports.
//!
//! - every operation class: its scope, its approval rule, the requests that
//!   belong to it, and the commands its operations run (offered classes run
//!   with real Git; the merge and destructive classes are refused at the
//!   spawn gate whatever form they take);
//! - every refused repository configuration, with real Git: the provider
//!   refuses the repository before any Git command runs in it.

use orcel_contracts::FailureCode;
use orcel_provider_git::{
    admit_argv, request_class, ClassApproval, GitOperationClass, GitProvider,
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

#[test]
fn the_spawn_gate_admits_each_offered_class_and_refuses_the_others() {
    let neutral = ["-c", "core.hooksPath=/x", "-c", "gc.auto=0"];
    let with = |args: &[&'static str]| {
        let mut all: Vec<&str> = neutral.to_vec();
        all.extend_from_slice(args);
        admitted(&all)
    };
    let oid = "a".repeat(40);
    for (args, class) in [
        (&["status", "--porcelain=v2"][..], Read),
        (&["diff", "--cached", "--no-ext-diff"][..], Read),
        (&["log", "--max-count=5"][..], Read),
        (&["rev-parse", "--show-toplevel"][..], Read),
        (&["config", "--list", "--show-scope", "-z"][..], Read),
        (&["config", "--local", "--get", "user.name"][..], Read),
        (&["ls-files", "--stage", "-z"][..], Read),
        (&["branch", "--show-current"][..], Read),
        (&["symbolic-ref", "-q", "refs/remotes/o/main"][..], Read),
        (&["hash-object", "--no-filters", "--", "a"][..], Read),
        (&["ls-remote", "https://example.invalid/r.git"][..], Read),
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
                "-m",
                "-d",
                "refs/heads/x",
                "HEAD",
            ][..],
            WorkspaceModification,
        ),
        (
            &["commit", "--no-gpg-sign", "--no-verify", "-m", "--amend"][..],
            Commit,
        ),
        (
            &[
                "push",
                "--no-verify",
                "https://example.invalid/r.git",
                "refs/heads/a:refs/heads/a",
            ][..],
            Push,
        ),
        (
            &[
                "fetch",
                "--no-tags",
                "https://example.invalid/r.git",
                "refs/heads/a:refs/remotes/o/a",
            ][..],
            Push,
        ),
    ] {
        assert_eq!(with(args), Ok(class), "{args:?}");
    }
    // The one ref deletion the provider uses: undoing the branch it just
    // created, while that branch still holds the object it was made at.
    let undo = [
        "update-ref",
        "--no-deref",
        "-d",
        "refs/heads/x",
        oid.as_str(),
    ];
    assert_eq!(admitted(&undo), Ok(WorkspaceModification));

    // The merge and destructive classes, in every form, never start.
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
        &["push", "--force", "https://h/r.git", "a:a"][..],
        &["push", "-f", "https://h/r.git", "a:a"][..],
        &["push", "--force-with-lease", "https://h/r.git", "a:a"][..],
        &["push", "--force-with-lease=a", "https://h/r.git", "a:a"][..],
        &["push", "https://h/r.git", "+a:a"][..],
        &["push", "https://h/r.git", ":a"][..],
        &["push", "--delete", "https://h/r.git", "a"][..],
        &["push", "--mirror", "https://h/r.git"][..],
        &["push", "--all", "https://h/r.git"][..],
        &["push", "--prune", "https://h/r.git", "a:a"][..],
        &["fetch", "--prune", "https://h/r.git", "a:b"][..],
        &["fetch", "https://h/r.git", "+a:b"][..],
        &["fetch", "--force", "https://h/r.git", "a:b"][..],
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
        &["restore", "--worktree", "--", "a"][..],
        &["restore", "--staged", "--worktree", "--", "a"][..],
        &["restore", "--", "a"][..],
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

    // Nothing else runs: no other subcommand, no global option that would
    // move Git to another place, no write of configuration or objects, no
    // add or commit form that picks its own files.
    for args in [
        &["-C", "/elsewhere", "status"][..],
        &["--git-dir=/elsewhere/.git", "status"][..],
        &["--work-tree", "/elsewhere", "status"][..],
        &["--exec-path=/x", "status"][..],
        &["--namespace=x", "log"][..],
        &["--config-env=core.pager=X", "log"][..],
        &["-c", "novalue", "status"][..],
        &["-c"][..],
        &[][..],
        &["config", "core.pager", "x"][..],
        &["config", "--list", "--add", "a.b", "c"][..],
        &["hash-object", "-w", "a"][..],
        &["add", "-f", "--", "a"][..],
        &["add", "-A"][..],
        &["add", "--pathspec-from-file=x"][..],
        &["commit", "-a", "-m", "x"][..],
        &["branch", "x"][..],
        &["update-ref", "--stdin"][..],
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

/// Every configuration the gate refuses, as the repository's own
/// configuration sets it. The provider refuses the repository for a read
/// (which asks nothing) before any Git command runs in it; the programs
/// named here do not exist, and a marker shows that nothing ran.
#[test]
fn every_refused_configuration_refuses_the_repository() {
    let (root, repo) = workspace();
    let config = repo.join(".git").join("config");
    let original = fs::read_to_string(&config).expect("config");
    let provider = GitProvider::new(&root).expect("provider");
    provider.status("repo").expect("a clean repository is read");
    let cases: &[&str] = &[
        // Hooks.
        "[hook \"x\"]\n\tcommand = orcel-refused-program\n\tevent = post-index-change\n",
        "[core]\n\thooksPath = elsewhere\n",
        // Configuration includes.
        "[include]\n\tpath = ../elsewhere.cfg\n",
        "[includeIf \"gitdir:/\"]\n\tpath = ../elsewhere.cfg\n",
        // External diff and text conversion.
        "[diff]\n\texternal = orcel-refused-program\n",
        "[diff \"x\"]\n\tcommand = orcel-refused-program\n",
        "[diff \"x\"]\n\ttextconv = orcel-refused-program\n",
        "[diff]\n\ttool = x\n",
        "[diff]\n\tguitool = x\n",
        "[difftool \"x\"]\n\tcmd = orcel-refused-program\n",
        "[interactive]\n\tdiffFilter = orcel-refused-program\n",
        // Merge drivers and tools.
        "[merge \"x\"]\n\tdriver = orcel-refused-program\n",
        "[merge]\n\ttool = x\n",
        "[merge]\n\tguitool = x\n",
        "[mergetool \"x\"]\n\tcmd = orcel-refused-program\n",
        // Credential helpers and prompts.
        "[credential]\n\thelper = orcel-refused-program\n",
        "[credential \"https://example.invalid\"]\n\thelper = orcel-refused-program\n",
        "[core]\n\taskPass = orcel-refused-program\n",
        // Aliases.
        "[alias]\n\tst = !orcel-refused-program\n",
        // The file system monitor.
        "[core]\n\tfsmonitor = orcel-refused-program\n",
        "[core]\n\tfsmonitor = true\n",
        "[core]\n\tuseBuiltinFSMonitor = true\n",
        "[fsmonitor]\n\tsocketDir = ../elsewhere\n",
        // Transports and their commands.
        "[core]\n\tsshCommand = orcel-refused-program\n",
        "[core]\n\tgitProxy = orcel-refused-program\n",
        "[remote \"o\"]\n\tuploadpack = orcel-refused-program\n",
        "[remote \"o\"]\n\treceivepack = orcel-refused-program\n",
        "[remote \"o\"]\n\tvcs = x\n",
        "[remote \"o\"]\n\tproxy = http://proxy.invalid\n",
        "[remote \"o\"]\n\turl = //host/share/r.git\n",
        "[protocol]\n\tallow = always\n",
        "[url \"https://elsewhere.invalid/\"]\n\tinsteadOf = https://example.invalid/\n",
        "[http]\n\tproxy = http://proxy.invalid\n",
        "[https]\n\tproxy = http://proxy.invalid\n",
        "[uploadpack]\n\tpackObjectsHook = orcel-refused-program\n",
        "[receivepack]\n\tx = y\n",
        "[fetch]\n\tbundleURI = https://example.invalid/b\n",
        "[bundle]\n\tversion = 1\n",
        // Editors, pagers, signing and other programs.
        "[core]\n\teditor = orcel-refused-program\n",
        "[core]\n\tpager = orcel-refused-program\n",
        "[pager]\n\tlog = orcel-refused-program\n",
        "[sequence]\n\teditor = orcel-refused-program\n",
        "[gpg]\n\tprogram = orcel-refused-program\n",
        "[core]\n\talternateRefsCommand = orcel-refused-program\n",
        "[trailer \"x\"]\n\tcommand = orcel-refused-program\n",
        "[guitool \"x\"]\n\tcmd = orcel-refused-program\n",
        "[browser \"x\"]\n\tcmd = orcel-refused-program\n",
        "[web]\n\tbrowser = x\n",
        "[man]\n\tviewer = x\n",
        "[instaweb]\n\thttpd = orcel-refused-program\n",
        "[sendemail]\n\tsmtpServer = orcel-refused-program\n",
        "[trace2]\n\teventTarget = ../elsewhere\n",
        "[rerere]\n\tenabled = true\n",
        // Other places: another worktree, environment, files outside.
        "[core]\n\tworktree = ../elsewhere\n",
        "[core]\n\tunsetEnvVars = PATH\n",
        "[core]\n\tvirtualFilesystem = orcel-refused-program\n",
        "[core]\n\texcludesFile = ../elsewhere\n",
        "[core]\n\tattributesFile = ../elsewhere\n",
        "[mailmap]\n\tfile = ../elsewhere\n",
        "[commit]\n\ttemplate = ../elsewhere\n",
        "[blame]\n\tignoreRevsFile = ../elsewhere\n",
        "[init]\n\ttemplateDir = ../elsewhere\n",
        // Submodules.
        "[submodule \"x\"]\n\turl = https://example.invalid/x.git\n",
        "[submodule \"x\"]\n\tupdate = !orcel-refused-program\n",
        // Repository extensions not known to keep Git here.
        "[extensions]\n\trefStorage = reftable\n",
        "[extensions]\n\torcelUnknown = true\n",
        // A network share or device path as any value.
        "[user]\n\tname = \\\\\\\\host\\\\share\n",
    ];
    let marker = root.join("ran");
    for case in cases {
        fs::write(&config, format!("{original}{case}")).expect("write config");
        let refused = provider.status("repo");
        match refused {
            Ok(_) => panic!("accepted: {case:?}"),
            Err(error) => assert_eq!(error.code, FailureCode::CapabilityDenied, "{case:?}"),
        }
        assert!(provider.log("repo", 1).is_err(), "{case:?}");
        assert!(provider.branch_state("repo").is_err(), "{case:?}");
        assert!(!marker.exists(), "{case:?}");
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
    let target = marker.display().to_string().replace('\\', "/");
    fs::write(
        &config,
        format!("{original}[filter \"x\"]\n\tclean = touch '{target}'\n\tsmudge = touch '{target}'\n\tprocess = touch '{target}'\n"),
    )
    .expect("filter config");
    fs::write(repo.join(".gitattributes"), "*.txt filter=x\n").expect("attributes");
    fs::write(repo.join("a.txt"), "changed\n").expect("change");
    provider.status("repo").expect("status with a filter");
    provider.diff("repo", false).expect("diff with a filter");
    assert!(!marker.exists(), "a filter driver ran");
    let _ = fs::remove_dir_all(root);
}
