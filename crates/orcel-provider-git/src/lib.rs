pub mod classes;
pub mod fetch;
mod hooks;
mod index;
mod mutation;
mod nested;
mod program;
pub mod push;
mod repo_config;

pub use classes::{admit_argv, admit_for, request_class, Bound, ClassApproval, GitOperationClass};
pub use fetch::{
    destination_ref, parse_destination, source_ref, ApprovedFetch, FetchPreview,
    GitFetchDestination, SystemResolver,
};
pub use mutation::{
    normalized_commit_message, validate_branch_input, validate_commit_message,
    validate_mutation_paths, BranchTip, GitMutationState,
};
pub use program::git_program;

use orcel_contracts::FailureCode;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 128 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct GitProviderError {
    pub code: FailureCode,
    pub message: String,
}

impl GitProviderError {
    fn new(code: FailureCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GitProvider {
    workspace_root: PathBuf,
    /// The pinned Git program ([`program::git_program`]): an absolute path,
    /// never a program search.
    program: PathBuf,
}

#[derive(Debug)]
struct CommandOutput {
    stdout: String,
    stdout_truncated: bool,
}

impl GitProvider {
    pub fn new(workspace_root: impl AsRef<Path>) -> Result<Self, GitProviderError> {
        let root = std::fs::canonicalize(workspace_root.as_ref()).map_err(|error| {
            GitProviderError::new(
                FailureCode::WorkspaceDenied,
                format!("resolve Git workspace root: {error}"),
            )
        })?;
        if !root.is_dir() {
            return Err(GitProviderError::new(
                FailureCode::WorkspaceDenied,
                "Git workspace root is not a directory",
            ));
        }
        Ok(Self {
            workspace_root: root,
            program: program::git_program()?.to_path_buf(),
        })
    }

    pub fn status(&self, relative: &str) -> Result<Value, GitProviderError> {
        let repo = self.repository_root(relative)?;
        let output = self.run_git(
            &repo,
            &[
                "status",
                "--porcelain=v2",
                "--branch",
                "--untracked-files=all",
                // A submodule's own configuration (and its filters) is
                // never read: Git would run status inside each one.
                "--ignore-submodules=all",
            ],
        )?;
        Ok(json!({
            "repository_root": self.relative_display(&repo),
            "porcelain_v2": output.stdout,
            "truncated": output.stdout_truncated
        }))
    }

    pub fn diff(&self, relative: &str, staged: bool) -> Result<Value, GitProviderError> {
        let repo = self.repository_root(relative)?;
        let mut args = vec![
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--unified=3",
            "--ignore-submodules=all",
        ];
        if staged {
            args.push("--cached");
        }
        let output = self.run_git(&repo, &args)?;
        Ok(json!({
            "repository_root": self.relative_display(&repo),
            "staged": staged,
            "diff": output.stdout,
            "truncated": output.stdout_truncated
        }))
    }

    pub fn log(&self, relative: &str, max_count: usize) -> Result<Value, GitProviderError> {
        let repo = self.repository_root(relative)?;
        let count = max_count.clamp(1, 100);
        let count_arg = format!("--max-count={count}");
        let args = [
            "log",
            count_arg.as_str(),
            "--date=iso-strict",
            "--format=%H%x09%h%x09%an%x09%aI%x09%s",
            "--no-decorate",
        ];
        let output = self.run_git(&repo, &args)?;
        let commits: Vec<Value> = output
            .stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.splitn(5, '\t');
                Some(json!({
                    "sha": fields.next()?,
                    "short_sha": fields.next()?,
                    "author": fields.next()?,
                    "authored_at": fields.next()?,
                    "subject": fields.next()?
                }))
            })
            .collect();
        Ok(json!({
            "repository_root": self.relative_display(&repo),
            "commits": commits,
            "truncated": output.stdout_truncated
        }))
    }

    fn repository_root(&self, relative: &str) -> Result<PathBuf, GitProviderError> {
        let candidate =
            std::fs::canonicalize(self.workspace_root.join(relative)).map_err(|error| {
                GitProviderError::new(
                    FailureCode::InvalidRequest,
                    format!("resolve Git target: {error}"),
                )
            })?;
        self.ensure_within(&candidate)?;
        if !candidate.is_dir() {
            return Err(GitProviderError::new(
                FailureCode::InvalidRequest,
                "Git target is not a directory",
            ));
        }

        let checked = repo_config::check_repository(&self.workspace_root, &candidate)?;
        let output = self.run_git_raw(&candidate, &["rev-parse", "--show-toplevel"])?;
        let [reported] = reported_folders(&output.stdout)?;
        let repo = std::fs::canonicalize(reported).map_err(|error| {
            GitProviderError::new(
                FailureCode::InvalidRequest,
                format!("resolve reported repository root: {error}"),
            )
        })?;
        self.ensure_within(&repo)?;
        // A `.git` file can name a repository anywhere: the working tree is inside the
        // workspace, but the history and objects a read shows, and a commit, fetch or push
        // changes, would be another repository's.
        let dirs = self.run_git_raw(
            &repo,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--absolute-git-dir",
                "--git-common-dir",
            ],
        )?;
        let [git_dir, common_dir] = reported_folders(&dirs.stdout)?;
        let resolve = |folder: &Path| {
            std::fs::canonicalize(folder).map_err(|error| {
                GitProviderError::new(
                    FailureCode::InvalidRequest,
                    format!("resolve the repository's Git directory: {error}"),
                )
            })
        };
        let (git_dir, common) = (
            resolve(Path::new(git_dir))?,
            resolve(Path::new(common_dir))?,
        );
        for dir in [&git_dir, &common] {
            if dir != &self.workspace_root && !dir.starts_with(&self.workspace_root) {
                return Err(GitProviderError::new(
                    FailureCode::PathEscape,
                    "the repository's Git data is outside the trusted workspace",
                ));
            }
        }
        // Review of #849: the repository Git uses is the one the gate read.
        let same = match &checked {
            Some(checked) => {
                resolve(&checked.top_level)? == repo
                    && resolve(&checked.git_dir)? == git_dir
                    && resolve(&checked.common_dir)? == common
            }
            None => false,
        };
        if !same {
            return Err(GitProviderError::new(
                FailureCode::PathEscape,
                "Git resolved another repository than the one that was checked",
            ));
        }
        // Review of #847: its refs, logs and objects are its own.
        repo_config::check_git_folder(&git_dir)?;
        if common != git_dir {
            repo_config::check_git_folder(&common)?;
        }
        // Alternates make Git read objects from another store, anywhere.
        if common
            .join("objects")
            .join("info")
            .join("alternates")
            .exists()
        {
            return Err(GitProviderError::new(
                FailureCode::PathEscape,
                "the repository borrows objects from another store (objects/info/alternates)",
            ));
        }
        // Follow-up to #824: no untracked nested folder's `.git` may lead
        // Git to a share, a device, a link or out of the workspace.
        let index = self.check_index(&repo)?;
        nested::check_nested(
            &self.workspace_root,
            &repo,
            &mut |dirs| self.ignored_dirs(&repo, dirs),
            &mut |dirs| Ok(index.tracked(dirs)),
        )?;
        Ok(repo)
    }

    /// Reviews of #847 and #849: every name in the index is a plain path in
    /// the working tree ([`index`]), checked over the whole index before
    /// anything compares it with the working tree; a larger one than the
    /// bound is refused. On Windows, where Git follows a junction as a
    /// folder, no folder above an entry (under the name the index gives it)
    /// is a link or junction, and neither is a nested repository's own.
    fn check_index(&self, repo: &Path) -> Result<index::IndexFolders, GitProviderError> {
        repo_config::check_repository(&self.workspace_root, repo)?;
        let ceiling = self.workspace_root.parent();
        let neutral = neutralizing_args_with(&self.program, ceiling, repo)?;
        let mut args: Vec<&str> = neutral.args.iter().map(String::as_str).collect();
        args.extend(["ls-files", "--stage", "-z"]);
        let (listing, truncated) = run_plain_bytes(
            &self.program,
            ceiling,
            repo,
            &args,
            None,
            index::MAX_INDEX_BYTES,
            GitOperationClass::Read,
            neutral.bound(),
        )?;
        if truncated {
            return Err(GitProviderError::new(
                FailureCode::CapabilityDenied,
                "Git's index is too large to check; Orcel does not run Git in the repository",
            ));
        }
        let folders = index::IndexFolders::parse(&listing)?;
        if cfg!(windows) {
            for path in folders.folders().chain(folders.gitlinks()) {
                if is_link(&repo.join(path)) {
                    return Err(GitProviderError::new(
                        FailureCode::PathEscape,
                        "a tracked folder is now a link or junction; Orcel does not run Git in the repository",
                    ));
                }
            }
        }
        Ok(folders)
    }

    /// Which of `dirs` (repository-relative, `/`-separated) the
    /// repository's exclude rules ignore (`git check-ignore --stdin`, which
    /// reads paths, never walks).
    fn ignored_dirs(
        &self,
        repo: &Path,
        dirs: &[String],
    ) -> Result<std::collections::BTreeSet<String>, GitProviderError> {
        if dirs.is_empty() {
            return Ok(Default::default());
        }
        let mut input = Vec::new();
        for dir in dirs {
            input.extend_from_slice(dir.as_bytes());
            input.push(0);
        }
        let output = self.run_git_input(repo, &["check-ignore", "-z", "--stdin"], input)?;
        if output.stdout_truncated {
            return Err(GitProviderError::new(
                FailureCode::ProviderUnavailable,
                "Git's ignore evidence exceeded its bound",
            ));
        }
        Ok(output
            .stdout
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// Which of `dirs` hold tracked entries (`git ls-files`, which reads
    /// the index only); Git walks such folders even when they are ignored.
    fn tracked_dirs(
        &self,
        repo: &Path,
        dirs: &[String],
    ) -> Result<std::collections::BTreeSet<String>, GitProviderError> {
        let mut tracked = std::collections::BTreeSet::new();
        for chunk in dirs.chunks(64) {
            let mut args = vec!["ls-files".to_owned(), "-z".to_owned(), "--".to_owned()];
            args.extend(chunk.iter().map(|dir| format!(":(literal){dir}")));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = self.run_git(repo, &refs)?;
            for dir in chunk {
                let prefix = format!("{dir}/");
                // A cut-off listing counts every folder as tracked (walked).
                if output.stdout_truncated
                    || output
                        .stdout
                        .split('\0')
                        .any(|path| path.starts_with(&prefix))
                {
                    tracked.insert(dir.clone());
                }
            }
        }
        Ok(tracked)
    }

    /// Review of #825: `git add` walks towards each path it is given and
    /// may resolve a nested `.git` inside an ignored folder, which the
    /// nested walk skips. A path under an ignored folder that the index
    /// tracks nothing in is refused (fail closed).
    pub(crate) fn refuse_paths_under_ignored_folders(
        &self,
        repo: &Path,
        paths: &[String],
    ) -> Result<(), GitProviderError> {
        let mut ancestors = std::collections::BTreeSet::new();
        for path in paths {
            let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
            for end in 1..parts.len() {
                ancestors.insert(parts[..end].join("/"));
            }
        }
        let ancestors: Vec<String> = ancestors.into_iter().collect();
        let ignored = self.ignored_dirs(repo, &ancestors)?;
        let ignored: Vec<String> = ancestors
            .into_iter()
            .filter(|dir| ignored.contains(dir))
            .collect();
        let tracked = self.tracked_dirs(repo, &ignored)?;
        if let Some(dir) = ignored.iter().find(|dir| !tracked.contains(*dir)) {
            return Err(GitProviderError::new(
                FailureCode::CapabilityDenied,
                format!(
                    "a path lies under the ignored folder {dir}, which nothing tracked is in; Git is not run towards it"
                ),
            ));
        }
        Ok(())
    }

    /// [`GitProvider::run_git_raw`] with `input` on Git's stdin.
    fn run_git_input(
        &self,
        cwd: &Path,
        args: &[&str],
        input: Vec<u8>,
    ) -> Result<CommandOutput, GitProviderError> {
        repo_config::check_repository(&self.workspace_root, cwd)?;
        let ceiling = self.workspace_root.parent();
        let neutral = neutralizing_args_with(&self.program, ceiling, cwd)?;
        let mut all: Vec<&str> = neutral.args.iter().map(String::as_str).collect();
        all.extend_from_slice(args);
        run_plain_full(
            &self.program,
            ceiling,
            cwd,
            &all,
            Some(input),
            GitOperationClass::Read,
            neutral.bound(),
        )
    }

    fn ensure_within(&self, candidate: &Path) -> Result<(), GitProviderError> {
        if candidate != self.workspace_root && !candidate.starts_with(&self.workspace_root) {
            return Err(GitProviderError::new(
                FailureCode::PathEscape,
                "Git target resolves outside the trusted workspace",
            ));
        }
        Ok(())
    }

    fn relative_display(&self, path: &Path) -> String {
        path.strip_prefix(&self.workspace_root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string()
    }

    /// A read: the gate admits only a command of the read class here.
    fn run_git(&self, repo: &Path, args: &[&str]) -> Result<CommandOutput, GitProviderError> {
        self.run_git_raw(repo, args)
    }

    /// A read: the gate admits only a command of the read class here.
    fn run_git_raw(&self, cwd: &Path, args: &[&str]) -> Result<CommandOutput, GitProviderError> {
        self.run_git_as(cwd, args, GitOperationClass::Read)
    }

    /// A command of `class`, the class of the request it serves; the gate
    /// refuses a command of any other class.
    fn run_git_as(
        &self,
        cwd: &Path,
        args: &[&str],
        class: GitOperationClass,
    ) -> Result<CommandOutput, GitProviderError> {
        self.run_git_with(cwd, args, class, None)
    }

    /// [`GitProvider::run_git_as`] for a step of a branch creation:
    /// `created` is the branch the operation has just created and the
    /// commit it was created at ([`Bound::created`]).
    fn run_git_with(
        &self,
        cwd: &Path,
        args: &[&str],
        class: GitOperationClass,
        created: Option<(&str, &str)>,
    ) -> Result<CommandOutput, GitProviderError> {
        // Review of #824: the repository's own configuration files are
        // read and checked before any Git command runs in it (hooks defined
        // in configuration, includes, command-valued keys, shares).
        repo_config::check_repository(&self.workspace_root, cwd)?;
        let ceiling = self.workspace_root.parent();
        let neutral = neutralizing_args_with(&self.program, ceiling, cwd)?;
        let mut all: Vec<&str> = neutral.args.iter().map(String::as_str).collect();
        all.extend_from_slice(args);
        let bound = Bound {
            created,
            ..neutral.bound()
        };
        run_plain_full(&self.program, ceiling, cwd, &all, None, class, bound)
    }
}

/// Exactly `N` folders `rev-parse` printed, one per line, as printed: only
/// the line ends are removed.
fn reported_folders<const N: usize>(stdout: &str) -> Result<[&str; N], GitProviderError> {
    let unusable = || {
        GitProviderError::new(
            FailureCode::InvalidRequest,
            "Git did not report the repository's folders",
        )
    };
    let body = stdout.strip_suffix('\n').ok_or_else(unusable)?;
    let lines: Vec<&str> = body
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if lines
        .iter()
        .any(|line| line.is_empty() || line.contains('\u{FFFD}'))
    {
        return Err(unusable());
    }
    <[&str; N]>::try_from(lines).map_err(|_| unusable())
}

/// Whether `path` itself is a link or junction.
pub(crate) fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Lists the configuration Git applies to a command here, with the scope of each entry.
pub(crate) const REPOSITORY_CONFIG_ARGS: [&str; 5] =
    ["config", "--list", "--show-scope", "--includes", "-z"];

/// The keys the repository itself sets, lowercased, as Git applies them: its local file,
/// every file that includes, and the worktree's own file. `config --local --list` reads only
/// `.git/config`, so a key in an included or per-worktree file would pass a check built on
/// it. Orcel's own `-c` overrides (scope `command`) are left out; system and global files
/// aren't read at all.
pub(crate) fn repository_config_keys(listed: &str) -> Vec<String> {
    let mut fields = listed.split('\0');
    let mut keys = Vec::new();
    while let (Some(scope), Some(entry)) = (fields.next(), fields.next()) {
        if scope == "command" {
            continue;
        }
        let key = entry.split('\n').next().unwrap_or_default().trim();
        if !key.is_empty() {
            keys.push(key.to_ascii_lowercase());
        }
    }
    keys
}

/// `-c` overrides that keep a repository's own configuration from making a
/// Git command run a program: hooks, automatic maintenance, alternate-ref
/// commands and every configured filter driver (clean, smudge and
/// long-running process filters run while Git refreshes the index, even
/// for `status`). Fails closed when the configuration cannot be read in
/// full or a driver name cannot be overridden on a command line.
///
/// Residual: the configuration is read in a separate process just
/// before the command, so a driver added to the repository configuration
/// in that window is not seen. Closing it needs one Git process for
/// both, which Git does not offer.
pub(crate) fn neutralizing_args(cwd: &Path) -> Result<Neutralized, GitProviderError> {
    neutralizing_args_with(program::git_program()?, None, cwd)
}

/// [`neutralizing_args`] with the Git program at `program`.
fn neutralizing_args_with(
    program: &Path,
    ceiling: Option<&Path>,
    cwd: &Path,
) -> Result<Neutralized, GitProviderError> {
    // Includes are never followed (the gate refuses them); every entry is
    // checked again against the gate's rules, as Git itself read it.
    let listed = run_plain_full(
        program,
        ceiling,
        cwd,
        &["config", "--list", "--show-scope", "--no-includes", "-z"],
        None,
        GitOperationClass::Read,
        Bound::default(),
    )?;
    if listed.stdout_truncated {
        return Err(GitProviderError::new(
            FailureCode::ProviderUnavailable,
            "Git configuration exceeded the bounded output limit",
        ));
    }
    repo_config::check_listed(&listed.stdout)?;
    // An empty folder just created for this command in Orcel's private
    // state: no hook is found, and nothing a lease root or the workspace
    // can reach can name or fill it.
    let hooks = hooks::HooksDir::create()?;
    let mut args = vec![
        "-c".to_owned(),
        format!("core.hooksPath={}", hooks.value()),
        "-c".to_owned(),
        "gc.auto=0".to_owned(),
        "-c".to_owned(),
        "maintenance.auto=false".to_owned(),
        "-c".to_owned(),
        "core.alternateRefsCommand=".to_owned(),
        // Reviews of #849: no recorded resolution is replayed into the
        // working tree, and no cached folder names are walked.
        "-c".to_owned(),
        "rerere.enabled=false".to_owned(),
        "-c".to_owned(),
        "rerere.autoUpdate=false".to_owned(),
        "-c".to_owned(),
        "core.untrackedCache=false".to_owned(),
    ];
    let mut drivers: Vec<&str> = Vec::new();
    let mut fields = listed.stdout.split('\0');
    while let (Some(_scope), Some(entry)) = (fields.next(), fields.next()) {
        let key = entry.split('\n').next().unwrap_or_default();
        // Section and variable names are case-insensitive; the driver
        // (subsection) name is kept as written.
        if !key
            .as_bytes()
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"filter."))
        {
            continue;
        }
        let Some((driver, _)) = key[7..].rsplit_once('.') else {
            continue;
        };
        // A name that is not UTF-8 arrives with U+FFFD in place of its
        // bytes and cannot be named in an override; neither can one with
        // '=' (the override's separator).
        if driver.is_empty() || driver.contains(['=', '\u{FFFD}']) {
            return Err(GitProviderError::new(
                FailureCode::CapabilityDenied,
                "the repository configures a Git filter driver whose name cannot be neutralized",
            ));
        }
        if !drivers.contains(&driver) {
            drivers.push(driver);
        }
    }
    for driver in drivers {
        for (variable, value) in [
            ("clean", ""),
            ("smudge", ""),
            ("process", ""),
            ("required", "false"),
        ] {
            args.push("-c".to_owned());
            args.push(format!("filter.{driver}.{variable}={value}"));
        }
    }
    Ok(Neutralized { args, hooks })
}

/// [`neutralizing_args`]' overrides; the empty hooks folder they name
/// lives as long as this value.
pub(crate) struct Neutralized {
    pub(crate) args: Vec<String>,
    hooks: hooks::HooksDir,
}

impl Neutralized {
    /// What the spawn gate must know of these overrides: the hooks folder
    /// made for this command.
    pub(crate) fn bound(&self) -> Bound<'_> {
        Bound {
            hooks: Some(self.hooks.value()),
            ..Bound::default()
        }
    }
}

/// Runs Git with the hardened environment only; callers add
/// [`neutralizing_args`] unless they are reading the configuration itself.
/// With `input`, it is written to Git's stdin and exit code 1 is accepted
/// too (`check-ignore` exits 1 when nothing is ignored). `class` is the
/// class of the request the command serves, and `bound` the values Orcel
/// made for this command.
#[allow(clippy::too_many_arguments)]
fn run_plain_full(
    program: &Path,
    ceiling: Option<&Path>,
    cwd: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
    class: GitOperationClass,
    bound: Bound<'_>,
) -> Result<CommandOutput, GitProviderError> {
    let (stdout, stdout_truncated) = run_plain_bytes(
        program,
        ceiling,
        cwd,
        args,
        input,
        MAX_STDOUT_BYTES,
        class,
        bound,
    )?;
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stdout_truncated,
    })
}

/// [`run_plain_full`]: the bytes of stdout, at most `most`, and whether there
/// were more.
#[allow(clippy::too_many_arguments)]
fn run_plain_bytes(
    program: &Path,
    ceiling: Option<&Path>,
    cwd: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
    most: usize,
    class: GitOperationClass,
    bound: Bound<'_>,
) -> Result<(Vec<u8>, bool), GitProviderError> {
    let mut full: Vec<&str> = HARDENING_ARGS.to_vec();
    full.extend_from_slice(args);
    // The whole argument list as it starts, and only a command of the
    // class of the request it serves.
    classes::admit_for(&full, class, &bound)?;
    let accept_one = input.is_some();
    let mut command = Command::new(program);
    command
        .args(&full)
        .current_dir(cwd)
        .stdin(if accept_one {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    // A fixed PATH and system folders, never the caller's.
    program::apply_env(&mut command, program);
    // Discovery stops at the workspace root: Git never looks for a
    // repository (or its configuration) above it.
    if let Some(ceiling) = ceiling {
        command.env("GIT_CEILING_DIRECTORIES", plain_path(ceiling));
    }

    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_EDITOR", null_device())
        .env("GIT_SEQUENCE_EDITOR", null_device())
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GCM_INTERACTIVE", "Never")
        .env("GIT_OPTIONAL_LOCKS", "0");
    spawn_bounded(command, input, accept_one, most)
}

/// The `-c` overrides every provider command starts with.
pub(crate) const HARDENING_ARGS: [&str; 20] = [
    // A bare repository is used only when named explicitly (never found by
    // discovery, where the gate would not look).
    "-c",
    "safe.bareRepository=explicit",
    // Never enter a nested repository a gitlink names (its own
    // configuration is outside the gate): no submodule diff, status or
    // recursion.
    "-c",
    "diff.ignoreSubmodules=all",
    "-c",
    "status.submoduleSummary=false",
    "-c",
    "submodule.recurse=false",
    // Follow-up to #824: an untracked-file walk opens the `.git` file of
    // every untracked nested folder and the folder its `gitdir:` names
    // (verified in every untracked mode but `no`). Only `status` asks for
    // one (after the nested scan); every other command (commit's own
    // status) walks none.
    "-c",
    "status.showUntrackedFiles=no",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    // Repository config must not make a read run a program.
    "-c",
    "log.showSignature=false",
    // Review of #885: no path Windows or macOS would read as `.git` (or
    // another reserved name) is written, whatever the repository says.
    "-c",
    "core.protectNTFS=true",
    "-c",
    "core.protectHFS=true",
];

/// Starts the prepared Git command and reads its output, bounded.
fn spawn_bounded(
    mut command: Command,
    input: Option<Vec<u8>>,
    accept_one: bool,
    most: usize,
) -> Result<(Vec<u8>, bool), GitProviderError> {
    let mut child = command.spawn().map_err(|error| {
        GitProviderError::new(
            FailureCode::ProviderUnavailable,
            format!("start git: {error}"),
        )
    })?;

    let stdout = child.stdout.take().ok_or_else(|| {
        GitProviderError::new(FailureCode::ProviderUnavailable, "git stdout unavailable")
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        GitProviderError::new(FailureCode::ProviderUnavailable, "git stderr unavailable")
    })?;

    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(&input);
        });
    }
    let stdout_thread = thread::spawn(move || read_bounded(stdout, most));
    let stderr_thread = thread::spawn(move || read_bounded(stderr, MAX_STDERR_BYTES));

    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(GitProviderError::new(
                    FailureCode::ProviderUnavailable,
                    "git command exceeded 30 second timeout",
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(GitProviderError::new(
                    FailureCode::ProviderUnavailable,
                    format!("wait for git: {error}"),
                ));
            }
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_thread.join().map_err(|_| {
        GitProviderError::new(FailureCode::InternalError, "git stdout reader panicked")
    })??;
    let (stderr_bytes, _stderr_truncated) = stderr_thread.join().map_err(|_| {
        GitProviderError::new(FailureCode::InternalError, "git stderr reader panicked")
    })??;

    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if !status.success() && !(accept_one && status.code() == Some(1)) {
        return Err(GitProviderError::new(
            FailureCode::InvalidRequest,
            format!(
                "git exited with {}: {}",
                status
                    .code()
                    .map_or_else(|| "signal".into(), |code| code.to_string()),
                stderr.trim()
            ),
        ));
    }

    Ok((stdout_bytes, stdout_truncated))
}

fn read_bounded(reader: impl Read, max_bytes: usize) -> Result<(Vec<u8>, bool), GitProviderError> {
    read_bounded_inner(reader, max_bytes)
}

pub(crate) fn read_bounded_for_fetch(
    reader: impl Read,
) -> Result<(Vec<u8>, bool), GitProviderError> {
    read_bounded_inner(reader, MAX_STDOUT_BYTES)
}

fn read_bounded_inner(
    mut reader: impl Read,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), GitProviderError> {
    let mut kept = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut buffer = [0u8; 16 * 1024];
    let mut truncated = false;
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            GitProviderError::new(
                FailureCode::ProviderUnavailable,
                format!("read git output: {error}"),
            )
        })?;
        if count == 0 {
            break;
        }
        if kept.len() < max_bytes {
            let remaining = max_bytes - kept.len();
            let take = remaining.min(count);
            kept.extend_from_slice(&buffer[..take]);
            if take < count {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((kept, truncated))
}

/// `\\?\C:\x` as `C:\x` (Git does not understand verbatim paths).
fn plain_path(path: &Path) -> OsString {
    match path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => OsString::from(rest),
        _ => path.as_os_str().to_owned(),
    }
}

/// Value for `GIT_CONFIG_GLOBAL` that makes git read no global config. Git
/// for Windows maps `/dev/null` to the null device for files it opens itself,
/// and 2.56 rejects `NUL` here. Use it only for config: commands such as
/// `GIT_EDITOR` and files opened by libcurl do not get that mapping.
pub(crate) const NULL_GIT_CONFIG: &str = "/dev/null";

/// Null device for editor/ssh commands, which must never resolve to a file
/// that could be created (`/dev/null` would resolve to `\dev\null` on the
/// current drive).
#[cfg(windows)]
fn null_device() -> OsString {
    OsString::from("NUL")
}

#[cfg(not(windows))]
fn null_device() -> OsString {
    OsString::from("/dev/null")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn next_temp_sequence() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        // macOS clocks tick in microseconds, so a timestamp alone can repeat
        // across parallel tests in one process.
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    }

    fn temp_root(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let suffix = format!("{suffix}-{}", next_temp_sequence());
        let root = std::env::temp_dir().join(format!("orcel-git-{name}-{suffix}"));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    fn git(cwd: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG)
            .status()
            .expect("start git test helper");
        assert!(status.success(), "git helper failed: {args:?}");
    }

    fn repository() -> PathBuf {
        let root = temp_root("repo");
        git(&root, &["init"]);
        git(&root, &["config", "user.email", "orcel@example.invalid"]);
        git(&root, &["config", "user.name", "Orcel Test"]);
        fs::write(root.join("a.txt"), "one\n").unwrap();
        git(&root, &["add", "a.txt"]);
        git(&root, &["commit", "-m", "initial"]);
        root
    }

    #[test]
    fn repository_config_keys_cover_included_and_worktree_files_but_not_overrides() {
        let root = repository();
        fs::write(
            root.join("extra.cfg"),
            "[url \"https://127.0.0.1:9/a/\"]\n\tpushInsteadOf = https://github.com/\n",
        )
        .unwrap();
        git(&root, &["config", "include.path", "../extra.cfg"]);
        git(&root, &["config", "extensions.worktreeConfig", "true"]);
        git(&root, &["config", "--worktree", "http.sslVerify", "false"]);
        let provider = GitProvider::new(&root).unwrap();
        // The gate refuses include.path (review of #824); the listing's
        // parsing is checked here with Git run directly.
        let _ = provider;
        let listed = run_plain_full(
            git_program().unwrap(),
            None,
            &root,
            &REPOSITORY_CONFIG_ARGS,
            None,
            GitOperationClass::Read,
            Bound::default(),
        )
        .unwrap();
        let keys = repository_config_keys(&listed.stdout);
        assert!(keys.contains(&"include.path".to_owned()), "{keys:?}");
        assert!(
            keys.contains(&"url.https://127.0.0.1:9/a/.pushinsteadof".to_owned()),
            "an included file's key: {keys:?}"
        );
        assert!(keys.contains(&"http.sslverify".to_owned()), "{keys:?}");
        assert!(
            !keys
                .iter()
                .any(|key| key == "core.hookspath" || key == "gc.auto"),
            "Orcel's own overrides aren't the repository's: {keys:?}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reads_refuse_a_git_file_that_names_a_repository_outside_the_workspace() {
        let outside = repository();
        let workspace = temp_root("workspace");
        let project = workspace.join("proj");
        fs::create_dir_all(&project).unwrap();
        fs::write(
            project.join(".git"),
            format!("gitdir: {}\n", outside.join(".git").display()),
        )
        .unwrap();
        let provider = GitProvider::new(&workspace).unwrap();
        for result in [
            provider.status("proj"),
            provider.diff("proj", false),
            provider.log("proj", 5),
        ] {
            let error = result.expect_err("an outside repository must not be read");
            assert_eq!(error.code, FailureCode::PathEscape, "{}", error.message);
        }
        // The repository itself, inside its own workspace, still reads.
        assert!(GitProvider::new(&outside).unwrap().status(".").is_ok());
        let _ = fs::remove_dir_all(outside);
        let _ = fs::remove_dir_all(workspace);
    }

    #[test]
    fn provider_git_reads_no_global_or_system_config() {
        // Git 2.56 for Windows rejects `NUL` as GIT_CONFIG_GLOBAL; the
        // isolated invocation must still run and see no user configuration.
        let root = repository();
        let provider = GitProvider::new(&root).unwrap();
        let listed = provider
            .run_git_raw(&root, &REPOSITORY_CONFIG_ARGS)
            .expect("isolated git accepts its null global config");
        let mut fields = listed.stdout.split('\0');
        while let (Some(scope), Some(entry)) = (fields.next(), fields.next()) {
            assert!(
                matches!(scope, "local" | "worktree" | "command"),
                "only repository and command-line config may apply: {scope} {entry}"
            );
        }

        // A real global config that git would otherwise read (control run)
        // is ignored under NULL_GIT_CONFIG.
        let home = temp_root("decoy-home");
        fs::write(home.join(".gitconfig"), "[decoy]\n\tleaked = yes\n").unwrap();
        let read_global = |isolated: bool| {
            let mut command = Command::new("git");
            command
                .args(["config", "--global", "--get", "decoy.leaked"])
                .current_dir(&root)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("GIT_CONFIG_NOSYSTEM", "1");
            if isolated {
                command.env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG);
            } else {
                command.env_remove("GIT_CONFIG_GLOBAL");
            }
            let output = command.output().expect("run git");
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            )
        };
        assert_eq!(
            read_global(false),
            (Some(0), String::from("yes")),
            "control: git reads the decoy"
        );
        // Exit 1 is "key not found": git accepted the value and found nothing
        // (exit 128 would mean it rejected the value, as 2.56 does for NUL).
        assert_eq!(
            read_global(true),
            (Some(1), String::new()),
            "NULL_GIT_CONFIG ignores it"
        );
        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(root);
    }

    /// A hostile repository's filter drivers (defined directly and through
    /// an included file), hooks and automatic maintenance never run for the
    /// provider's reads, its ref updates or the configuration probe.
    #[test]
    fn reads_never_run_repository_filters_or_hooks() {
        let root = repository();
        let marker = root.join("marker");
        let marker_text = marker.to_string_lossy().replace('\\', "/");
        let program = root.join("helper.sh");
        fs::write(
            &program,
            format!("#!/bin/sh\necho ran >> '{marker_text}'\ncat\n"),
        )
        .unwrap();
        let hook = root
            .join(".git")
            .join("hooks")
            .join("reference-transaction");
        fs::create_dir_all(hook.parent().unwrap()).unwrap();
        fs::write(&hook, format!("#!/bin/sh\necho hook >> '{marker_text}'\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&program, &hook] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let program_text = program.to_string_lossy().replace('\\', "/");
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        fs::write(
            root.join(".git").join("info").join("attributes"),
            "a.txt filter=one\nb.txt filter=other.name\n",
        )
        .unwrap();
        git(&root, &["config", "filter.one.clean", &program_text]);
        git(&root, &["config", "filter.one.process", &program_text]);
        // Review of #824: includes are refused now, so the second driver is
        // in the repository's own file.
        git(&root, &["config", "filter.other.name.clean", &program_text]);
        git(&root, &["config", "gc.auto", "1"]);
        fs::write(root.join("b.txt"), "b\n").unwrap();
        let touch = || {
            // A changed timestamp makes Git re-read (and filter) the files.
            let later = SystemTime::now() + std::time::Duration::from_secs(5);
            for name in ["a.txt", "b.txt"] {
                fs::File::options()
                    .write(true)
                    .open(root.join(name))
                    .unwrap()
                    .set_modified(later)
                    .unwrap();
            }
        };
        // Positive controls: unhardened Git runs both.
        touch();
        git(&root, &["status", "--porcelain"]);
        git(&root, &["update-ref", "refs/heads/control", "HEAD"]);
        let control = fs::read_to_string(&marker).unwrap_or_default();
        assert!(control.contains("ran"), "the filter must fire unhardened");
        assert!(control.contains("hook"), "the hook must fire unhardened");
        fs::remove_file(&marker).unwrap();

        touch();
        let provider = GitProvider::new(&root).unwrap();
        provider.status(".").unwrap();
        provider.diff(".", false).unwrap();
        provider.log(".", 5).unwrap();
        provider.branch_tip(".", "control").unwrap();
        let repo = provider.repository_root(".").unwrap();
        let head = provider
            .run_git(&repo, &["rev-parse", "--verify", "HEAD"])
            .unwrap()
            .stdout
            .trim()
            .to_owned();
        let absent = "0".repeat(head.len());
        provider
            .run_git_as(
                &repo,
                &[
                    "update-ref",
                    "--no-deref",
                    "--create-reflog",
                    "-m",
                    "evidence",
                    "refs/heads/evidence",
                    head.as_str(),
                    absent.as_str(),
                ],
                GitOperationClass::WorkspaceModification,
            )
            .unwrap();
        assert!(
            !marker.exists(),
            "a provider command ran a repository-configured program: {}",
            fs::read_to_string(&marker).unwrap_or_default()
        );
        // An include is refused before any Git command runs.
        fs::write(
            root.join("extra.gitconfig"),
            "[core]\n\tquotepath = false\n",
        )
        .unwrap();
        git(&root, &["config", "include.path", "../extra.gitconfig"]);
        let refused = provider.status(".").unwrap_err();
        assert_eq!(refused.code, FailureCode::CapabilityDenied);
        let _ = fs::remove_dir_all(root);
    }

    /// Writes an `sh` program that appends `label` to `marker`; returns its
    /// path as Git config expects it.
    fn marker_program(dir: &Path, marker: &Path, label: &str) -> String {
        let program = dir.join(format!("{label}.sh"));
        let marker_text = marker.to_string_lossy().replace('\\', "/");
        fs::write(
            &program,
            format!("#!/bin/sh\necho {label} >> '{marker_text}'\ncat\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        program.to_string_lossy().replace('\\', "/")
    }

    fn touch_later(path: &Path) {
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(later)
            .unwrap();
    }

    /// A submodule's own configuration names a filter: status and diff of
    /// the superproject must not run it (Git would recurse into it).
    #[test]
    fn a_submodules_filters_never_run() {
        let inner = repository();
        let root = repository();
        git(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                &inner.to_string_lossy().replace('\\', "/"),
                "sub",
            ],
        );
        git(&root, &["commit", "-q", "-m", "add submodule"]);
        let marker = root.join("marker");
        let program = marker_program(&root, &marker, "subsample");
        let sub = root.join("sub");
        git(&sub, &["config", "filter.subsample.clean", &program]);
        let attributes = root.join(".git").join("modules").join("sub").join("info");
        fs::create_dir_all(&attributes).unwrap();
        fs::write(attributes.join("attributes"), "a.txt filter=subsample\n").unwrap();
        touch_later(&sub.join("a.txt"));
        git(&root, &["status", "--porcelain"]);
        assert!(
            marker.exists(),
            "the filter must fire for unhardened status"
        );
        fs::remove_file(&marker).unwrap();

        touch_later(&sub.join("a.txt"));
        // Re-review of #824: a repository with submodules is now refused
        // before any Git command runs in it.
        let provider = GitProvider::new(&root).unwrap();
        assert_eq!(
            provider.status(".").unwrap_err().code,
            FailureCode::CapabilityDenied
        );
        assert_eq!(
            provider.diff(".", false).unwrap_err().code,
            FailureCode::CapabilityDenied
        );
        assert!(!marker.exists(), "a submodule filter ran");
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(inner);
    }

    /// A commit's index refresh runs no filter of another tracked file.
    #[test]
    fn a_commit_runs_no_filter() {
        let root = repository();
        let marker = root.join("marker");
        let program = marker_program(&root, &marker, "sample");
        fs::write(root.join("b.txt"), "b\n").unwrap();
        git(&root, &["add", "b.txt"]);
        git(&root, &["commit", "-q", "-m", "b"]);
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        fs::write(
            root.join(".git").join("info").join("attributes"),
            "b.txt filter=sample\n",
        )
        .unwrap();
        git(&root, &["config", "filter.sample.clean", &program]);
        fs::write(root.join("a.txt"), "two\n").unwrap();
        git(&root, &["add", "a.txt"]);
        // Positive control, then a fresh timestamp for the provider.
        touch_later(&root.join("b.txt"));
        git(&root, &["status", "--porcelain"]);
        assert!(
            marker.exists(),
            "the filter must fire for unhardened status"
        );
        fs::remove_file(&marker).unwrap();
        touch_later(&root.join("b.txt"));
        let provider = GitProvider::new(&root).unwrap();
        let state = provider.staged_state(".").unwrap();
        provider.commit(".", "change a", &state).unwrap();
        assert!(!marker.exists(), "the commit ran a filter");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_filter_driver_name_that_is_not_utf8_refuses() {
        let root = repository();
        let config = root.join(".git").join("config");
        let mut bytes = fs::read(&config).unwrap();
        bytes.extend_from_slice(b"[filter \"\xff\"]\n\tclean = x\n");
        fs::write(&config, bytes).unwrap();
        let provider = GitProvider::new(&root).unwrap();
        let error = provider.status(".").unwrap_err();
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_multibyte_config_key_is_read_without_failing() {
        let root = repository();
        let config = root.join(".git").join("config");
        let text = fs::read_to_string(&config).unwrap();
        fs::write(&config, text + "[a \"\u{e9}\u{e9}\u{e9}\"]\n\tb = 1\n").unwrap();
        let provider = GitProvider::new(&root).unwrap();
        provider.status(".").unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_filter_driver_name_that_cannot_be_overridden_refuses() {
        let root = repository();
        let config = root.join(".git").join("config");
        let text = fs::read_to_string(&config).unwrap();
        fs::write(&config, text + "[filter \"a=b\"]\n\tclean = x\n").unwrap();
        let provider = GitProvider::new(&root).unwrap();
        let error = provider.status(".").unwrap_err();
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn commit_messages_are_normalized_as_git_cleans_them() {
        assert_eq!(normalized_commit_message("subject  \n"), "subject");
        assert_eq!(
            normalized_commit_message("\n\nsubject\r\n\r\n\r\n\nbody\t\n\n"),
            "subject\n\nbody"
        );
        assert_eq!(
            normalized_commit_message("# kept\nsubject"),
            "# kept\nsubject",
            "-m keeps comment-like lines"
        );
        assert_eq!(normalized_commit_message(" \n\t\n"), "");
    }

    /// SG-000120 RJ-02 judge: repository config naming a signature
    /// program must not make a read (the startup reconcile's `branch_tip`,
    /// or `log`) run it.
    #[test]
    fn reads_never_run_a_repository_configured_signature_program() {
        let root = repository();
        let output = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(&root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG)
                .output()
                .expect("git");
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        };
        let tree = output(&["rev-parse", "HEAD^{tree}"]);
        let parent = output(&["rev-parse", "HEAD"]);
        let object = root.join("signed-commit.txt");
        fs::write(
            &object,
            format!(
                "tree {tree}\nparent {parent}\nauthor a <a@b> 1 +0000\ncommitter a <a@b> 1 +0000\n\
                 gpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\nsigned\n"
            ),
        )
        .unwrap();
        let signed = output(&["hash-object", "-t", "commit", "-w", "signed-commit.txt"]);
        git(&root, &["update-ref", "refs/heads/signed", signed.as_str()]);
        let marker = root.join("marker");
        let program = root.join("helper.sh");
        let marker_text = marker.to_string_lossy().replace('\\', "/");
        fs::write(
            &program,
            format!("#!/bin/sh\necho ran > '{marker_text}'\nexit 1\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        git(&root, &["config", "log.showSignature", "true"]);
        git(
            &root,
            &[
                "config",
                "gpg.program",
                &program.to_string_lossy().replace('\\', "/"),
            ],
        );
        // Positive control: an unhardened read does run it here.
        output(&["show", "-s", "--format=%P", signed.as_str()]);
        let control = marker.exists();
        let _ = fs::remove_file(&marker);

        // Review of #824: a repository that configures a signing program is
        // now refused before any Git command runs in it.
        let provider = GitProvider::new(&root).unwrap();
        let refused = provider.branch_tip(".", "signed").unwrap_err();
        assert_eq!(refused.code, FailureCode::CapabilityDenied);
        git(&root, &["switch", "-q", "signed"]);
        let refused = provider.log(".", 5).unwrap_err();
        assert_eq!(refused.code, FailureCode::CapabilityDenied);
        assert!(!marker.exists(), "a read ran the configured program");
        // Without the program key, the signed tip reads as before (the
        // provider never verifies a signature).
        git(&root, &["config", "--unset", "gpg.program"]);
        let tip = provider.branch_tip(".", "signed").unwrap().unwrap();
        assert_eq!(tip.head, signed);
        assert_eq!(tip.parents, vec![parent]);
        assert_eq!(tip.message, "signed");
        provider.log(".", 5).unwrap();
        assert!(!marker.exists(), "a read ran the configured program");
        assert!(
            control,
            "the hostile configuration must fire for an unhardened read"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn status_diff_and_log_are_read_only_and_bounded() {
        let root = repository();
        fs::write(root.join("a.txt"), "two\n").unwrap();
        let provider = GitProvider::new(&root).unwrap();

        let status = provider.status(".").unwrap();
        assert!(status["porcelain_v2"].as_str().unwrap().contains("a.txt"));

        let diff = provider.diff(".", false).unwrap();
        assert!(diff["diff"].as_str().unwrap().contains("-one"));
        assert!(diff["diff"].as_str().unwrap().contains("+two"));

        let log = provider.log(".", 5).unwrap();
        assert_eq!(log["commits"].as_array().unwrap().len(), 1);

        assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "two\n");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn non_repository_is_rejected() {
        let root = temp_root("not-repo");
        let provider = GitProvider::new(&root).unwrap();
        let error = provider.status(".").unwrap_err();
        assert_eq!(error.code, FailureCode::InvalidRequest);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_rejected() {
        use std::os::unix::fs::symlink;
        let workspace = temp_root("workspace");
        let outside = repository();
        symlink(&outside, workspace.join("escape")).unwrap();
        let provider = GitProvider::new(&workspace).unwrap();
        let error = provider.status("escape").unwrap_err();
        assert_eq!(error.code, FailureCode::PathEscape);
        let _ = fs::remove_dir_all(workspace);
        let _ = fs::remove_dir_all(outside);
    }
}
