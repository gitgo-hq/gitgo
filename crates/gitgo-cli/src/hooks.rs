//! `gitgo hooks`: install, inspect, or remove a local git pre-commit hook that
//! runs `gitgo check --staged --security --deps --offline` before every commit.
//!
//! Existing pre-commit hooks are preserved: GitGo inserts a clearly delimited
//! block (`# >>> gitgo pre-commit` … `# <<< gitgo pre-commit`) right after the
//! shebang and any leading `set` or comment lines, so it runs before the
//! hook's own commands (which may `exec` or `exit`), and uninstalling restores
//! the original hook. `--force` saves the hook it replaces next to it, and
//! uninstall puts it back.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use serde::Serialize;

use crate::CliError;
use crate::cli_common::{exit_findings, exit_ok, resolve_repo_path, write_stdout};

const BLOCK_START: &str = "# >>> gitgo pre-commit";
const BLOCK_END: &str = "# <<< gitgo pre-commit";
/// Where `install --force` saves the hook it replaces.
const BACKUP_NAME: &str = "pre-commit.gitgo-backup";

#[derive(Debug, Args)]
pub(crate) struct HooksArgs {
    /// Repository directory (equivalent to passing positional PATH).
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) repo: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: HooksCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HooksCommand {
    /// Install (or update) the GitGo pre-commit hook in this repository.
    Install {
        /// Repository path (defaults to `.` when `--repo` is not passed).
        #[arg(value_name = "PATH", conflicts_with = "repo")]
        path: Option<PathBuf>,
        /// Also query api.osv.dev for staged lockfile changes on pre-commit
        /// (a failed lookup stops the commit). Without this flag, the hook
        /// still runs `--deps --offline` for instant local lockfile checks.
        #[arg(long)]
        deps: bool,
        /// Replace an existing pre-commit hook instead of adding to it. The
        /// old hook is saved as pre-commit.gitgo-backup; uninstall restores it.
        #[arg(long)]
        force: bool,
        /// Change the hook even though `core.hooksPath` comes from global or
        /// system git config (every repository uses it) or points outside this
        /// repository's git directory (for example inside the working tree or
        /// elsewhere on disk).
        #[arg(long)]
        hooks_path_ok: bool,
    },
    /// Remove the GitGo pre-commit block (and delete the file if nothing
    /// remains, restoring a hook `install --force` saved).
    Uninstall {
        /// Repository path (defaults to `.` when `--repo` is not passed).
        #[arg(value_name = "PATH", conflicts_with = "repo")]
        path: Option<PathBuf>,
        /// Change the hook even though `core.hooksPath` comes from global or
        /// system git config or points outside this repository's git directory.
        #[arg(long)]
        hooks_path_ok: bool,
    },
    /// Show whether the GitGo pre-commit hook is installed.
    Status {
        /// Repository path (defaults to `.` when `--repo` is not passed).
        #[arg(value_name = "PATH", conflicts_with = "repo")]
        path: Option<PathBuf>,
    },
}

pub(crate) fn run(args: &HooksArgs) -> Result<ExitCode, CliError> {
    match &args.command {
        HooksCommand::Install {
            path,
            deps,
            force,
            hooks_path_ok,
        } => install(
            resolve_repo_path(args.repo.as_ref(), path.as_ref()),
            *deps,
            *force,
            *hooks_path_ok,
        ),
        HooksCommand::Uninstall {
            path,
            hooks_path_ok,
        } => uninstall(
            resolve_repo_path(args.repo.as_ref(), path.as_ref()),
            *hooks_path_ok,
        ),
        HooksCommand::Status { path } => {
            status(resolve_repo_path(args.repo.as_ref(), path.as_ref()))
        }
    }
}

fn git_in(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "safe.bareRepository=explicit",
    ])
    .arg("-C")
    .arg(root);
    cmd
}

/// Strips trailing path separators and non-leading `.` segments via
/// [`Path::components`] so `lstat`/`symlink_metadata` never follows a trailing
/// `/` on a symlink (for example `.git/link/`).
fn strip_trailing_separators(path: &Path) -> PathBuf {
    let clean: PathBuf = path.components().collect();
    if clean.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        clean
    }
}

/// Normalizes `path` by canonicalizing its longest existing prefix component-by-component
/// and lexically resolving any remaining nonexistent components (collapsing `.` and `..`
/// without allowing traversal above the filesystem root).
fn normalize_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut acc = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = acc.canonicalize() {
                    acc = canon;
                }
                let _ = acc.pop();
            }
            Component::Normal(seg) => {
                acc.push(seg);
                if let Ok(canon) = acc.canonicalize() {
                    acc = canon;
                }
            }
        }
    }
    acc
}

fn git_in_target(root: &Path, explicit_bare: bool) -> Command {
    let mut cmd = git_in(root);
    if explicit_bare {
        cmd.arg("--git-dir").arg(root);
    }
    cmd
}

/// Resolves the hooks directory for `repo_path` and reports whether `root`
/// required explicit `--git-dir` because it is a standalone bare repository.
fn hooks_dir_with_mode(repo_path: &Path) -> Result<(PathBuf, PathBuf, bool), CliError> {
    let root = repo_path.canonicalize().map_err(|source| CliError::Root {
        path: repo_path.display().to_string(),
        source,
    })?;
    let mut explicit_bare = false;
    let mut out = git_in(&root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("safe.bareRepository")
    {
        if let Some(parent) = root.parent() {
            let inside = git_in(parent)
                .args(["rev-parse", "--is-inside-work-tree"])
                .output()
                .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
            if inside.status.success() && String::from_utf8_lossy(&inside.stdout).trim() == "true" {
                return Err(CliError::Git(format!(
                    "`{}` is a bare repository inside another repository's working tree; refusing to run git in it",
                    root.display()
                )));
            }
        }
        explicit_bare = true;
        out = git_in_target(&root, true)
            .args(["rev-parse", "--git-path", "hooks"])
            .output()
            .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CliError::Git(format!(
            "`{}` is not a git repository: {}",
            root.display(),
            stderr.trim()
        )));
    }
    let rel = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let dir = PathBuf::from(&rel);
    let resolved = if dir.is_absolute() {
        dir
    } else {
        root.join(dir)
    };
    let resolved = strip_trailing_separators(&resolved);
    Ok((root, resolved, explicit_bare))
}

fn hooks_dir(repo_path: &Path) -> Result<PathBuf, CliError> {
    hooks_dir_with_mode(repo_path).map(|(_, dir, _)| dir)
}

/// The hooks directory to change, refused when `core.hooksPath` sends it
/// somewhere a change reaches beyond this repository's own git directory:
/// set in global or system config (every repository runs those hooks), inside
/// the working tree (the hook file could be committed and shared), or outside
/// the repository's git directory altogether. `hooks_path_ok` overrides this.
fn hooks_dir_to_change(repo_path: &Path, hooks_path_ok: bool) -> Result<PathBuf, CliError> {
    let (root, dir, explicit_bare) = hooks_dir_with_mode(repo_path)?;
    if hooks_path_ok {
        return Ok(dir);
    }
    let out = git_in_target(&root, explicit_bare)
        .args(["config", "--show-scope", "--get", "core.hooksPath"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git config: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    match out.status.code() {
        // Not set: the hooks live in the repository's own git directory.
        Some(1) => return Ok(dir),
        Some(0) if !text.is_empty() => {}
        // Git before 2.26 has no --show-scope (exit 129), or the config
        // could not be read. Unset is still fine; set, its scope is unknown.
        _ => {
            let plain = git_in_target(&root, explicit_bare)
                .args(["config", "--get", "core.hooksPath"])
                .output()
                .map_err(|e| CliError::Git(format!("failed to run git config: {e}")))?;
            if plain.status.code() == Some(1) {
                return Ok(dir);
            }
            return Err(unknown_hooks_path(&dir, &out.stderr));
        }
    }
    let (scope, value) = text.split_once('\t').unwrap_or(("unknown", text.as_str()));
    if !matches!(scope, "local" | "worktree") {
        return Err(CliError::Git(format!(
            "core.hooksPath is set to `{value}` in your {scope} git config, so every repository runs hooks from {}; unset it, or rerun with --hooks-path-ok to change that shared hook",
            dir.display()
        )));
    }
    // Both normal and bare repositories must keep `core.hooksPath` inside
    // their own `--git-common-dir` unless `--hooks-path-ok` is explicitly set.
    let common_out = git_in_target(&root, explicit_bare)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    let common_text = String::from_utf8_lossy(&common_out.stdout).into_owned();
    let common_lines: Vec<&str> = common_text.lines().collect();
    // Git before 2.31 echoes `--path-format=absolute` back instead of
    // reading it: only a single absolute path is a valid answer.
    let [common] = common_lines[..] else {
        return Err(unknown_hooks_path(&dir, &common_out.stderr));
    };
    if !common_out.status.success() || !Path::new(common).is_absolute() {
        return Err(unknown_hooks_path(&dir, &common_out.stderr));
    }
    let hooks = normalize_path(&dir);
    let common_norm = normalize_path(Path::new(common));
    if hooks.starts_with(&common_norm) {
        verify_hooks_path_under_common(&dir, &hooks, &common_norm, value)?;
        return Ok(hooks);
    }

    // Distinguish paths inside the working tree from external directories for
    // a clear error message; both are refused without `--hooks-path-ok`.
    let top_out = git_in_target(&root, explicit_bare)
        .args(["rev-parse", "--path-format=absolute", "--show-toplevel"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    if top_out.status.success() {
        let top_text = String::from_utf8_lossy(&top_out.stdout).into_owned();
        let top_lines: Vec<&str> = top_text.lines().collect();
        if let [top] = top_lines[..]
            && Path::new(top).is_absolute()
            && hooks.starts_with(normalize_path(Path::new(top)))
        {
            return Err(CliError::Git(format!(
                "core.hooksPath points to `{value}`, inside the working tree, so the hook file could be committed and run for everyone who clones it; rerun with --hooks-path-ok to change it anyway"
            )));
        }
    }
    Err(CliError::Git(format!(
        "core.hooksPath points to `{value}`, outside this repository's git directory ({}); rerun with --hooks-path-ok to change it anyway",
        common_norm.display()
    )))
}

/// Refusal when git cannot say where `core.hooksPath` sends the hook.
fn unknown_hooks_path(dir: &Path, stderr: &[u8]) -> CliError {
    let why = String::from_utf8_lossy(stderr);
    let why = why.lines().next().unwrap_or("").trim();
    CliError::Git(format!(
        "could not tell whether core.hooksPath points outside this repository's git directory{}; this needs git 2.31 or later, or rerun with --hooks-path-ok to change {} anyway",
        if why.is_empty() {
            String::new()
        } else {
            format!(" ({why})")
        },
        dir.display()
    ))
}

/// Walks every component from `common_norm` down to `hooks`, refusing any
/// symlink or non-directory component along the path and verifying that the
/// canonicalized deepest existing prefix stays inside `common_norm.canonicalize()`.
fn verify_hooks_path_under_common(
    raw_dir: &Path,
    hooks: &Path,
    common_norm: &Path,
    value: &str,
) -> Result<(), CliError> {
    let common_canon = common_norm.canonicalize().map_err(|e| {
        CliError::Git(format!(
            "cannot canonicalize git directory `{}`: {e}",
            common_norm.display()
        ))
    })?;
    // Also reject symlinks in the un-normalized `raw_dir` (e.g. `.git/link/sub`
    // where `.git/link` points to another directory inside `.git`).
    ensure_not_symlink_dir(raw_dir)?;
    let mut cur = common_norm.to_path_buf();
    let mut deepest_existing = common_norm.to_path_buf();
    if let Ok(rel) = hooks.strip_prefix(common_norm) {
        for comp in rel.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(CliError::Git(format!(
                            "refusing to use hooks directory `{}` (symlink or non-directory at `{}`)",
                            hooks.display(),
                            cur.display()
                        )));
                    }
                    deepest_existing.clone_from(&cur);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(CliError::Git(format!(
                        "cannot stat hooks directory `{}`: {e}",
                        cur.display()
                    )));
                }
            }
        }
    }
    let deepest_canon = deepest_existing.canonicalize().map_err(|e| {
        CliError::Git(format!(
            "cannot canonicalize hooks directory `{}`: {e}",
            deepest_existing.display()
        ))
    })?;
    if !deepest_canon.starts_with(&common_canon) {
        return Err(CliError::Git(format!(
            "core.hooksPath points to `{value}`, outside this repository's git directory ({}); rerun with --hooks-path-ok to change it anyway",
            common_canon.display()
        )));
    }
    Ok(())
}

fn render_block(include_deps: bool) -> String {
    // By default `--deps --offline` runs instant local lockfile checks on staged
    // changes with zero network calls; `--deps` enables online OSV lookup.
    let flags = if include_deps {
        "--staged --security --deps"
    } else {
        "--staged --security --deps --offline"
    };
    // Without `--deps`, a staged lock file gets no advisory lookup: say so,
    // and how to run it.
    let lock_note = if include_deps {
        ""
    } else {
        concat!(
            "  __gitgo_lock_files=$(git -c core.quotepath=false diff --cached --diff-filter=d --name-only | { grep -E '(^|/)(package-lock\\.json|npm-shrinkwrap\\.json|pnpm-lock\\.yaml|yarn\\.lock|bun\\.lock|bun\\.lockb|Cargo\\.lock|poetry\\.lock|uv\\.lock|Pipfile\\.lock|pdm\\.lock|requirements[^/]*\\.txt|go\\.sum|go\\.work\\.sum|Gemfile\\.lock|gems\\.locked|composer\\.lock|gradle\\.lockfile|packages\\.lock\\.json|pom\\.xml|pubspec\\.lock|Package\\.resolved|mix\\.lock|flake\\.lock)$' || true; } | tr '\\n' ' ')\n",
            "  __gitgo_lock_files=${__gitgo_lock_files%\"${__gitgo_lock_files##*[![:space:]]}\"}\n",
            "  if [ -n \"$__gitgo_lock_files\" ]; then\n",
            "    echo \"gitgo pre-commit: a lock file is staged ($__gitgo_lock_files). The offline check did not look up security advisories, so its locked versions were not checked, and moved packages are not listed here. Check with: gitgo check --staged --deps .\" >&2\n",
            "  fi\n",
        )
    };
    format!(
        "{BLOCK_START}\n\
         __gitgo_prev_rc=$?\n\
         if [ \"$__gitgo_prev_rc\" -ne 0 ]; then\n\
         \x20 exit \"$__gitgo_prev_rc\"\n\
         fi\n\
         if command -v gitgo >/dev/null 2>&1; then\n\
         \x20 gitgo check {flags} . || exit $?\n\
         {lock_note}\
         else\n\
         \x20 echo \"gitgo pre-commit: gitgo not found on PATH; skipping check\" >&2\n\
         fi\n\
         {BLOCK_END}\n"
    )
}

#[cfg(target_os = "macos")]
fn is_macos_root_system_symlink(path: &Path) -> bool {
    matches!(
        (path.to_str(), fs::read_link(path).ok().as_deref()),
        (Some("/var"), Some(target)) if target == Path::new("private/var")
    ) || matches!(
        (path.to_str(), fs::read_link(path).ok().as_deref()),
        (Some("/tmp"), Some(target)) if target == Path::new("private/tmp")
    ) || matches!(
        (path.to_str(), fs::read_link(path).ok().as_deref()),
        (Some("/etc"), Some(target)) if target == Path::new("private/etc")
    )
}

#[cfg(not(target_os = "macos"))]
const fn is_macos_root_system_symlink(_path: &Path) -> bool {
    false
}

fn ensure_not_symlink_dir(dir: &Path) -> Result<(), CliError> {
    let clean = strip_trailing_separators(dir);
    let mut cur = PathBuf::new();
    for comp in clean.components() {
        cur.push(comp);
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => continue,
            Component::ParentDir | Component::Normal(_) => {}
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let is_symlink = meta.file_type().is_symlink();
                if is_symlink && cur != clean && is_macos_root_system_symlink(&cur) {
                    continue;
                }
                if is_symlink || !meta.file_type().is_dir() {
                    return Err(CliError::Git(format!(
                        "refusing to use hooks directory `{}` (symlink or non-directory at `{}`)",
                        clean.display(),
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(CliError::Git(format!(
                    "cannot stat hooks directory `{}`: {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_regular_or_missing(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::Git(format!(
                    "refusing to modify `{}` (symlink or non-regular file)",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::Git(format!(
            "cannot stat {}: {e}",
            path.display()
        ))),
    }
}

fn is_posix_shell_hook(existing: &str) -> bool {
    let first = existing.lines().next().unwrap_or("").trim();
    if first.is_empty() || !first.starts_with("#!") {
        return true;
    }
    let interp = first.trim_start_matches("#!").trim();
    let mut parts = interp.split_whitespace();
    let Some(cmd) = parts.next() else {
        return false;
    };
    let shell = if cmd.ends_with("/env") || cmd == "env" {
        let mut next = parts.next();
        while let Some(arg) = next {
            if arg.starts_with('-') {
                next = parts.next();
            } else {
                break;
            }
        }
        next.unwrap_or("")
    } else {
        cmd
    };
    let base = shell.rsplit('/').next().unwrap_or(shell);
    matches!(base, "sh" | "bash" | "dash" | "ash" | "zsh")
}

fn insert_block_into_existing(stripped: &str, block: &str) -> String {
    let base = stripped.trim_end_matches(['\r', '\n']);
    if base.trim().is_empty() {
        return format!("#!/bin/sh\nset -e\n\n{block}");
    }
    // Always right after the shebang and leading `set ...` / comment preamble:
    // the hook's own commands may `exec` or `exit` (husky, the pre-commit
    // framework), even inside an `if`, and a block after them never runs.
    let lines: Vec<&str> = base.lines().collect();
    let mut insert_at = 0usize;
    if lines.first().is_some_and(|l| l.starts_with("#!")) {
        insert_at = 1;
    }
    while insert_at < lines.len() {
        let t = lines[insert_at].trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("set ") {
            insert_at += 1;
        } else {
            break;
        }
    }
    let mut out = String::with_capacity(base.len() + block.len() + 8);
    for l in &lines[..insert_at] {
        out.push_str(l);
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(block);
    out.push('\n');
    for l in &lines[insert_at..] {
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn strip_managed_block(existing: &str) -> Result<(String, bool), CliError> {
    let mut current = existing.to_owned();
    let mut removed_any = false;
    while let Some(start) = current.find(BLOCK_START) {
        let after_start = &current[start..];
        let Some(idx) = after_start.find(BLOCK_END) else {
            return Err(CliError::Git(
                "existing pre-commit hook has an unclosed gitgo marker block; repair it or pass --force"
                    .to_owned(),
            ));
        };
        let mut end_rel = idx + BLOCK_END.len();
        if after_start[end_rel..].starts_with("\r\n") {
            end_rel += 2;
        } else if after_start[end_rel..].starts_with('\n') {
            end_rel += 1;
        }
        let mut cleaned = String::with_capacity(current.len());
        cleaned.push_str(&current[..start]);
        cleaned.push_str(&current[start + end_rel..]);
        current = cleaned;
        removed_any = true;
    }
    if removed_any && !current.is_empty() {
        let trimmed = current.trim_end_matches(['\r', '\n']);
        current = if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed}\n")
        };
    }
    Ok((current, removed_any))
}

/// Whether a hook holds commands besides the shebang and `set -e` a gitgo
/// install writes.
fn has_own_commands(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && l != "#!/bin/sh" && l != "set -e")
}

fn read_regular_file_nofollow(path: &Path) -> Result<(Vec<u8>, fs::Metadata), CliError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = crate::cli_common::open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let mut file = opts
        .open(path)
        .map_err(|e| CliError::Git(format!("cannot read {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::Git(format!("cannot stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(CliError::Git(format!(
            "refusing to read `{}` (symlink or non-regular file)",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::Git(format!("cannot read {}: {e}", path.display())))?;
    Ok((bytes, meta))
}

fn read_regular_string_nofollow(path: &Path) -> Result<String, CliError> {
    let (bytes, _) = read_regular_file_nofollow(path)?;
    String::from_utf8(bytes)
        .map_err(|e| CliError::Git(format!("cannot read {} as UTF-8: {e}", path.display())))
}

/// Atomically writes `bytes` to `target` inside the validated `dir` via a
/// newly created sibling temp file (`create_new(true)` + `O_NOFOLLOW` on Unix),
/// applying `0o755` via `fchmod` (`File::set_permissions`) before syncing and
/// renaming into place. Refuses if `dir` or `target` is a symlink.
fn write_hook_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), CliError> {
    ensure_not_symlink_dir(dir)?;
    let _ = ensure_regular_or_missing(target)?;
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pre-commit");
    let pid = std::process::id();
    let mut opened = None;
    for attempt in 0..16u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let tmp_path = dir.join(format!(".{base_name}.gitgo.{pid}.{nanos}.{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let flags = crate::cli_common::open_nofollow_flags();
            if flags != 0 {
                opts.custom_flags(flags);
            }
            opts.mode(0o755);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(CliError::Git(format!(
                    "cannot create temp hook in {}: {e}",
                    dir.display()
                )));
            }
        }
    }
    let Some((tmp_path, mut file)) = opened else {
        return Err(CliError::Git(format!(
            "cannot create unique temp hook in {}",
            dir.display()
        )));
    };
    let write_res = (|| -> Result<(), CliError> {
        file.write_all(bytes)
            .map_err(|e| CliError::Git(format!("cannot write {}: {e}", target.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o755))
                .map_err(|e| CliError::Git(format!("cannot chmod {}: {e}", target.display())))?;
        }
        file.sync_all()
            .map_err(|e| CliError::Git(format!("cannot sync {}: {e}", target.display())))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    // Re-check right before rename so we never replace a symlink at `target`.
    if let Err(err) = ensure_not_symlink_dir(dir).and_then(|()| ensure_regular_or_missing(target)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Git(format!(
            "cannot replace {}: {e}",
            target.display()
        )));
    }
    Ok(())
}

/// Saves the hook `--force` replaces as [`BACKUP_NAME`], unless it holds
/// nothing but a gitgo block. Never overwrites an earlier backup.
fn back_up_replaced_hook(dir: &Path, hook_path: &Path) -> Result<Option<PathBuf>, CliError> {
    let (raw, _) = read_regular_file_nofollow(hook_path)?;
    if let Ok(text) = std::str::from_utf8(&raw)
        && let Ok((rest, _)) = strip_managed_block(text)
        && !has_own_commands(&rest)
    {
        return Ok(None);
    }
    let backup = dir.join(BACKUP_NAME);
    if ensure_regular_or_missing(&backup)? {
        return Err(CliError::Git(format!(
            "{} already holds a saved hook; move it away, then rerun with --force",
            backup.display()
        )));
    }
    write_hook_atomic(dir, &backup, &raw)?;
    Ok(Some(backup))
}

fn install(
    repo_path: &Path,
    include_deps: bool,
    force: bool,
    hooks_path_ok: bool,
) -> Result<ExitCode, CliError> {
    let dir = hooks_dir_to_change(repo_path, hooks_path_ok)?;
    ensure_not_symlink_dir(&dir)?;
    fs::create_dir_all(&dir).map_err(|e| CliError::Git(format!("cannot create hooks dir: {e}")))?;
    ensure_not_symlink_dir(&dir)?;
    let hook_path = dir.join("pre-commit");
    let exists = ensure_regular_or_missing(&hook_path)?;
    let block = render_block(include_deps);

    let next_content = if exists && !force {
        let existing = read_regular_string_nofollow(&hook_path)?;
        if !is_posix_shell_hook(&existing) {
            return Err(CliError::Git(format!(
                "existing pre-commit hook `{}` is not a POSIX shell script; pass --force to overwrite",
                hook_path.display()
            )));
        }
        let (stripped, _) = strip_managed_block(&existing)?;
        insert_block_into_existing(&stripped, &block)
    } else {
        if exists && let Some(backup) = back_up_replaced_hook(&dir, &hook_path)? {
            write_stdout(&format!(
                "saved the existing pre-commit hook as {}\n",
                backup.display()
            ))?;
        }
        format!("#!/bin/sh\nset -e\n\n{block}")
    };

    write_hook_atomic(&dir, &hook_path, next_content.as_bytes())?;

    write_stdout(&format!(
        "installed gitgo pre-commit hook at {}\n",
        hook_path.display()
    ))?;
    Ok(exit_ok())
}

fn uninstall(repo_path: &Path, hooks_path_ok: bool) -> Result<ExitCode, CliError> {
    let dir = hooks_dir_to_change(repo_path, hooks_path_ok)?;
    ensure_not_symlink_dir(&dir)?;
    let hook_path = dir.join("pre-commit");
    if !ensure_regular_or_missing(&hook_path)? {
        write_stdout("no pre-commit hook installed\n")?;
        return Ok(exit_ok());
    }
    let existing = read_regular_string_nofollow(&hook_path)?;
    let (cleaned, had_block) = strip_managed_block(&existing)?;
    if !had_block {
        write_stdout(&format!(
            "{} does not contain a gitgo hook block; left untouched\n",
            hook_path.display()
        ))?;
        return Ok(exit_ok());
    }
    if has_own_commands(&cleaned) {
        write_hook_atomic(&dir, &hook_path, cleaned.as_bytes())?;
        write_stdout(&format!(
            "removed gitgo block from {} (preserved existing hook commands)\n",
            hook_path.display()
        ))?;
    } else {
        let backup = dir.join(BACKUP_NAME);
        if ensure_regular_or_missing(&backup)? {
            fs::rename(&backup, &hook_path)
                .map_err(|e| CliError::Git(format!("cannot restore {}: {e}", backup.display())))?;
            write_stdout(&format!(
                "removed gitgo pre-commit hook at {} and restored the hook saved by --force\n",
                hook_path.display()
            ))?;
            return Ok(exit_ok());
        }
        fs::remove_file(&hook_path)
            .map_err(|e| CliError::Git(format!("cannot remove {}: {e}", hook_path.display())))?;
        write_stdout(&format!(
            "removed gitgo pre-commit hook at {}\n",
            hook_path.display()
        ))?;
    }
    Ok(exit_ok())
}

/// Read-only summary of a repository's `pre-commit` hook and `core.hooksPath`
/// containment state for `gitgo doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PreCommitHookDoctor {
    pub(crate) path: String,
    pub(crate) installed: bool,
    pub(crate) executable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hooks_path_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hook_warning: Option<String>,
}

fn inspect_pre_commit_file(hook_path: &Path) -> (bool, bool, Option<String>) {
    match ensure_regular_or_missing(hook_path) {
        Ok(false) => return (false, false, None),
        Err(err) => return (false, false, Some(err.to_string())),
        Ok(true) => {}
    }
    let (bytes, meta) = match read_regular_file_nofollow(hook_path) {
        Ok(pair) => pair,
        Err(err) => return (false, false, Some(err.to_string())),
    };
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let executable = {
        let _ = meta;
        true
    };
    let Ok(content) = String::from_utf8(bytes) else {
        return (
            false,
            executable,
            Some(format!(
                "pre-commit hook at {} is not valid UTF-8",
                hook_path.display()
            )),
        );
    };
    match strip_managed_block(&content) {
        Err(err) => (false, executable, Some(err.to_string())),
        Ok((_, has_block)) => {
            let warn = (has_block && !executable).then(|| {
                format!(
                    "gitgo pre-commit hook at {} is not executable (run `gitgo hooks install`)",
                    hook_path.display()
                )
            });
            (has_block, executable, warn)
        }
    }
}

/// Inspects a repository's pre-commit hook and `core.hooksPath` containment
/// read-only without mutating git state or files. Returns `None` when
/// `repo_path` is not inside a git repository.
pub(crate) fn inspect_pre_commit_hook(repo_path: &Path) -> Option<PreCommitHookDoctor> {
    let (_root, dir, _explicit_bare) = hooks_dir_with_mode(repo_path).ok()?;
    let hooks_path_warning = hooks_dir_to_change(repo_path, false)
        .err()
        .map(|e| e.to_string());
    let hook_path = dir.join("pre-commit");
    let path_str = hook_path.display().to_string();

    if let Err(err) = ensure_not_symlink_dir(&dir) {
        let msg = err.to_string();
        let hook_warning = (hooks_path_warning.as_deref() != Some(msg.as_str())).then_some(msg);
        return Some(PreCommitHookDoctor {
            path: path_str,
            installed: false,
            executable: false,
            hooks_path_warning,
            hook_warning,
        });
    }

    let (installed, executable, hook_warning) = inspect_pre_commit_file(&hook_path);
    Some(PreCommitHookDoctor {
        path: path_str,
        installed,
        executable,
        hooks_path_warning,
        hook_warning,
    })
}

fn status(repo_path: &Path) -> Result<ExitCode, CliError> {
    let dir = hooks_dir(repo_path)?;
    ensure_not_symlink_dir(&dir)?;
    let hook_path = dir.join("pre-commit");
    if !ensure_regular_or_missing(&hook_path)? {
        write_stdout(&format!(
            "not installed (expected {})\n",
            hook_path.display()
        ))?;
        return Ok(exit_findings());
    }
    let (bytes, meta) = read_regular_file_nofollow(&hook_path)?;
    let content = String::from_utf8(bytes)
        .map_err(|e| CliError::Git(format!("cannot read {} as UTF-8: {e}", hook_path.display())))?;
    let (_, has_block) = strip_managed_block(&content)?;
    if !has_block {
        write_stdout(&format!(
            "custom pre-commit hook present at {}, without gitgo block\n",
            hook_path.display()
        ))?;
        return Ok(exit_findings());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            write_stdout(&format!(
                "gitgo block present at {}, but hook is not executable (run `gitgo hooks install`)\n",
                hook_path.display()
            ))?;
            return Ok(exit_findings());
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    write_stdout(&format!("installed at {}\n", hook_path.display()))?;
    Ok(exit_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_repo(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-hooks-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let out = Command::new("git")
            .current_dir(&dir)
            .args(["init", "-q", "-b", "main"])
            .output()
            .unwrap();
        assert!(out.status.success());
        dir
    }

    #[test]
    fn install_preserves_existing_hook_and_uninstall_restores_it() {
        let dir = scratch_repo("preserve");
        let hook = dir.join(".git/hooks/pre-commit");
        fs::write(&hook, "#!/bin/sh\necho custom-hook\n").unwrap();

        assert_eq!(
            install(&dir, true, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        let after_install = fs::read_to_string(&hook).unwrap();
        assert!(after_install.contains("echo custom-hook"));
        // The advisory lookup needs the network; nothing else does.
        assert!(after_install.contains("gitgo check --staged --security --deps ."));
        assert!(!after_install.contains("--deps --offline"));
        assert_eq!(status(&dir).unwrap(), ExitCode::SUCCESS);

        // Idempotent reinstall updates block without duplicating.
        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        let after_reinstall = fs::read_to_string(&hook).unwrap();
        assert_eq!(after_reinstall.matches(BLOCK_START).count(), 1);
        assert!(after_reinstall.contains("--staged --security --deps --offline"));

        // Uninstall strips only the gitgo block and preserves custom commands.
        assert_eq!(uninstall(&dir, false).unwrap(), ExitCode::SUCCESS);
        let after_uninstall = fs::read_to_string(&hook).unwrap();
        assert!(after_uninstall.contains("echo custom-hook"));
        assert!(!after_uninstall.contains(BLOCK_START));
        assert_eq!(status(&dir).unwrap(), ExitCode::from(1));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_and_uninstall_clean_repo_removes_file() {
        let dir = scratch_repo("clean");
        let hook = dir.join(".git/hooks/pre-commit");
        assert!(!hook.exists());

        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(hook.exists());
        assert_eq!(status(&dir).unwrap(), ExitCode::SUCCESS);

        assert_eq!(uninstall(&dir, false).unwrap(), ExitCode::SUCCESS);
        assert!(!hook.exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    /// Where the gitgo block sits in `text`, and where `marker` does.
    fn block_before(text: &str, marker: &str) -> bool {
        let block = text.find(BLOCK_START).expect("gitgo block");
        let own = text.find(marker).expect("hook's own command");
        block < own
    }

    #[test]
    fn offline_hook_tells_the_developer_a_staged_lock_file_was_not_checked() {
        let offline = render_block(false);
        assert!(
            offline.contains("gitgo check --staged --security --deps --offline ."),
            "{offline}"
        );
        assert!(offline.contains("a lock file is staged"), "{offline}");
        assert!(
            offline.contains("Check with: gitgo check --staged --deps ."),
            "{offline}"
        );
        assert!(
            offline.contains("security advisories, so its locked versions were not checked"),
            "{offline}"
        );
        assert!(offline.contains("pnpm-lock\\.yaml"), "{offline}");
        // With `--deps` the lookup ran: no note.
        let online = render_block(true);
        assert!(!online.contains("a lock file is staged"), "{online}");
    }

    #[test]
    fn block_runs_before_a_husky_or_pre_commit_framework_hook_hands_off() {
        // husky v9: the hook sources husky's runner, which ends in `exit`.
        let husky = "#!/usr/bin/env sh\n. \"$(dirname \"$0\")/h\"\n";
        // The pre-commit framework: `exec` inside an `if`, no top-level exit.
        let framework = "#!/usr/bin/env bash\n\
            # File generated by pre-commit: https://pre-commit.com\n\
            # ID: 138fd403232d2ddd5efb44317e38bf03\n\
            \n\
            # start templated\n\
            INSTALL_PYTHON=/usr/bin/python3\n\
            ARGS=(hook-impl --config=.pre-commit-config.yaml --hook-type=pre-commit)\n\
            # end templated\n\
            \n\
            HERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n\
            if [ -x \"$INSTALL_PYTHON\" ]; then\n\
            \x20   exec \"$INSTALL_PYTHON\" -mpre_commit \"${ARGS[@]}\"\n\
            elif command -v pre-commit > /dev/null; then\n\
            \x20   exec pre-commit \"${ARGS[@]}\"\n\
            fi\n";
        let block = render_block(false);
        for (hook, own) in [(husky, ". \"$(dirname"), (framework, "INSTALL_PYTHON=")] {
            let out = insert_block_into_existing(hook, &block);
            assert!(out.starts_with(hook.lines().next().unwrap()), "{out}");
            assert!(block_before(&out, own), "{out}");
            assert!(out.contains(hook.lines().nth(1).unwrap()), "{out}");
            // Uninstall gives the original hook back.
            let (back, had) = strip_managed_block(&out).unwrap();
            assert!(had);
            assert_eq!(
                back.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>(),
                hook.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>()
            );
        }

        // Installed in a repository, `status` and the order hold.
        let dir = scratch_repo("husky");
        let hook = dir.join(".git/hooks/pre-commit");
        fs::write(&hook, husky).unwrap();
        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        let installed = fs::read_to_string(&hook).unwrap();
        assert!(block_before(&installed, ". \"$(dirname"), "{installed}");
        assert_eq!(status(&dir).unwrap(), ExitCode::SUCCESS);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn force_saves_the_replaced_hook_and_uninstall_restores_it() {
        let dir = scratch_repo("force");
        let hook = dir.join(".git/hooks/pre-commit");
        let backup = dir.join(".git/hooks").join(BACKUP_NAME);
        let original = "#!/usr/bin/env python3\nprint('mine')\n";
        fs::write(&hook, original).unwrap();

        assert_eq!(
            install(&dir, false, true, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        assert!(fs::read_to_string(&hook).unwrap().contains(BLOCK_START));
        // A second --force keeps the first backup: the hook is gitgo's own.
        assert_eq!(
            install(&dir, false, true, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        assert_eq!(uninstall(&dir, false).unwrap(), ExitCode::SUCCESS);
        assert_eq!(fs::read_to_string(&hook).unwrap(), original);
        assert!(!backup.exists());

        // --force over a hook with its own commands while a backup exists:
        // refused, nothing lost.
        fs::write(&backup, "#!/bin/sh\necho older\n").unwrap();
        assert!(install(&dir, false, true, false).is_err());
        assert_eq!(fs::read_to_string(&hook).unwrap(), original);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    #[test]
    fn hooks_path_inside_the_working_tree_needs_the_flag() {
        let dir = scratch_repo("hookspath");
        git_ok(&dir, &["config", "core.hooksPath", ".githooks"]);
        let err = install(&dir, false, false, false).unwrap_err().to_string();
        assert!(
            err.contains("inside the working tree") && err.contains("--hooks-path-ok"),
            "{err}"
        );
        assert!(!dir.join(".githooks/pre-commit").exists());
        assert!(uninstall(&dir, false).is_err());

        assert_eq!(
            install(&dir, false, false, true).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(dir.join(".githooks/pre-commit").exists());
        assert_eq!(uninstall(&dir, true).unwrap(), ExitCode::SUCCESS);

        // A hooks path in the repository's own git directory is fine.
        git_ok(&dir, &["config", "core.hooksPath", ".git/my-hooks"]);
        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(dir.join(".git/my-hooks/pre-commit").exists());

        // Traversal via `..` out of `.git` into a nonexistent directory inside the working tree
        // must still be blocked without `--hooks-path-ok`.
        git_ok(&dir, &["config", "core.hooksPath", ".git/../.new-hooks"]);
        let err_dotdot = install(&dir, false, false, false).unwrap_err().to_string();
        assert!(
            err_dotdot.contains("inside the working tree"),
            "expected traversal guard, got: {err_dotdot}"
        );
        assert!(!dir.join(".new-hooks/pre-commit").exists());

        // `git_in` must scrub ambient git env overrides so `--repo` cannot be hijacked.
        let cmd = super::git_in(&dir);
        let removed: Vec<_> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.is_none().then_some(k.to_string_lossy().into_owned()))
            .collect();
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
        ] {
            assert!(
                removed.iter().any(|k| k == key),
                "git_in must remove {key}: {removed:?}"
            );
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cli_accepts_repo_flag_and_positional_path_on_hooks_subcommands() {
        use clap::Parser as _;

        for argv in [
            vec!["gitgo", "hooks", "install", "--repo", "/tmp/my-repo"],
            vec!["gitgo", "hooks", "--repo", "/tmp/my-repo", "install"],
            vec!["gitgo", "hooks", "uninstall", "--repo", "/tmp/my-repo"],
            vec!["gitgo", "hooks", "status", "--repo", "/tmp/my-repo"],
            vec!["gitgo", "hooks", "install", "/tmp/my-repo"],
            vec!["gitgo", "hooks", "status"],
        ] {
            let parsed = crate::Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
            match parsed.command {
                crate::Command::Hooks(_) => {}
                other => panic!("expected Hooks, got {other:?}"),
            }
        }
        assert!(
            crate::Cli::try_parse_from(["gitgo", "hooks", "install", "--repo", "/a", "/b"])
                .is_err(),
            "passing both --repo and positional PATH must conflict"
        );
    }

    #[cfg(unix)]
    #[test]
    fn offline_hook_runs_under_bash_pipefail_for_normal_delete_and_add_commits() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_repo("pipefail");
        let bin_dir = dir.join(".fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_gitgo = bin_dir.join("gitgo");
        fs::write(&fake_gitgo, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake_gitgo, fs::Permissions::from_mode(0o755)).unwrap();

        let hook = dir.join(".git/hooks/pre-commit");
        fs::write(
            &hook,
            "#!/usr/bin/env bash\nset -euo pipefail\nlock_files=\"host-value\"\necho \"host:$lock_files\"\n",
        )
        .unwrap();
        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        let script = fs::read_to_string(&hook).unwrap();
        assert!(script.contains("__gitgo_lock_files="), "{script}");
        assert!(
            !script.contains("          "),
            "unexpected deep indent:\n{script}"
        );

        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let run_hook = || {
            Command::new("bash")
                .arg(&hook)
                .current_dir(&dir)
                .env("PATH", &path_env)
                .output()
                .unwrap()
        };
        let git_local = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };

        // 1. Normal non-lockfile commit must exit 0 under `set -euo pipefail` with no warning.
        fs::write(dir.join("src.rs"), "fn main() {}\n").unwrap();
        git_local(&["add", "src.rs"]);
        let out_normal = run_hook();
        assert!(out_normal.status.success(), "{out_normal:?}");
        let err_normal = String::from_utf8_lossy(&out_normal.stderr);
        assert!(
            !err_normal.contains("a lock file is staged"),
            "{err_normal}"
        );
        assert!(
            String::from_utf8_lossy(&out_normal.stdout).contains("host:host-value"),
            "{out_normal:?}"
        );

        // 2. Lockfile deletion must NOT emit a warning.
        fs::write(dir.join("uv.lock"), "version = 1\n").unwrap();
        git_local(&["add", "uv.lock"]);
        git_local(&["commit", "-q", "--no-verify", "-m", "add uv.lock"]);
        git_local(&["rm", "-q", "uv.lock"]);
        let out_del = run_hook();
        assert!(out_del.status.success(), "{out_del:?}");
        let err_del = String::from_utf8_lossy(&out_del.stderr);
        assert!(!err_del.contains("a lock file is staged"), "{err_del}");

        // 3. Staged lockfile additions/updates emit a clean warning without trailing whitespace.
        fs::write(dir.join("uv.lock"), "version = 2\n").unwrap();
        fs::write(dir.join("go.work.sum"), "example.com/a v1.0.0 h1:abc=\n").unwrap();
        git_local(&["add", "uv.lock", "go.work.sum"]);
        let out_add = run_hook();
        assert!(out_add.status.success(), "{out_add:?}");
        let err_add = String::from_utf8_lossy(&out_add.stderr);
        assert!(
            err_add.contains("a lock file is staged (go.work.sum uv.lock)."),
            "{err_add}"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies external core.hooksPath rejection on both normal and bare repositories"
    )]
    fn hooks_path_outside_repo_is_rejected_on_normal_and_bare_repos() {
        let dir = scratch_repo("external");
        let outside = std::env::temp_dir().join(format!(
            "gitgo-hooks-outside-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&outside).unwrap();

        // Absolute external path on normal repo must be rejected without --hooks-path-ok.
        git_ok(
            &dir,
            &["config", "core.hooksPath", outside.to_str().unwrap()],
        );
        let err = install(&dir, false, false, false).unwrap_err().to_string();
        assert!(
            err.contains("outside this repository's git directory")
                && err.contains("--hooks-path-ok"),
            "expected external hooksPath refusal, got: {err}"
        );
        assert!(!outside.join("pre-commit").exists());
        assert!(uninstall(&dir, false).is_err());

        // Relative traversal outside normal repo must also be rejected.
        git_ok(&dir, &["config", "core.hooksPath", "../escaped-hooks"]);
        let err_rel = install(&dir, false, false, false).unwrap_err().to_string();
        assert!(
            err_rel.contains("outside this repository's git directory"),
            "expected relative external refusal, got: {err_rel}"
        );

        // Explicit --hooks-path-ok still allows installing to the configured path.
        git_ok(
            &dir,
            &["config", "core.hooksPath", outside.to_str().unwrap()],
        );
        assert_eq!(
            install(&dir, false, false, true).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(outside.join("pre-commit").exists());
        assert_eq!(uninstall(&dir, true).unwrap(), ExitCode::SUCCESS);
        assert!(!outside.join("pre-commit").exists());

        // Bare repo with external core.hooksPath must ALSO be rejected unless --hooks-path-ok.
        let bare = std::env::temp_dir().join(format!(
            "gitgo-hooks-bare-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&bare).unwrap();
        let init_bare = Command::new("git")
            .args(["init", "--bare", "-q", bare.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(init_bare.status.success(), "{init_bare:?}");
        let cfg_bare = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["config", "core.hooksPath", outside.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(cfg_bare.status.success(), "{cfg_bare:?}");

        let bare_err = install(&bare, false, false, false).unwrap_err().to_string();
        assert!(
            bare_err.contains("outside this repository's git directory")
                && bare_err.contains("--hooks-path-ok"),
            "bare repo external hooksPath must be refused: {bare_err}"
        );
        assert!(!outside.join("pre-commit").exists());
        assert!(uninstall(&bare, false).is_err());

        // Bare repo with core.hooksPath inside the bare git dir itself is allowed.
        let cfg_inner = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["config", "core.hooksPath", "custom-hooks"])
            .output()
            .unwrap();
        assert!(cfg_inner.status.success(), "{cfg_inner:?}");
        assert_eq!(
            install(&bare, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(bare.join("custom-hooks/pre-commit").exists());
        assert_eq!(uninstall(&bare, false).unwrap(), ExitCode::SUCCESS);

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
        fs::remove_dir_all(&bare).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_symlink_hook_and_sets_executable_atomically() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_repo("symlink-hook");
        let target = dir.join("victim.txt");
        fs::write(&target, "untouched\n").unwrap();
        let hook = dir.join(".git/hooks/pre-commit");
        std::os::unix::fs::symlink(&target, &hook).unwrap();

        let err = install(&dir, false, true, false).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched\n");

        fs::remove_file(&hook).unwrap();
        assert_eq!(
            install(&dir, false, false, false).unwrap(),
            ExitCode::SUCCESS
        );
        let mode = fs::symlink_metadata(&hook).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hooks_refuses_intermediate_symlink_and_trailing_slash_symlink() {
        let dir = scratch_repo("symlink-dir");
        let outside = std::env::temp_dir().join(format!(
            "gitgo-hooks-sym-outside-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&outside).unwrap();

        let link = dir.join(".git/link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        // 1. Intermediate symlink: `.git/link/sub` where `.git/link -> outside`.
        git_ok(&dir, &["config", "core.hooksPath", ".git/link/sub"]);
        assert!(install(&dir, false, false, false).is_err());
        let err_ok = install(&dir, false, false, true).unwrap_err().to_string();
        assert!(err_ok.contains("symlink"), "{err_ok}");
        assert!(uninstall(&dir, false).is_err());
        assert!(uninstall(&dir, true).is_err());
        assert!(status(&dir).is_err());
        assert!(!outside.join("sub").exists());

        // Dangling intermediate symlink inside `.git` must also be refused without `--hooks-path-ok`.
        let dangling = dir.join(".git/dangling");
        std::os::unix::fs::symlink(outside.join("missing"), &dangling).unwrap();
        git_ok(&dir, &["config", "core.hooksPath", ".git/dangling/sub"]);
        let err_dang = install(&dir, false, false, false).unwrap_err().to_string();
        assert!(err_dang.contains("symlink"), "{err_dang}");

        // 2. Trailing-slash symlink: `core.hooksPath = .git/link/`.
        git_ok(&dir, &["config", "core.hooksPath", ".git/link/"]);
        assert!(install(&dir, false, false, false).is_err());
        let err_slash = install(&dir, false, false, true).unwrap_err().to_string();
        assert!(err_slash.contains("symlink"), "{err_slash}");
        assert!(uninstall(&dir, true).is_err());
        let err_status = status(&dir).unwrap_err().to_string();
        assert!(err_status.contains("symlink"), "{err_status}");
        assert!(!outside.join("pre-commit").exists());

        // Direct `ensure_not_symlink_dir` call with trailing slash also refuses.
        let slash_path = PathBuf::from(format!("{}/", link.display()));
        assert!(ensure_not_symlink_dir(&slash_path).is_err());

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }
}
