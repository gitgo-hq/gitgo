//! `gitgo hooks`: install, inspect, or remove a local git pre-commit hook that
//! runs `gitgo check --staged --security --deps --offline` before every commit.
//!
//! Existing pre-commit hooks are preserved: GitGo inserts a clearly delimited
//! block (`# >>> gitgo pre-commit` … `# <<< gitgo pre-commit`) right after the
//! shebang and any leading `set` or comment lines, so it runs before the
//! hook's own commands (which may `exec` or `exit`), and uninstalling restores
//! the original hook. `--force` saves the hook it replaces next to it, and
//! uninstall puts it back.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Subcommand};

use crate::{CliError, write_stdout};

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
        /// system git config (every repository uses it) or points inside the
        /// working tree (the hook could be committed).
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
        /// system git config or points inside the working tree.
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

fn resolve_repo_path<'a>(repo: Option<&'a PathBuf>, path: Option<&'a PathBuf>) -> &'a Path {
    repo.or(path)
        .map_or_else(|| Path::new("."), PathBuf::as_path)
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
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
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

fn hooks_dir(repo_path: &Path) -> Result<PathBuf, CliError> {
    let root = repo_path.canonicalize().map_err(|source| CliError::Root {
        path: repo_path.display().to_string(),
        source,
    })?;
    let out = git_in(&root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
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
    Ok(if dir.is_absolute() {
        dir
    } else {
        root.join(dir)
    })
}

/// The hooks directory to change, refused when `core.hooksPath` sends it
/// somewhere a change reaches beyond this repository's own git directory:
/// set in global or system config (every repository runs those hooks), or
/// inside the working tree (the hook file could be committed and shared).
/// `hooks_path_ok` overrides both.
fn hooks_dir_to_change(repo_path: &Path, hooks_path_ok: bool) -> Result<PathBuf, CliError> {
    let dir = hooks_dir(repo_path)?;
    if hooks_path_ok {
        return Ok(dir);
    }
    let root = repo_path.canonicalize().map_err(|source| CliError::Root {
        path: repo_path.display().to_string(),
        source,
    })?;
    let out = git_in(&root)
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
            let plain = git_in(&root)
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
    let bare = git_in(&root)
        .args(["rev-parse", "--is-bare-repository"])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    if bare.status.success() && String::from_utf8_lossy(&bare.stdout).trim() == "true" {
        // A bare repository has no working tree to commit a hook from.
        return Ok(dir);
    }
    let places = git_in(&root)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ])
        .output()
        .map_err(|e| CliError::Git(format!("failed to run git rev-parse: {e}")))?;
    let text = String::from_utf8_lossy(&places.stdout).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    // Git before 2.31 echoes `--path-format=absolute` back instead of
    // reading it: only two absolute paths are an answer.
    let [top, common] = lines[..] else {
        return Err(unknown_hooks_path(&dir, &places.stderr));
    };
    if !places.status.success() || !Path::new(top).is_absolute() || !Path::new(common).is_absolute()
    {
        return Err(unknown_hooks_path(&dir, &places.stderr));
    }
    let hooks = normalize_path(&dir);
    if hooks.starts_with(normalize_path(Path::new(top)))
        && !hooks.starts_with(normalize_path(Path::new(common)))
    {
        return Err(CliError::Git(format!(
            "core.hooksPath points to `{value}`, inside the working tree, so the hook file could be committed and run for everyone who clones it; rerun with --hooks-path-ok to change it anyway"
        )));
    }
    Ok(dir)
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

fn render_block(include_deps: bool) -> String {
    // By default `--deps --offline` runs instant local lockfile checks on staged
    // changes with zero network calls; `--deps` enables online OSV lookup.
    let flags = if include_deps {
        "--staged --security --deps"
    } else {
        "--staged --security --deps --offline"
    };
    format!(
        "{BLOCK_START}\n\
         __gitgo_prev_rc=$?\n\
         if [ \"$__gitgo_prev_rc\" -ne 0 ]; then\n\
           exit \"$__gitgo_prev_rc\"\n\
         fi\n\
         if command -v gitgo >/dev/null 2>&1; then\n\
           gitgo check {flags} . || exit $?\n\
         else\n\
           echo \"gitgo pre-commit: gitgo not found on PATH; skipping check\" >&2\n\
         fi\n\
         {BLOCK_END}\n"
    )
}

fn ensure_not_symlink_dir(dir: &Path) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(CliError::Git(format!(
            "refusing to use hooks directory `{}` (symlink or non-directory)",
            dir.display()
        )));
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

/// Saves the hook `--force` replaces as [`BACKUP_NAME`], unless it holds
/// nothing but a gitgo block. Never overwrites an earlier backup.
fn back_up_replaced_hook(dir: &Path, hook_path: &Path) -> Result<Option<PathBuf>, CliError> {
    if let Ok(text) = fs::read_to_string(hook_path)
        && let Ok((rest, _)) = strip_managed_block(&text)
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
    fs::copy(hook_path, &backup)
        .map_err(|e| CliError::Git(format!("cannot save {}: {e}", backup.display())))?;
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
        let existing = fs::read_to_string(&hook_path)
            .map_err(|e| CliError::Git(format!("cannot read {}: {e}", hook_path.display())))?;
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

    fs::write(&hook_path, next_content)
        .map_err(|e| CliError::Git(format!("cannot write {}: {e}", hook_path.display())))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = fs::metadata(&hook_path)
            .map_err(|e| CliError::Git(format!("cannot stat {}: {e}", hook_path.display())))?
            .permissions();
        let mode = perms.mode();
        perms.set_mode(mode | ((mode & 0o444) >> 2));
        fs::set_permissions(&hook_path, perms)
            .map_err(|e| CliError::Git(format!("cannot chmod {}: {e}", hook_path.display())))?;
    }

    write_stdout(&format!(
        "installed gitgo pre-commit hook at {}\n",
        hook_path.display()
    ))?;
    Ok(ExitCode::SUCCESS)
}

fn uninstall(repo_path: &Path, hooks_path_ok: bool) -> Result<ExitCode, CliError> {
    let dir = hooks_dir_to_change(repo_path, hooks_path_ok)?;
    ensure_not_symlink_dir(&dir)?;
    let hook_path = dir.join("pre-commit");
    if !ensure_regular_or_missing(&hook_path)? {
        write_stdout("no pre-commit hook installed\n")?;
        return Ok(ExitCode::SUCCESS);
    }
    let existing = fs::read_to_string(&hook_path)
        .map_err(|e| CliError::Git(format!("cannot read {}: {e}", hook_path.display())))?;
    let (cleaned, had_block) = strip_managed_block(&existing)?;
    if !had_block {
        write_stdout(&format!(
            "{} does not contain a gitgo hook block; left untouched\n",
            hook_path.display()
        ))?;
        return Ok(ExitCode::SUCCESS);
    }
    if has_own_commands(&cleaned) {
        fs::write(&hook_path, cleaned)
            .map_err(|e| CliError::Git(format!("cannot update {}: {e}", hook_path.display())))?;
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
            return Ok(ExitCode::SUCCESS);
        }
        fs::remove_file(&hook_path)
            .map_err(|e| CliError::Git(format!("cannot remove {}: {e}", hook_path.display())))?;
        write_stdout(&format!(
            "removed gitgo pre-commit hook at {}\n",
            hook_path.display()
        ))?;
    }
    Ok(ExitCode::SUCCESS)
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
        return Ok(ExitCode::from(1));
    }
    let content = fs::read_to_string(&hook_path)
        .map_err(|e| CliError::Git(format!("cannot read {}: {e}", hook_path.display())))?;
    let (_, has_block) = strip_managed_block(&content)?;
    if !has_block {
        write_stdout(&format!(
            "custom pre-commit hook present at {}, without gitgo block\n",
            hook_path.display()
        ))?;
        return Ok(ExitCode::from(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&hook_path)
            .map_err(|e| CliError::Git(format!("cannot stat {}: {e}", hook_path.display())))?
            .permissions()
            .mode();
        if mode & 0o111 == 0 {
            write_stdout(&format!(
                "gitgo block present at {}, but hook is not executable (run `gitgo hooks install`)\n",
                hook_path.display()
            ))?;
            return Ok(ExitCode::from(1));
        }
    }
    write_stdout(&format!("installed at {}\n", hook_path.display()))?;
    Ok(ExitCode::SUCCESS)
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
}
