//! `gitgo doctor` and `gitgo init`: read-only local health diagnostics and
//! idempotent repository setup for developers and coding agents.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::Args;
use gitgo_merge::map;
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};
use gitgo_merge::{Policy, Repo};
use serde::Serialize;

use crate::cli_common::{
    Style, exit_gate, exit_ok, plural, resolve_repo_path, write_json, write_stdout,
};
use crate::{CliError, Format};

#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    /// Repository directory to inspect (equivalent to passing positional PATH).
    #[arg(long, value_name = "PATH")]
    pub(crate) repo: Option<PathBuf>,
    /// Repository directory to inspect (defaults to `.` when `--repo` is not passed).
    #[arg(value_name = "PATH", conflicts_with = "repo")]
    pub(crate) path: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub(crate) format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Repository directory to initialize (equivalent to passing positional PATH).
    #[arg(long, value_name = "PATH")]
    pub(crate) repo: Option<PathBuf>,
    /// Repository directory to initialize (defaults to `.` when `--repo` is not passed).
    #[arg(value_name = "PATH", conflicts_with = "repo")]
    pub(crate) path: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub(crate) format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    pub(crate) json: bool,
    /// Show what `gitgo init` would do without creating files or snapshots.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentStatus {
    pub(crate) agent: &'static str,
    pub(crate) config_path: String,
    pub(crate) detected: bool,
    pub(crate) gitgo_mcp_registered: bool,
    pub(crate) register_command: &'static str,
}

#[derive(Debug, Serialize)]
struct HookStatus {
    path: String,
    configured: bool,
    hardcoded_repo: Option<String>,
}

#[derive(Debug, Serialize)]
struct RepoDoctor {
    root: String,
    branch: Option<String>,
    gitgo_dir: bool,
    total_worktrees: usize,
    dirty_worktrees: usize,
    dirty_overlaps: usize,
    detached_worktrees: usize,
    detached_unmerged_worktrees: usize,
    detached_orphaned_worktrees: usize,
    dirty_zero_ahead_branches: usize,
    prunable_worktrees: usize,
    uninspected_worktrees: usize,
    unsnapshotted_dirty_worktrees: usize,
    snapshots: usize,
    stale_scratch_files: usize,
}

#[derive(Debug, Serialize)]
struct CloudAuthStatus {
    configured: bool,
    /// Agent MCP configs holding their own key (masked). Never used for auth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_sources: Vec<crate::auth::AgentKeySource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    gitgo_version: &'static str,
    gitgo_binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcp_binary_version: Option<String>,
    git_version: Option<String>,
    git_ok: bool,
    cloud_auth: CloudAuthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<RepoDoctor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_commit_hook: Option<crate::hooks::PreCommitHookDoctor>,
    agents: Vec<AgentStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claude_snapshot_hook: Option<HookStatus>,
    warnings: Vec<String>,
    next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "JSON report mirrors distinct init step outcomes"
)]
struct InitReport {
    repo: String,
    dry_run: bool,
    created_gitgo_dir: bool,
    created_config: bool,
    snapshot_taken: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_error: Option<String>,
    agents_needing_mcp: Vec<AgentStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    detected_ecosystems: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    detected_vendors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    detected_check_commands: Vec<String>,
    next_steps: Vec<String>,
}

const GITGO_README: &str = "\
# .gitgo

Repository-local configuration directory for GitGo.

Useful commands:
- `gitgo check`                  Run unified security, secret, dependency, and external API checks.
- `gitgo bump --base REF`        Find breaking vendor SDK and API version changes since REF.
- `gitgo hooks install`          Install the local git pre-commit hook (offline, fast).
- `gitgo doctor`                 Check git, snapshots, and agent MCP registration.
- `gitgo merge status`           See branch status, overlaps, and dirty worktrees (alias: `merge map`).
- `gitgo merge train`            Merge ready branches into the target, bisect failures, and never drop work.
- `gitgo merge snapshot`         Save uncommitted work without changing HEAD or index.
- `gitgo merge snapshot --list`  List saved snapshots and recovery commands.
- `gitgo merge ship --only BRANCH@SHA --check CMD`
                                 Fetch, verify pins, run checks, merge, and push safely.

Register GitGo with your coding agent over MCP:
  claude mcp add --scope user gitgo -- gitgo mcp
";

pub(crate) fn doctor(args: &DoctorArgs) -> Result<ExitCode, CliError> {
    let repo_path = resolve_repo_path(args.repo.as_ref(), args.path.as_ref());
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let report = collect_doctor(repo_path, home.as_deref());
    let format = if args.json { Format::Json } else { args.format };
    match format {
        Format::Json => write_json(&report)?,
        Format::Text => write_stdout(&render_doctor(&report))?,
    }
    Ok(exit_gate(!report.git_ok))
}

#[allow(
    clippy::too_many_lines,
    reason = "initializes .gitgo/ directory, config.toml, snapshot, and MCP onboarding steps"
)]
pub(crate) fn init(args: &InitArgs) -> Result<ExitCode, CliError> {
    // `GITGO_TRACE_TIMING=1` prints per-phase timings to stderr (stdout and
    // the JSON report are unchanged).
    let trace = std::env::var_os("GITGO_TRACE_TIMING").is_some();
    let mut phase_start = Instant::now();
    let mut phase = |name: &str| {
        if trace {
            eprintln!(
                "gitgo timing: {name} {} ms",
                phase_start.elapsed().as_millis()
            );
        }
        phase_start = Instant::now();
    };
    let repo_path = resolve_repo_path(args.repo.as_ref(), args.path.as_ref());
    if !repo_path.is_dir() {
        return Err(CliError::Git(format!(
            "{}: no such directory (pass a PATH or --repo inside a git repository)",
            repo_path.display()
        )));
    }
    let repo = Repo::open(repo_path).map_err(|e| match e {
        gitgo_merge::Error::Git(m) if m.contains("not a git repository") => CliError::Git(format!(
            "{} is not inside a git repository (pass a PATH or --repo inside one)",
            repo_path.display()
        )),
        other => CliError::Git(other.to_string()),
    })?;
    if repo.is_bare() {
        return Err(CliError::Git(
            "cannot initialize a bare repository: run `gitgo init` inside a working tree".into(),
        ));
    }
    let gitgo_dir = repo.dir().join(".gitgo");
    let readme = gitgo_dir.join("README.md");
    let created_gitgo_dir = match std::fs::symlink_metadata(&gitgo_dir) {
        Ok(meta) if meta.file_type().is_dir() => false,
        Ok(_) => {
            return Err(CliError::Git(format!(
                "cannot initialize `.gitgo/`: a file or symlink already exists at {}",
                gitgo_dir.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(source) => {
            return Err(CliError::Read {
                path: gitgo_dir.display().to_string(),
                source,
            });
        }
    };
    if created_gitgo_dir && !args.dry_run {
        std::fs::create_dir_all(&gitgo_dir).map_err(|source| CliError::Read {
            path: gitgo_dir.display().to_string(),
            source,
        })?;
        std::fs::write(&readme, GITGO_README).map_err(|source| CliError::Read {
            path: readme.display().to_string(),
            source,
        })?;
    }
    let config_path = gitgo_dir.join("config.toml");
    let config_missing = match std::fs::symlink_metadata(&config_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::Git(format!(
                "refusing to write through symlink at {}",
                config_path.display()
            )));
        }
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(source) => {
            return Err(CliError::Read {
                path: config_path.display().to_string(),
                source,
            });
        }
    };
    let mut detected_ecosystems: Vec<String> = Vec::new();
    let mut detected_vendors: Vec<String> = Vec::new();
    let mut detected_check_commands: Vec<String> = Vec::new();
    if config_missing || args.dry_run {
        let inv =
            gitgo_inventory::scan_directory(repo.dir(), gitgo_inventory::ScanLimits::default());
        phase("scan");
        let head_branch = repo
            .run(&["symbolic-ref", "--quiet", "--short", "HEAD"])
            .ok()
            .filter(gitgo_merge::git::Output::success)
            .map(|o| o.text());
        let target = doctor_target_branch(&repo, None, head_branch.as_deref())
            .unwrap_or_else(|| "main".to_owned());
        let rendered =
            gitgo_inventory::RepoConfig::render_from_inventory_at(repo.dir(), &inv, &target);
        if let Ok(parsed) = gitgo_inventory::RepoConfig::parse_bytes(rendered.as_bytes()) {
            detected_ecosystems = parsed.deps.ecosystems;
            detected_vendors = parsed.apis.vendors;
            detected_check_commands = parsed.merge.check_commands;
        }
        if !args.dry_run && config_missing {
            let _ = std::fs::create_dir_all(&gitgo_dir);
            std::fs::write(&config_path, rendered).map_err(|source| CliError::Read {
                path: config_path.display().to_string(),
                source,
            })?;
        }
    }
    phase("config");

    let (snapshot_taken, snapshot_ref, snapshot_error) = if args.dry_run {
        (false, snapshot::current_ref(&repo).ok(), None)
    } else {
        match snapshot::take(&repo, &SnapshotOptions::default()) {
            Ok(Snapshot::Saved { refname, .. }) => (true, Some(refname), None),
            Ok(Snapshot::Unchanged { refname, .. }) => (false, Some(refname), None),
            Err(err) => (false, None, Some(err.to_string())),
        }
    };
    phase("snapshot");

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let agents = detect_agents(home.as_deref(), Some(repo.dir()));
    let agents_needing_mcp: Vec<AgentStatus> = agents
        .into_iter()
        .filter(|a| a.detected && !a.gitgo_mcp_registered)
        .collect();

    let mut next_steps = Vec::new();
    if let Ok(health) = map::worktree_health(&repo, &Policy::default()) {
        let dirty_linked = health
            .worktrees
            .iter()
            .filter(|w| !w.is_current && w.total_dirty_files > 0)
            .count();
        if dirty_linked > 0 {
            next_steps.push(format!(
                "Run `gitgo merge snapshot --all-worktrees` to back up {}.",
                plural(
                    dirty_linked,
                    "dirty linked worktree",
                    "dirty linked worktrees"
                )
            ));
        }
    }
    for a in &agents_needing_mcp {
        next_steps.push(format!("{}: {}", a.agent, a.register_command));
    }
    if next_steps.is_empty() {
        next_steps.push("Run `gitgo doctor` anytime to verify local health.".into());
    }

    let report = InitReport {
        repo: repo.dir().display().to_string(),
        dry_run: args.dry_run,
        created_gitgo_dir,
        created_config: config_missing,
        snapshot_taken,
        snapshot_ref,
        snapshot_error,
        agents_needing_mcp,
        detected_ecosystems,
        detected_vendors,
        detected_check_commands,
        next_steps,
    };

    let format = if args.json { Format::Json } else { args.format };
    match format {
        Format::Json => write_json(&report)?,
        Format::Text => write_stdout(&render_init(&report))?,
    }
    Ok(exit_ok())
}

/// Outcome of probing a standalone `gitgo-mcp` binary on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum McpBinaryCheck {
    /// No `gitgo-mcp` binary found on `PATH`.
    NotFound,
    /// `gitgo-mcp --version` succeeded and reported a sanitized version string.
    Version(String),
    /// `gitgo-mcp` exists on `PATH` but failed `--version`, printed no version, or timed out.
    Unresponsive(String),
}

fn collect_doctor(repo_path: &Path, home: Option<&Path>) -> DoctorReport {
    collect_doctor_with(
        repo_path,
        home,
        gitgo_mcp::placeholder_key_note(),
        check_mcp_binary_version(),
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "single diagnostic pass over local tools, repository state, hooks, and agents"
)]
fn collect_doctor_with(
    repo_path: &Path,
    home: Option<&Path>,
    placeholder_note: Option<String>,
    mcp_check: McpBinaryCheck,
) -> DoctorReport {
    let gitgo_binary = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());
    let (git_version, git_ok) = check_git_version();
    let mut warnings = Vec::new();
    let mut next_steps = Vec::new();

    if !git_ok {
        warnings.push("git 2.42 or newer is required for `gitgo merge`.".into());
    }
    let mcp_binary_version = match mcp_check {
        McpBinaryCheck::NotFound => None,
        McpBinaryCheck::Version(raw_ver) => {
            let clean_ver = crate::render::clean(&raw_ver).into_owned();
            if clean_ver != env!("CARGO_PKG_VERSION") {
                warnings.push(format!(
                    "`gitgo-mcp` binary on PATH is version {clean_ver} (expected {}); update `gitgo-mcp` or register `gitgo mcp` instead.",
                    env!("CARGO_PKG_VERSION")
                ));
            }
            Some(clean_ver)
        }
        McpBinaryCheck::Unresponsive(reason) => {
            warnings.push(format!(
                "`gitgo-mcp` binary on PATH did not report a valid version ({}); update `gitgo-mcp` or register `gitgo mcp` instead.",
                crate::render::clean(&reason)
            ));
            None
        }
    };

    let mut repo_root = None;
    let repo_info = match Repo::open(repo_path) {
        Ok(repo) => {
            repo_root = Some(repo.dir().to_path_buf());
            let branch = repo
                .run(&["symbolic-ref", "--quiet", "--short", "HEAD"])
                .ok()
                .filter(gitgo_merge::git::Output::success)
                .map(|o| o.text());
            let snapshot_list = snapshot::list(&repo).unwrap_or_default();
            let snapshots = snapshot_list.len();
            let snapshot_refs: std::collections::HashSet<String> = snapshot_list
                .into_iter()
                .map(|(refname, _, _)| refname)
                .collect();
            let stale_scratch_files = count_stale_scratch(&repo.common_dir().join("gitgo-merge"));
            let repo_cfg = match gitgo_inventory::RepoConfig::load(repo.dir()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    warnings.push(format!(
                        "invalid `.gitgo/config.toml`: {}",
                        gitgo_merge::one_line(&err)
                    ));
                    None
                }
            };
            if let Some(cfg) = &repo_cfg {
                for cmd in &cfg.merge.check_commands {
                    if let Some(problem) = check_command_problem(repo.dir(), cmd) {
                        warnings.push(format!(
                            "configured check `{}` in `.gitgo/config.toml` will fail: {problem}",
                            gitgo_merge::one_line(cmd)
                        ));
                    }
                }
            }
            let configured_target = repo_cfg.as_ref().map(|c| c.merge.target.as_str());
            if let Some(cfg_target) = configured_target
                && repo.branches().is_ok_and(|bs| {
                    !(bs.iter().any(|b| b.name == cfg_target)
                        || (bs.is_empty() && branch.as_deref() == Some(cfg_target)))
                })
            {
                warnings.push(format!(
                    "configured `merge.target = \"{}\"` in `.gitgo/config.toml` does not match any local branch",
                    gitgo_merge::one_line(cfg_target)
                ));
            }
            let target = doctor_target_branch(&repo, configured_target, branch.as_deref())
                .unwrap_or_else(|| "main".to_owned());
            let mut policy = Policy {
                target,
                ..Policy::default()
            };
            if let Some(cfg) = repo_cfg {
                policy.exclude_prefixes = cfg.merge.exclude_prefixes;
            }
            let gitgo_dir = repo.dir().join(".gitgo").is_dir();

            let (
                total_worktrees,
                dirty_worktrees,
                dirty_overlaps,
                detached_worktrees,
                detached_unmerged_worktrees,
                detached_orphaned_worktrees,
                dirty_zero_ahead_branches,
                prunable_worktrees,
                uninspected_worktrees,
                unsnapshotted_dirty_worktrees,
            ) = match map::worktree_health_summary(&repo, &policy) {
                Ok(health) => {
                    let total = health.worktrees.len();
                    let dirty_n = health.dirty_worktrees.len();
                    let overlaps_n = health.dirty_overlaps.len();
                    let detached_n = health.worktrees.iter().filter(|w| w.detached).count();
                    let detached_orphaned: Vec<&map::WorktreeStatus> = health
                        .worktrees
                        .iter()
                        .filter(|w| w.detached && w.orphaned_commits > 0)
                        .collect();
                    let detached_ahead_on_branch: Vec<&map::WorktreeStatus> = health
                        .worktrees
                        .iter()
                        .filter(|w| {
                            w.detached && w.orphaned_commits == 0 && w.ahead.is_some_and(|a| a > 0)
                        })
                        .collect();
                    let detached_orphaned_n = detached_orphaned.len();
                    let detached_unmerged_n = detached_orphaned_n + detached_ahead_on_branch.len();
                    let prunable_n = health.worktrees.iter().filter(|w| w.prunable).count();
                    let unsnapshotted_n = health
                        .dirty_worktrees
                        .iter()
                        .filter(|w| {
                            let expected =
                                snapshot::expected_refs_for_worktree(w.branch.as_deref(), &w.path);
                            !expected.iter().any(|r| snapshot_refs.contains(r))
                        })
                        .count();

                    if detached_orphaned_n > 0 {
                        let sample: Vec<String> = detached_orphaned
                            .iter()
                            .take(3)
                            .map(|w| gitgo_merge::one_line(&w.path).into_owned())
                            .collect();
                        let more = detached_orphaned_n.saturating_sub(sample.len());
                        let listed = if more > 0 {
                            format!("{}, and {more} more", sample.join(", "))
                        } else {
                            sample.join(", ")
                        };
                        warnings.push(format!(
                            "{} hold unmerged commits not on any branch ({listed}); create a branch or inspect via `gitgo merge status`.",
                            plural(
                                detached_orphaned_n,
                                "detached worktree",
                                "detached worktrees"
                            ),
                        ));
                    }
                    if !detached_ahead_on_branch.is_empty() {
                        let sample: Vec<String> = detached_ahead_on_branch
                            .iter()
                            .take(3)
                            .map(|w| gitgo_merge::one_line(&w.path).into_owned())
                            .collect();
                        let more = detached_ahead_on_branch.len().saturating_sub(sample.len());
                        let listed = if more > 0 {
                            format!("{}, and {more} more", sample.join(", "))
                        } else {
                            sample.join(", ")
                        };
                        let verb = if detached_ahead_on_branch.len() == 1 {
                            "is"
                        } else {
                            "are"
                        };
                        warnings.push(format!(
                            "{} {verb} ahead of `{}` (commits are on another branch: {listed}); inspect via `gitgo merge status`.",
                            plural(
                                detached_ahead_on_branch.len(),
                                "detached worktree",
                                "detached worktrees"
                            ),
                            gitgo_merge::one_line(&policy.target),
                        ));
                    }
                    if health.dirty_zero_ahead_branches > 0 {
                        warnings.push(format!(
                            "{} have uncommitted changes with 0 commits ahead of `{}`; commit or stash before merging.",
                            plural(
                                health.dirty_zero_ahead_branches,
                                "branch worktree",
                                "branch worktrees"
                            ),
                            gitgo_merge::one_line(&policy.target)
                        ));
                    }
                    if dirty_n > 0 {
                        warnings.push(format!(
                            "{} hold uncommitted changes; run `gitgo merge status` to inspect.",
                            plural(dirty_n, "worktree", "worktrees")
                        ));
                        next_steps.push(
                            "Run `gitgo merge status` to review dirty worktrees and overlaps."
                                .into(),
                        );
                        if unsnapshotted_n > 0 {
                            warnings.push(format!(
                                "{} have no saved snapshot under `refs/gitgo/snapshots/*`.",
                                plural(unsnapshotted_n, "dirty worktree", "dirty worktrees")
                            ));
                            next_steps.push(
                                "Run `gitgo merge snapshot --all-worktrees` to back up uncommitted work across worktrees."
                                    .into(),
                            );
                        }
                    }
                    if prunable_n > 0 {
                        warnings.push(format!(
                            "{} point to missing directories; run `git worktree prune`.",
                            plural(prunable_n, "prunable worktree", "prunable worktrees")
                        ));
                    }
                    if health.uninspected_worktrees > 0 || health.worktrees_truncated {
                        let reasons: Vec<String> = health
                            .worktrees
                            .iter()
                            .filter_map(|w| {
                                w.error.as_deref().map(|e| {
                                    format!(
                                        "{} ({})",
                                        gitgo_merge::one_line(&w.path),
                                        gitgo_merge::one_line(e)
                                    )
                                })
                            })
                            .take(3)
                            .collect();
                        warnings.push(format!(
                            "{} could not be safely inspected{}.",
                            plural(health.uninspected_worktrees, "worktree", "worktrees"),
                            if reasons.is_empty() {
                                String::new()
                            } else {
                                format!(": {}", reasons.join("; "))
                            }
                        ));
                    }
                    (
                        total,
                        dirty_n,
                        overlaps_n,
                        detached_n,
                        detached_unmerged_n,
                        detached_orphaned_n,
                        health.dirty_zero_ahead_branches,
                        prunable_n,
                        health.uninspected_worktrees,
                        unsnapshotted_n,
                    )
                }
                Err(err) => {
                    warnings.push(format!(
                        "could not inspect worktrees: {}",
                        gitgo_merge::one_line(&err.to_string())
                    ));
                    (0, 0, 0, 0, 0, 0, 0, 0, 1, 0)
                }
            };

            if stale_scratch_files > 0 {
                warnings.push(format!(
                    "{} in {}/gitgo-merge (next `gitgo merge snapshot` cleans them automatically).",
                    plural(
                        stale_scratch_files,
                        "stale snapshot scratch file",
                        "stale snapshot scratch files"
                    ),
                    gitgo_merge::one_line(&repo.common_dir().display().to_string())
                ));
            }
            if dirty_overlaps > 0 {
                warnings.push(format!(
                    "{} across worktrees/branches; run `gitgo merge status`.",
                    plural(
                        dirty_overlaps,
                        "uncommitted file overlap",
                        "uncommitted file overlaps"
                    )
                ));
            }
            Some(RepoDoctor {
                root: repo.dir().display().to_string(),
                branch,
                gitgo_dir,
                total_worktrees,
                dirty_worktrees,
                dirty_overlaps,
                detached_worktrees,
                detached_unmerged_worktrees,
                detached_orphaned_worktrees,
                dirty_zero_ahead_branches,
                prunable_worktrees,
                uninspected_worktrees,
                unsnapshotted_dirty_worktrees,
                snapshots,
                stale_scratch_files,
            })
        }
        Err(gitgo_merge::Error::Invalid(why)) => {
            warnings.push(format!(
                "repository blocked by gitgo merge safety check: {}",
                gitgo_merge::one_line(&why)
            ));
            None
        }
        Err(_) => None,
    };

    let pre_commit_hook = crate::hooks::inspect_pre_commit_hook(repo_path);
    if let Some(hook) = &pre_commit_hook {
        if let Some(warn) = &hook.hooks_path_warning {
            warnings.push(warn.clone());
        }
        if let Some(warn) = &hook.hook_warning {
            warnings.push(warn.clone());
        }
    }

    let agents = detect_agents(home, repo_root.as_deref());
    for a in &agents {
        if a.detected && !a.gitgo_mcp_registered {
            next_steps.push(format!(
                "Register GitGo MCP in {}: {}",
                a.agent, a.register_command
            ));
        }
    }

    if let Some(h) = home {
        collect_mcp_client_warnings(h, repo_root.as_deref(), &mut warnings);
    }

    let claude_snapshot_hook =
        home.and_then(|h| inspect_claude_hook(&h.join(".claude/settings.json")));
    if let Some(hook) = &claude_snapshot_hook
        && let Some(hardcoded) = &hook.hardcoded_repo
    {
        warnings.push(format!(
            "Claude Code Stop hook hardcodes `--repo {hardcoded}`; other repositories will not be snapshotted automatically."
        ));
    }

    if let Some(r) = &repo_info
        && !r.gitgo_dir
    {
        next_steps.push(
            "Run `gitgo init` in this repository to create `.gitgo/` and take an initial snapshot."
                .into(),
        );
    }

    let mut cloud_auth = collect_cloud_auth();
    if let Some(err) = &cloud_auth.error {
        warnings.push(format!(
            "GitGo Cloud credentials could not be loaded: {err}"
        ));
    }
    if let Some(h) = home {
        cloud_auth.agent_sources = crate::auth::scan_mcp_clients(h, Some(repo_path))
            .keys
            .iter()
            .map(crate::auth::McpClientKey::to_source)
            .collect();
    }
    if let Some(root) = repo_root.as_deref() {
        for (rel, masked) in crate::auth::repo_committed_mcp_keys(root) {
            warnings.push(format!(
                "`{rel}` in this repository holds a literal GitGo key ({masked}) that git would commit. Remove it and rotate the key; `gitgo` never reads it for auth."
            ));
        }
    }
    if let Some(note) = placeholder_note {
        warnings.push(note);
    }

    DoctorReport {
        gitgo_version: env!("CARGO_PKG_VERSION"),
        gitgo_binary,
        mcp_binary_version,
        git_version,
        git_ok,
        cloud_auth,
        repo: repo_info,
        pre_commit_hook,
        agents,
        claude_snapshot_hook,
        warnings,
        next_steps,
    }
}

fn saved_login_url_in_home(home: &Path) -> Option<String> {
    // Honour `XDG_CONFIG_HOME` only when `home` matches the active user's `HOME`
    // so scratch home directories in tests stay strictly isolated from host state.
    let path = if std::env::var_os("HOME")
        .map(PathBuf::from)
        .is_some_and(|env_home| env_home == home)
    {
        gitgo_mcp::credentials_path()
            .unwrap_or_else(|_| home.join(".config").join("gitgo").join("account.json"))
    } else {
        home.join(".config").join("gitgo").join("account.json")
    };
    crate::auth::saved_login_url(&path)
}

fn collect_mcp_client_warnings(home: &Path, repo_root: Option<&Path>, warnings: &mut Vec<String>) {
    let clients = crate::auth::scan_mcp_clients(home, repo_root);
    for key in &clients.keys {
        if let Some(bad_url) = &key.invalid_url {
            warnings.push(format!(
                "{} has an invalid GITGO_API_URL: {} (it will not be used until fixed).",
                key.source,
                crate::render::clean(bad_url)
            ));
        }
    }
    let saved_login = saved_login_url_in_home(home);
    for (source, url) in crate::auth::keyless_other_servers(clients.servers, saved_login.as_deref())
    {
        if gitgo_mcp::validate_api_url(&url).is_err() {
            warnings.push(format!(
                "{source} has an invalid GITGO_API_URL ({}) with no key.",
                crate::render::clean(&url)
            ));
        } else {
            warnings.push(format!(
                "{source} points gitgo mcp at {} with no key; add a key for that server or remove GITGO_API_URL there.",
                crate::render::clean(&url)
            ));
        }
    }
}

/// Bounded timeout for probing `gitgo-mcp --version` on `PATH`.
const MCP_VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum bytes read from `gitgo-mcp --version` stdout.
const MAX_MCP_VERSION_BYTES: u64 = 4096;

fn parse_mcp_version(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let ver = line
        .strip_prefix("gitgo-mcp")
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let clean = crate::render::clean(ver.trim_start_matches('v')).into_owned();
    (!clean.is_empty()).then_some(clean)
}

fn probe_mcp_binary(program: &OsStr, timeout: Duration) -> McpBinaryCheck {
    let mut child = match Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return McpBinaryCheck::NotFound,
        Err(e) => return McpBinaryCheck::Unresponsive(format!("could not execute ({e})")),
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return McpBinaryCheck::Unresponsive(format!("wait failed ({e})"));
            }
        }
    };

    let Some(status) = status else {
        return McpBinaryCheck::Unresponsive(format!(
            "timed out after {}s while running `--version`",
            timeout.as_secs().max(1)
        ));
    };

    if !status.success() {
        let detail = status.code().map_or_else(
            || "terminated by signal".to_owned(),
            |code| format!("exit status {code}"),
        );
        return McpBinaryCheck::Unresponsive(format!(
            "`--version` failed with {detail} (likely an older pre-`--version` binary)"
        ));
    }

    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(MAX_MCP_VERSION_BYTES).read_to_end(&mut buf);
    }
    let text = String::from_utf8_lossy(&buf);
    match parse_mcp_version(&text) {
        Some(ver) => McpBinaryCheck::Version(ver),
        None => McpBinaryCheck::Unresponsive(
            "`--version` printed no recognized version (likely an older or unexpected binary)"
                .to_owned(),
        ),
    }
}

fn check_mcp_binary_version() -> McpBinaryCheck {
    probe_mcp_binary(OsStr::new("gitgo-mcp"), MCP_VERSION_PROBE_TIMEOUT)
}

/// Maximum bytes read from `package.json` when validating `merge.check_commands`.
const MAX_PACKAGE_JSON_BYTES: u64 = 256 * 1024;

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::cli_common::open_nofollow_nonblock_flags());
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn is_posix_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_shell_builtin_or_wrapper(word: &str) -> bool {
    word.starts_with(['(', '{', '#', '$', '\'', '"', '`'])
        || matches!(
            word,
            "!" | ":"
                | "."
                | "["
                | "[["
                | "alias"
                | "ash"
                | "bash"
                | "builtin"
                | "case"
                | "cd"
                | "command"
                | "dash"
                | "declare"
                | "echo"
                | "env"
                | "eval"
                | "exec"
                | "exit"
                | "export"
                | "false"
                | "fish"
                | "for"
                | "if"
                | "ksh"
                | "local"
                | "nice"
                | "nohup"
                | "printf"
                | "read"
                | "return"
                | "set"
                | "sh"
                | "shopt"
                | "source"
                | "test"
                | "time"
                | "timeout"
                | "trap"
                | "true"
                | "typeset"
                | "ulimit"
                | "umask"
                | "unset"
                | "until"
                | "while"
                | "zsh"
        )
}

fn is_pnpm_builtin(sub: &str) -> bool {
    matches!(
        sub,
        "add"
            | "audit"
            | "bin"
            | "config"
            | "create"
            | "dedupe"
            | "deploy"
            | "dlx"
            | "doctor"
            | "env"
            | "fetch"
            | "help"
            | "i"
            | "init"
            | "install"
            | "licenses"
            | "link"
            | "list"
            | "ls"
            | "outdated"
            | "pack"
            | "patch"
            | "patch-commit"
            | "prune"
            | "publish"
            | "rebuild"
            | "remove"
            | "rm"
            | "root"
            | "self-update"
            | "server"
            | "setup"
            | "store"
            | "unlink"
            | "up"
            | "update"
            | "version"
            | "why"
    )
}

fn is_yarn_builtin(sub: &str) -> bool {
    matches!(
        sub,
        "add"
            | "audit"
            | "autoclean"
            | "bin"
            | "cache"
            | "check"
            | "config"
            | "constraints"
            | "create"
            | "dedupe"
            | "dlx"
            | "global"
            | "help"
            | "import"
            | "info"
            | "init"
            | "install"
            | "licenses"
            | "link"
            | "list"
            | "login"
            | "logout"
            | "node"
            | "npm"
            | "outdated"
            | "owner"
            | "pack"
            | "patch"
            | "patch-commit"
            | "plugin"
            | "policies"
            | "publish"
            | "rebuild"
            | "remove"
            | "set"
            | "stage"
            | "tag"
            | "team"
            | "unlink"
            | "unplug"
            | "up"
            | "upgrade"
            | "version"
            | "versions"
            | "why"
            | "workspace"
            | "workspaces"
    )
}

/// Validates a relative path under `root` without following symlinks or escaping `root`.
/// Returns the resolved directory path when `want_dir` is true, or file path when false.
fn safe_path_inside_root(root: &Path, rel: &str, want_dir: bool) -> Option<PathBuf> {
    use std::path::Component;
    if rel.is_empty() || rel.contains('\0') {
        return None;
    }
    #[cfg(not(windows))]
    if rel.contains('\\') {
        return None;
    }
    if Path::new(rel).is_absolute() {
        return None;
    }
    let root_meta = std::fs::symlink_metadata(root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return None;
    }
    let mut parts: Vec<&OsStr> = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => parts.push(p),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return want_dir.then(|| root.to_path_buf());
    }
    let mut cur = root.to_path_buf();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return None;
        }
        let is_last = idx + 1 == parts.len();
        if !is_last || want_dir {
            if !ft.is_dir() {
                return None;
            }
        } else if !ft.is_file() {
            return None;
        }
    }
    Some(cur)
}

enum PmParse<'a> {
    /// Could not determine safely (e.g. workspace filter, `--if-present`, or missing cwd).
    Skip,
    /// Parsed target root and up to two leading positional tokens.
    Parsed {
        pm_root: PathBuf,
        sub: Option<&'a str>,
        arg: Option<&'a str>,
    },
}

fn parse_pm_invocation<'a>(root: &Path, pm: &str, rest: &[&'a str]) -> PmParse<'a> {
    let mut pm_root = root.to_path_buf();
    let mut positionals: Vec<&'a str> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let tok = rest[i];
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if tok == "--" {
            if let Some(&after) = rest.get(i + 1)
                && !matches!(after, "&&" | "||" | ";" | "|")
            {
                positionals.push(after);
            }
            break;
        }
        if tok == "--if-present" {
            return PmParse::Skip;
        }
        // Workspace/filter/recursive flags target sub-packages rather than root package.json.
        if matches!(
            tok,
            "--filter" | "-F" | "--workspace" | "--workspaces" | "-w" | "-r" | "--recursive"
        ) || tok.starts_with("--filter=")
            || tok.starts_with("--workspace=")
        {
            return PmParse::Skip;
        }
        if matches!(pm, "npx" | "bunx")
            && (matches!(tok, "-p" | "--package") || tok.starts_with("--package="))
        {
            return PmParse::Skip;
        }
        // Directory-changing flags (`--cwd <dir>`, `-C <dir>`, `--dir <dir>`, `--prefix <dir>`).
        let dir_arg = if matches!(tok, "--cwd" | "-C" | "--dir" | "--prefix") {
            i += 1;
            rest.get(i).copied()
        } else {
            tok.strip_prefix("--cwd=")
                .or_else(|| tok.strip_prefix("--dir="))
                .or_else(|| tok.strip_prefix("--prefix="))
        };
        if let Some(dir) = dir_arg {
            let Some(resolved) = safe_path_inside_root(root, dir, true) else {
                return PmParse::Skip;
            };
            pm_root = resolved;
            i += 1;
            continue;
        }
        // Value-taking flags that do not change the package root.
        if matches!(
            tok,
            "--loglevel" | "--reporter" | "--registry" | "--userconfig" | "--cache" | "--config"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        positionals.push(tok);
        i += 1;
        if positionals.len() == 2 {
            // Keep scanning for `--if-present` / dir / workspace flags before stopping?
            // Once we have `<subcommand> <arg>` (e.g. `run <script>`), only bail on
            // trailing `--if-present` or workspace selectors.
            if rest[i..]
                .iter()
                .take_while(|&&t| !matches!(t, "&&" | "||" | ";" | "|"))
                .any(|&t| {
                    t == "--if-present"
                        || matches!(
                            t,
                            "--filter"
                                | "-F"
                                | "--workspace"
                                | "--workspaces"
                                | "-w"
                                | "-r"
                                | "--recursive"
                        )
                        || t.starts_with("--filter=")
                        || t.starts_with("--workspace=")
                })
            {
                return PmParse::Skip;
            }
            break;
        }
    }
    PmParse::Parsed {
        pm_root,
        sub: positionals.first().copied(),
        arg: positionals.get(1).copied(),
    }
}

/// Returns why a configured check command cannot run here, or `None` when it
/// looks runnable. A failing check blocks every `gitgo merge` branch, so this
/// is checked before a merge starts.
fn check_command_problem(root: &Path, cmd: &str) -> Option<String> {
    let path_env = std::env::var_os("PATH");
    check_command_problem_in(root, cmd, path_env.as_deref())
}

fn check_command_problem_in(root: &Path, cmd: &str, path_env: Option<&OsStr>) -> Option<String> {
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let mut idx = 0;
    while let Some(&word) = words.get(idx) {
        if !is_posix_env_assignment(word) {
            break;
        }
        let single_quotes = word.bytes().filter(|&b| b == b'\'').count();
        let double_quotes = word.bytes().filter(|&b| b == b'"').count();
        if single_quotes % 2 != 0 || double_quotes % 2 != 0 {
            return None;
        }
        idx += 1;
    }
    let first = *words.get(idx)?;
    if is_shell_builtin_or_wrapper(first) {
        return None;
    }
    match first {
        "npm" | "pnpm" | "yarn" | "bun" | "npx" | "bunx" => {
            check_pm_command_problem(root, first, &words[idx + 1..], path_env)
        }
        _ => (!binary_available_in(root, first, path_env))
            .then(|| format!("`{first}` is not on PATH")),
    }
}

fn check_pm_command_problem(
    root: &Path,
    pm: &str,
    rest: &[&str],
    path_env: Option<&OsStr>,
) -> Option<String> {
    if !binary_available_in(root, pm, path_env) {
        return Some(format!("`{pm}` is not on PATH"));
    }
    let PmParse::Parsed { pm_root, sub, arg } = parse_pm_invocation(root, pm, rest) else {
        return None;
    };
    let scripts = || -> Option<serde_json::Map<String, serde_json::Value>> {
        let text =
            read_regular_file_bounded(&pm_root.join("package.json"), MAX_PACKAGE_JSON_BYTES)?;
        let pkg: serde_json::Value = serde_json::from_str(&text).ok()?;
        pkg.get("scripts")?.as_object().cloned()
    };
    let has_script = |name: &str| {
        scripts().is_some_and(|m| m.get(name).is_some_and(serde_json::Value::is_string))
    };
    let has_bin = |bin: &str| {
        binary_available_in(&pm_root, bin, path_env)
            || (pm_root != root && binary_available_in(root, bin, path_env))
    };
    match pm {
        "npx" | "bunx" => {
            let bin = sub?;
            (!has_bin(bin)).then(|| format!("`{bin}` is not in node_modules/.bin or on PATH"))
        }
        "npm" => match sub? {
            "run" | "run-script" => {
                let name = arg?;
                (!has_script(name)).then(|| format!("package.json has no `{name}` script"))
            }
            "test" | "t" => {
                (!has_script("test")).then(|| "package.json has no `test` script".to_owned())
            }
            "exec" => {
                let bin = arg?;
                (!has_bin(bin)).then(|| format!("`{bin}` is not in node_modules/.bin or on PATH"))
            }
            _ => None,
        },
        "pnpm" => match sub? {
            "run" => {
                let name = arg?;
                (!has_script(name)).then(|| format!("package.json has no `{name}` script"))
            }
            "test" | "t" => {
                (!has_script("test")).then(|| "package.json has no `test` script".to_owned())
            }
            "exec" => {
                let bin = arg?;
                (!has_bin(bin)).then(|| format!("`{bin}` is not in node_modules/.bin or on PATH"))
            }
            s if is_pnpm_builtin(s) => None,
            name => (!(has_script(name) || has_bin(name))).then(|| {
                format!(
                    "package.json has no `{name}` script and `{name}` is not in node_modules/.bin or on PATH"
                )
            }),
        },
        "yarn" => match sub? {
            "run" => {
                let name = arg?;
                (!has_script(name)).then(|| format!("package.json has no `{name}` script"))
            }
            "test" => {
                (!has_script("test")).then(|| "package.json has no `test` script".to_owned())
            }
            "exec" => {
                let bin = arg?;
                (!has_bin(bin)).then(|| format!("`{bin}` is not in node_modules/.bin or on PATH"))
            }
            s if is_yarn_builtin(s) => None,
            name => (!(has_script(name) || has_bin(name))).then(|| {
                format!(
                    "`{name}` is not a package.json script or in node_modules/.bin or on PATH"
                )
            }),
        },
        "bun" => match sub? {
            "run" => {
                let name = arg?;
                (!(has_script(name) || safe_path_inside_root(&pm_root, name, false).is_some()))
                    .then(|| format!("package.json has no `{name}` script"))
            }
            "exec" => {
                let bin = arg?;
                (!has_bin(bin)).then(|| format!("`{bin}` is not in node_modules/.bin or on PATH"))
            }
            _ => None,
        },
        _ => None,
    }
}

/// True when `name` is a safe in-repo file (no `..`, no symlinks, no absolute
/// escape), a binary inside `root/node_modules/.bin`, or an executable on `PATH`.
fn binary_available_in(root: &Path, name: &str, path_env: Option<&OsStr>) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    if name.contains('/') || name.contains('\\') {
        return safe_path_inside_root(root, name, false).is_some();
    }
    if name == "." || name == ".." {
        return false;
    }
    if let Some(bin_dir) = safe_path_inside_root(root, "node_modules/.bin", true) {
        let cand = bin_dir.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&cand) {
            let ft = meta.file_type();
            if ft.is_file() {
                return true;
            }
            // Package managers create symlinks in `node_modules/.bin/*` pointing
            // into `node_modules/<pkg>/...`; allow them only if they stay inside `root`.
            if ft.is_symlink()
                && let (Ok(canon_root), Ok(canon_cand)) =
                    (std::fs::canonicalize(root), std::fs::canonicalize(&cand))
                && canon_cand.starts_with(&canon_root)
                && canon_cand.is_file()
            {
                return true;
            }
        }
    }
    path_env.is_some_and(|paths| {
        std::env::split_paths(paths)
            .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
    })
}

fn collect_cloud_auth() -> CloudAuthStatus {
    match gitgo_mcp::load_account_creds() {
        Ok(Some(creds)) => CloudAuthStatus {
            configured: true,
            agent_sources: Vec::new(),
            api_url: Some(creds.api_url),
            key_masked: Some(gitgo_mcp::mask_key(&creds.api_key)),
            source: Some(creds.source.as_str()),
            error: None,
        },
        Ok(None) => CloudAuthStatus {
            configured: false,
            agent_sources: Vec::new(),
            api_url: None,
            key_masked: None,
            source: None,
            error: None,
        },
        Err(err) => CloudAuthStatus {
            configured: false,
            agent_sources: Vec::new(),
            api_url: None,
            key_masked: None,
            source: None,
            error: Some(err),
        },
    }
}

/// Picks the repository's default target branch for `gitgo doctor` so
/// repositories using `master`, `trunk`, `develop`, or another branch still
/// report dirty worktrees and dirty overlaps instead of silently failing on
/// a missing `main` ref.
fn doctor_target_branch(
    repo: &Repo,
    configured: Option<&str>,
    current: Option<&str>,
) -> Option<String> {
    let branches = repo.branches().ok()?;
    if branches.is_empty() {
        return configured.or(current).map(str::to_owned);
    }
    if let Some(cfg) = configured
        && branches.iter().any(|b| b.name == cfg)
    {
        return Some(cfg.to_owned());
    }
    for candidate in ["main", "master", "trunk", "develop"] {
        if branches.iter().any(|b| b.name == candidate) {
            return Some(candidate.to_owned());
        }
    }
    if let Some(cur) = current
        && branches.iter().any(|b| b.name == cur)
    {
        return Some(cur.to_owned());
    }
    branches.into_iter().next().map(|b| b.name)
}

pub(crate) fn check_git_version() -> (Option<String>, bool) {
    let Ok(out) = Command::new("git").arg("--version").output() else {
        return (None, false);
    };
    if !out.status.success() {
        return (None, false);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let parsed = text.split_whitespace().find_map(|tok| {
        let mut parts = tok.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        Some((major, minor))
    });
    let ok = parsed.is_some_and(|(maj, min)| maj > 2 || (maj == 2 && min >= 42));
    (Some(text), ok)
}

fn count_stale_scratch(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = gitgo_merge::now();
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| {
            let name = e.file_name();
            let Some(rest) = name
                .to_str()
                .and_then(|s| s.strip_prefix("snapshot-index."))
            else {
                return false;
            };
            let mut parts = rest.split('.');
            let (Some(_pid), Some(ts_str)) = (parts.next(), parts.next()) else {
                return false;
            };
            ts_str
                .parse::<i64>()
                .is_ok_and(|ts| now.saturating_sub(ts) >= 3600)
        })
        .count()
}

/// The coding agents found under `home` and whether each registers GitGo
/// for every project or for the repository at `repo_root`.
pub(crate) fn detect_agents(home: Option<&Path>, repo_root: Option<&Path>) -> Vec<AgentStatus> {
    let Some(home) = home else {
        return Vec::new();
    };
    let specs: &[(&str, &str, bool, &str)] = &[
        (
            "Claude Code",
            ".claude.json",
            true,
            "claude mcp add --scope user gitgo -- gitgo mcp",
        ),
        (
            "Codex",
            ".codex/config.toml",
            false,
            "codex mcp add gitgo -- gitgo mcp",
        ),
        (
            "Cursor",
            ".cursor/mcp.json",
            true,
            "Add `\"gitgo\": {\"command\": \"gitgo\", \"args\": [\"mcp\"]}` to ~/.cursor/mcp.json",
        ),
        (
            "Windsurf",
            ".codeium/windsurf/mcp_config.json",
            true,
            "Add `\"gitgo\": {\"command\": \"gitgo\", \"args\": [\"mcp\"]}` to ~/.codeium/windsurf/mcp_config.json",
        ),
        (
            "Gemini CLI",
            ".gemini/settings.json",
            true,
            "Add `\"gitgo\": {\"command\": \"gitgo\", \"args\": [\"mcp\"]}` to ~/.gemini/settings.json",
        ),
        (
            "Antigravity",
            ".gemini/antigravity/mcp_config.json",
            true,
            "Add `\"gitgo\": {\"command\": \"gitgo\", \"args\": [\"mcp\"]}` to ~/.gemini/antigravity/mcp_config.json",
        ),
    ];

    specs
        .iter()
        .map(|&(agent, rel, is_json, register_command)| {
            let path = home.join(rel);
            let detected = path.is_file() || path.parent().is_some_and(|p| p != home && p.is_dir());
            // Claude Code also keeps servers per project, and in a
            // repository's `.mcp.json`.
            let project = repo_root.filter(|_| rel == ".claude.json");
            let gitgo_mcp_registered = (path.is_file() && has_gitgo_mcp(&path, is_json, project))
                || project.is_some_and(|root| has_gitgo_mcp(&root.join(".mcp.json"), true, None));
            AgentStatus {
                agent,
                config_path: path.display().to_string(),
                detected,
                gitgo_mcp_registered,
                register_command,
            }
        })
        .collect()
}

/// Checks whether a local agent config registers a `gitgo` MCP server without
/// ever printing or retaining any other config values or credentials. Only
/// the top-level `mcpServers` count, and with `project` Claude Code's
/// `projects.<project>.mcpServers` too: a server added for another project
/// does not reach this one.
fn has_gitgo_mcp(path: &Path, is_json: bool, project: Option<&Path>) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    if !is_json {
        // TOML check (e.g. `~/.codex/config.toml`: `[mcp_servers.gitgo]` or `[mcp_servers."gitgo"]`).
        return raw.lines().any(|line| {
            let t = line.trim();
            t == "[mcp_servers.gitgo]" || t == "[mcp_servers.\"gitgo\"]"
        });
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let registers = |v: &serde_json::Value| {
        v.get("mcpServers")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|m| m.contains_key("gitgo"))
    };
    if registers(&val) {
        return true;
    }
    let Some((root, projects)) = project.zip(val.get("projects")) else {
        return false;
    };
    // The path as git gives it and as the file system resolves it.
    let canonical = std::fs::canonicalize(root).ok();
    [Some(root), canonical.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(Path::to_str)
        .any(|key| projects.get(key).is_some_and(registers))
}

/// Inspects `~/.claude/settings.json` for a `gitgo merge snapshot` hook and
/// reports if it hardcodes `--repo <path>` to a single repository.
fn inspect_claude_hook(path: &Path) -> Option<HookStatus> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let mut commands = Vec::new();
    collect_hook_commands(&val, &mut commands);
    let snap_cmd = commands
        .into_iter()
        .find(|c| c.contains("gitgo") && c.contains("merge") && c.contains("snapshot"));
    let configured = snap_cmd.is_some();
    let hardcoded_repo = snap_cmd.as_deref().and_then(extract_hardcoded_repo);
    Some(HookStatus {
        path: path.display().to_string(),
        configured,
        hardcoded_repo,
    })
}

fn collect_hook_commands(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(cmd)) = map.get("command") {
                out.push(cmd.clone());
            }
            for v in map.values() {
                collect_hook_commands(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_hook_commands(v, out);
            }
        }
        _ => {}
    }
}

fn extract_hardcoded_repo(cmd: &str) -> Option<String> {
    let bytes = cmd.as_bytes();
    let needle = "--repo";
    let mut start = 0;
    while let Some(rel) = cmd[start..].find(needle) {
        let idx = start + rel;
        let after_idx = idx + needle.len();
        start = after_idx;
        let before_ok = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        let after_ok = bytes
            .get(after_idx)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'=');
        if !(before_ok && after_ok) {
            continue;
        }
        let rest = &cmd[after_idx..];
        let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        if rest.is_empty() || rest.starts_with('$') || rest == "." || rest.starts_with(".\"") {
            return None;
        }
        let extracted = if let Some(quoted) = rest.strip_prefix('\'') {
            quoted.split('\'').next().unwrap_or("")
        } else if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split('"').next().unwrap_or("")
        } else {
            rest.split_whitespace().next().unwrap_or("")
        };
        if extracted.is_empty() || extracted.starts_with('$') || extracted == "." {
            return None;
        }
        return Some(extracted.to_owned());
    }
    None
}

fn render_doctor_repo(s: &mut String, r: &DoctorReport, style: Style) {
    if let Some(repo) = &r.repo {
        let _ = writeln!(
            s,
            "\n{} {}",
            style.bold("Repository:"),
            crate::render::clean(&repo.root)
        );
        let _ = writeln!(
            s,
            "  branch:          {}",
            crate::render::clean(repo.branch.as_deref().unwrap_or("(detached)"))
        );
        let _ = writeln!(
            s,
            "  .gitgo/:         {}",
            if repo.gitgo_dir {
                style.green("present")
            } else {
                style.dim("not initialized")
            }
        );
        let _ = writeln!(s, "  worktrees:       {}", repo.total_worktrees);
        let _ = writeln!(s, "  dirty worktrees: {}", repo.dirty_worktrees);
        if repo.detached_worktrees > 0 {
            let ahead_on_branch = repo
                .detached_unmerged_worktrees
                .saturating_sub(repo.detached_orphaned_worktrees);
            let detail = match (repo.detached_orphaned_worktrees, ahead_on_branch) {
                (0, 0) => "0 with unmerged commits".to_owned(),
                (orphaned, 0) => format!("{orphaned} orphaned"),
                (0, on_branch) => format!("{on_branch} ahead on another branch"),
                (orphaned, on_branch) => {
                    format!("{orphaned} orphaned, {on_branch} ahead on another branch")
                }
            };
            let _ = writeln!(
                s,
                "  detached:        {} ({detail})",
                repo.detached_worktrees
            );
        }
        if repo.dirty_zero_ahead_branches > 0 {
            let _ = writeln!(s, "  dirty 0-ahead:   {}", repo.dirty_zero_ahead_branches);
        }
        if repo.unsnapshotted_dirty_worktrees > 0 {
            let _ = writeln!(
                s,
                "  unsnapshotted:   {} dirty",
                repo.unsnapshotted_dirty_worktrees
            );
        }
        if repo.prunable_worktrees > 0 {
            let _ = writeln!(s, "  prunable:        {}", repo.prunable_worktrees);
        }
        if repo.uninspected_worktrees > 0 {
            let _ = writeln!(s, "  uninspected:     {}", repo.uninspected_worktrees);
        }
        let _ = writeln!(s, "  dirty overlaps:  {}", repo.dirty_overlaps);
        let _ = writeln!(s, "  snapshots:       {}", repo.snapshots);
        if repo.stale_scratch_files > 0 {
            let _ = writeln!(s, "  stale scratch:   {}", repo.stale_scratch_files);
        }
    } else if r
        .warnings
        .iter()
        .any(|w| w.contains("blocked by gitgo merge safety check"))
    {
        let _ = writeln!(
            s,
            "\n{} {}",
            style.bold("Repository:"),
            style.yellow("unavailable (blocked by safety check — see Warnings)")
        );
    } else {
        let _ = writeln!(
            s,
            "\n{} {}",
            style.bold("Repository:"),
            style.dim("none (not inside a git repository)")
        );
    }
}

fn render_doctor(r: &DoctorReport) -> String {
    let style = Style::stdout();
    let mut s = String::new();
    let _ = writeln!(s, "{}", style.bold(&format!("gitgo {}", r.gitgo_version)));
    if let Some(bin) = &r.gitgo_binary {
        let _ = writeln!(s, "  binary: {}", crate::render::clean(bin));
    }
    if let Some(mcp_ver) = &r.mcp_binary_version {
        let safe_ver = crate::render::clean(mcp_ver);
        let status = if safe_ver == r.gitgo_version {
            style.green("ok")
        } else {
            style.yellow("stale")
        };
        let _ = writeln!(s, "  mcp:    gitgo-mcp {safe_ver} [{status}]");
    }
    match &r.git_version {
        Some(v) => {
            let status = if r.git_ok {
                style.green("ok")
            } else {
                style.red_bold("too old (need >= 2.42)")
            };
            let _ = writeln!(s, "  git:    {} [{status}]", crate::render::clean(v));
        }
        None => {
            let _ = writeln!(s, "  git:    {}", style.red_bold("not found"));
        }
    }
    if r.cloud_auth.configured {
        let api = crate::render::clean(r.cloud_auth.api_url.as_deref().unwrap_or("unknown"));
        let key = crate::render::clean(r.cloud_auth.key_masked.as_deref().unwrap_or("***"));
        let src = r.cloud_auth.source.unwrap_or("unknown");
        let _ = writeln!(
            s,
            "  cloud:  {} ({api}, {key} via {src})",
            style.green("configured")
        );
    } else if let Some(err) = &r.cloud_auth.error {
        let _ = writeln!(
            s,
            "  cloud:  {} ({})",
            style.yellow("error"),
            crate::render::clean(err)
        );
    } else {
        let _ = writeln!(
            s,
            "  cloud:  not connected (local-only mode; run `gitgo auth login` for Cloud MCP tools)"
        );
    }
    render_doctor_repo(&mut s, r, style);
    if let Some(hook) = &r.pre_commit_hook {
        let state = if hook.installed && hook.executable {
            style.green("installed")
        } else if hook.installed {
            style.yellow("installed (not executable)")
        } else {
            style.dim("not installed")
        };
        let _ = writeln!(
            s,
            "  pre-commit hook: {state} ({})",
            crate::render::clean(&hook.path)
        );
    }
    if !r.agents.is_empty() {
        let _ = writeln!(s, "\n{}", style.bold("Coding agent MCP configs:"));
        for a in &r.agents {
            let state = if a.gitgo_mcp_registered {
                style.green("registered")
            } else if a.detected {
                style.yellow("detected (not registered)")
            } else {
                style.dim("not installed")
            };
            let _ = writeln!(s, "  {:<13} {state}", a.agent);
        }
    }
    if let Some(hook) = &r.claude_snapshot_hook {
        let state = match (&hook.configured, &hook.hardcoded_repo) {
            (false, _) => "not configured".to_owned(),
            (true, None) => "configured".to_owned(),
            (true, Some(p)) => format!("configured (hardcoded to {})", crate::render::clean(p)),
        };
        let _ = writeln!(s, "\n{} {state}", style.bold("Claude snapshot hook:"));
    }
    if !r.warnings.is_empty() {
        let _ = writeln!(s, "\n{}", style.yellow("Warnings:"));
        for w in &r.warnings {
            let _ = writeln!(s, "  - {}", crate::render::clean(w));
        }
    }
    if !r.next_steps.is_empty() {
        let _ = writeln!(s, "\n{}", style.cyan("Next steps:"));
        for step in &r.next_steps {
            let _ = writeln!(s, "  - {}", crate::render::clean(step));
        }
    }
    s
}

fn render_init(r: &InitReport) -> String {
    let style = Style::stdout();
    let mut s = String::new();
    let prefix = if r.dry_run { "[dry-run] " } else { "" };
    let _ = writeln!(
        s,
        "{}",
        style.bold(&format!(
            "{prefix}gitgo init: {}",
            crate::render::clean(&r.repo)
        ))
    );
    if r.created_gitgo_dir {
        let _ = writeln!(
            s,
            "  {} .gitgo/README.md",
            if r.dry_run { "would create" } else { "created" }
        );
    } else {
        let _ = writeln!(s, "  .gitgo/ already exists");
    }
    if r.created_config {
        let _ = writeln!(
            s,
            "  {} .gitgo/config.toml",
            if r.dry_run { "would create" } else { "created" }
        );
    } else {
        let _ = writeln!(s, "  .gitgo/config.toml already exists");
    }
    if !r.detected_ecosystems.is_empty() {
        let cleaned: Vec<String> = r
            .detected_ecosystems
            .iter()
            .map(|e| crate::render::clean(e).into_owned())
            .collect();
        let _ = writeln!(s, "  detected ecosystems:     {}", cleaned.join(", "));
    }
    if !r.detected_vendors.is_empty() {
        let cleaned: Vec<String> = r
            .detected_vendors
            .iter()
            .map(|v| crate::render::clean(v).into_owned())
            .collect();
        let _ = writeln!(s, "  detected vendors:        {}", cleaned.join(", "));
    }
    if !r.detected_check_commands.is_empty() {
        let cleaned: Vec<String> = r
            .detected_check_commands
            .iter()
            .map(|c| crate::render::clean(c).into_owned())
            .collect();
        let _ = writeln!(s, "  detected check_commands: {}", cleaned.join(", "));
    }
    match (&r.snapshot_taken, &r.snapshot_ref) {
        (true, Some(refname)) => {
            let _ = writeln!(
                s,
                "  saved initial snapshot to {}",
                crate::render::clean(refname)
            );
        }
        (false, Some(refname)) if r.dry_run => {
            let _ = writeln!(
                s,
                "  would snapshot working tree to {}",
                crate::render::clean(refname)
            );
        }
        (false, Some(refname)) => {
            let _ = writeln!(
                s,
                "  snapshot up to date ({})",
                crate::render::clean(refname)
            );
        }
        _ => {}
    }
    if let Some(err) = &r.snapshot_error {
        let _ = writeln!(
            s,
            "  warning: initial snapshot skipped ({})",
            crate::render::clean(err)
        );
    }
    if !r.next_steps.is_empty() {
        let _ = writeln!(s, "\nNext steps:");
        for step in &r.next_steps {
            let _ = writeln!(s, "  - {}", crate::render::clean(step));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{
        McpBinaryCheck, collect_doctor_with, detect_agents, extract_hardcoded_repo, has_gitgo_mcp,
        inspect_claude_hook,
    };
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-setup-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_hardcoded_repo_in_claude_hook_and_mcp_registrations() {
        let home = scratch("home");
        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","args":["mcp"]}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::write(
            home.join(".codex/config.toml"),
            "[mcp_servers.gitgo]\ncommand = \"gitgo\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"gitgo merge --repo '/tmp/only-one' snapshot"}]}]}}"#,
        )
        .unwrap();

        assert!(has_gitgo_mcp(&home.join(".claude.json"), true, None));
        assert!(has_gitgo_mcp(&home.join(".codex/config.toml"), false, None));
        let hook = inspect_claude_hook(&home.join(".claude/settings.json")).unwrap();
        assert!(hook.configured);
        assert_eq!(hook.hardcoded_repo.as_deref(), Some("/tmp/only-one"));
        assert_eq!(
            extract_hardcoded_repo("gitgo merge --repo \"$PWD\" snapshot"),
            None
        );

        let report = collect_doctor_with(&home, Some(&home), None, McpBinaryCheck::NotFound);
        assert!(report.git_ok);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("hardcodes `--repo /tmp/only-one`")),
            "{:?}",
            report.warnings
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// A Claude Code server added for another project does not count; one
    /// for this repository, for every project, or in its `.mcp.json` does.
    #[test]
    fn claude_registration_counts_only_for_this_repository() {
        let home = scratch("claude-scope");
        let repo = scratch("claude-scope-repo");
        let other = scratch("claude-scope-other");
        let projects = |dir: &std::path::Path| {
            serde_json::json!({
                "projects": {
                    dir.to_str().unwrap(): {"mcpServers": {"gitgo": {"command": "gitgo"}}}
                }
            })
            .to_string()
        };
        let claude = |home: &std::path::Path, repo: &std::path::Path| {
            detect_agents(Some(home), Some(repo))
                .into_iter()
                .find(|a| a.agent == "Claude Code")
                .unwrap()
        };
        std::fs::write(home.join(".claude.json"), projects(&other)).unwrap();
        let status = claude(&home, &repo);
        assert!(status.detected && !status.gitgo_mcp_registered);
        assert_eq!(
            status.register_command,
            "claude mcp add --scope user gitgo -- gitgo mcp"
        );
        assert!(claude(&home, &other).gitgo_mcp_registered);

        std::fs::write(home.join(".claude.json"), projects(&repo)).unwrap();
        assert!(claude(&home, &repo).gitgo_mcp_registered);

        std::fs::write(home.join(".claude.json"), "{}").unwrap();
        assert!(!claude(&home, &repo).gitgo_mcp_registered);
        std::fs::write(
            repo.join(".mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","args":["mcp"]}}}"#,
        )
        .unwrap();
        assert!(claude(&home, &repo).gitgo_mcp_registered);
        assert!(!claude(&home, &other).gitgo_mcp_registered);

        for dir in [home, repo, other] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn doctor_reports_dirty_worktrees_on_master_repo_and_init_rejects_file_dot_gitgo() {
        use super::{InitArgs, init};
        use crate::Format;
        use std::process::Command;

        let dir = scratch("master-doctor");
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "master"]);
        std::fs::write(dir.join("app.txt"), "v1\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        // Create a feature branch editing app.txt, and leave an uncommitted edit on master.
        git(&["checkout", "-q", "-b", "feat/a"]);
        std::fs::write(dir.join("app.txt"), "v2\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-q", "-m", "feat"]);
        git(&["checkout", "-q", "master"]);
        std::fs::write(dir.join("app.txt"), "dirty\n").unwrap();

        let report = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        let repo = report.repo.expect("repo info on master repo");
        assert_eq!(repo.branch.as_deref(), Some("master"));
        assert_eq!(repo.dirty_worktrees, 1);
        assert_eq!(repo.dirty_overlaps, 1);

        // `init` must fail cleanly if `.gitgo` is a regular file, not a directory.
        std::fs::write(dir.join(".gitgo"), "not a dir\n").unwrap();
        let err = init(&InitArgs {
            repo: Some(dir.clone()),
            path: None,
            format: Format::Json,
            json: false,
            dry_run: true,
        })
        .unwrap_err();
        assert!(err.to_string().contains("file or symlink"), "{err}");

        // Blocked git config surfaces as a doctor warning instead of silent `repo: None`.
        git(&["config", "core.fsmonitor", "/bin/true"]);
        let blocked = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        assert!(blocked.repo.is_none());
        assert!(
            blocked
                .warnings
                .iter()
                .any(|w| w.contains("blocked by gitgo merge safety check")),
            "{:?}",
            blocked.warnings
        );

        // `init` outside a git repository fails with a clear guidance message instead of raw git stderr.
        let non_repo = scratch("non-repo");
        let non_repo_err = init(&InitArgs {
            repo: Some(non_repo.clone()),
            path: None,
            format: Format::Text,
            json: false,
            dry_run: true,
        })
        .unwrap_err();
        assert!(
            non_repo_err
                .to_string()
                .contains("is not inside a git repository"),
            "{non_repo_err}"
        );
        std::fs::remove_dir_all(&non_repo).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn doctor_validates_gitgo_config_and_uses_configured_merge_target() {
        use std::process::Command;

        let dir = scratch("config-doctor");
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("app.txt"), "v1\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        // Invalid `.gitgo/config.toml` must surface as a doctor warning.
        std::fs::create_dir_all(dir.join(".gitgo")).unwrap();
        std::fs::write(dir.join(".gitgo/config.toml"), "[merge\nbroken = [").unwrap();
        let bad = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        assert!(
            bad.warnings
                .iter()
                .any(|w| w.contains("invalid `.gitgo/config.toml`")),
            "{:?}",
            bad.warnings
        );

        // Valid config with custom `merge.target = "release"` must be used for dirty overlap detection.
        git(&["checkout", "-q", "-b", "release"]);
        std::fs::write(
            dir.join(".gitgo/config.toml"),
            "[merge]\ntarget = \"release\"\n",
        )
        .unwrap();
        git(&["add", ".gitgo/config.toml"]);
        git(&["commit", "-q", "-m", "add config on release"]);
        git(&["checkout", "-q", "-b", "feat/rel"]);
        std::fs::write(dir.join("app.txt"), "rel-feature\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-q", "-m", "feat on release"]);
        git(&["checkout", "-q", "release"]);
        std::fs::write(dir.join("app.txt"), "dirty\n").unwrap();

        let good = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        assert!(
            !good
                .warnings
                .iter()
                .any(|w| w.contains("invalid `.gitgo/config.toml`")),
            "{:?}",
            good.warnings
        );
        let repo = good.repo.expect("repo info");
        assert_eq!(repo.dirty_worktrees, 1);
        assert_eq!(repo.dirty_overlaps, 1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn init_dry_run_previews_detected_inventory_and_readme_lists_key_commands() {
        for cmd in [
            "gitgo check",
            "gitgo bump",
            "gitgo hooks install",
            "gitgo merge train",
        ] {
            assert!(super::GITGO_README.contains(cmd), "README missing {cmd}");
        }
        let report = super::InitReport {
            repo: "/tmp/demo".into(),
            dry_run: true,
            created_gitgo_dir: true,
            created_config: true,
            snapshot_taken: false,
            snapshot_ref: Some("refs/gitgo/snapshots/heads/main".into()),
            snapshot_error: None,
            agents_needing_mcp: Vec::new(),
            detected_ecosystems: vec!["npm".into()],
            detected_vendors: vec!["stripe".into()],
            detected_check_commands: vec!["pnpm test".into()],
            next_steps: Vec::new(),
        };
        let text = super::render_init(&report);
        assert!(text.contains("detected ecosystems:     npm"), "{text}");
        assert!(text.contains("detected vendors:        stripe"), "{text}");
        assert!(
            text.contains("detected check_commands: pnpm test"),
            "{text}"
        );
    }

    #[test]
    fn init_detects_package_manager_and_never_emits_npm_test_when_missing_or_stub() {
        use super::{InitArgs, init};
        use crate::Format;
        use std::process::Command;

        let init_git = |dir: &std::path::Path| {
            let git = |args: &[&str]| {
                let out = Command::new("git")
                    .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                    .args([
                        "-c",
                        "commit.gpgSign=false",
                        "-c",
                        "core.hooksPath=/dev/null",
                    ])
                    .args(args)
                    .current_dir(dir)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "git {args:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            };
            git(&["init", "-q", "-b", "main"]);
            git(&["add", "."]);
            git(&["commit", "-q", "-m", "init"]);
        };

        // pnpm Next.js app with no scripts.test: must NOT emit `npm test` or `pnpm test`.
        let pnpm_dir = scratch("init-pnpm-notest");
        std::fs::write(
            pnpm_dir.join("package.json"),
            r#"{"name":"subs","scripts":{"dev":"next dev","build":"next build"},"dependencies":{"next":"14.2.3","stripe":"^14.25.0"}}"#,
        )
        .unwrap();
        std::fs::write(pnpm_dir.join("pnpm-lock.yaml"), "lockfileVersion: '6.0'\n").unwrap();
        init_git(&pnpm_dir);
        let _ = init(&InitArgs {
            repo: Some(pnpm_dir.clone()),
            path: None,
            format: Format::Json,
            json: false,
            dry_run: false,
        })
        .expect("init pnpm repo");
        let cfg = gitgo_inventory::RepoConfig::load(&pnpm_dir)
            .expect("load config")
            .expect("config written");
        assert_eq!(cfg.merge.check_commands, vec!["pnpm run build"]);
        assert!(
            !cfg.merge
                .check_commands
                .iter()
                .any(|c| c.contains("npm test") || c.contains("pnpm test")),
            "{:?}",
            cfg.merge.check_commands
        );
        std::fs::remove_dir_all(&pnpm_dir).unwrap();

        // npm repo with default npm error stub: must emit NO check_commands.
        let stub_dir = scratch("init-npm-stub");
        std::fs::write(
            stub_dir.join("package.json"),
            r#"{"name":"stub","scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#,
        )
        .unwrap();
        std::fs::write(stub_dir.join("package-lock.json"), "{}\n").unwrap();
        init_git(&stub_dir);
        let _ = init(&InitArgs {
            repo: Some(stub_dir.clone()),
            path: None,
            format: Format::Json,
            json: false,
            dry_run: false,
        })
        .expect("init stub repo");
        let stub_cfg = gitgo_inventory::RepoConfig::load(&stub_dir)
            .expect("load stub config")
            .expect("stub config written");
        assert!(
            stub_cfg.merge.check_commands.is_empty(),
            "{:?}",
            stub_cfg.merge.check_commands
        );
        std::fs::remove_dir_all(&stub_dir).unwrap();
    }

    #[test]
    fn unborn_repo_preserves_head_branch_in_init_and_doctor() {
        use super::{InitArgs, init};
        use crate::Format;
        use std::process::Command;

        let dir = scratch("unborn-master");
        let out = Command::new("git")
            .args(["init", "-q", "-b", "master"])
            .current_dir(&dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");

        let _ = init(&InitArgs {
            repo: Some(dir.clone()),
            path: None,
            format: Format::Json,
            json: false,
            dry_run: false,
        })
        .expect("init unborn master repo");
        let cfg = gitgo_inventory::RepoConfig::load(&dir)
            .expect("load config")
            .expect("config written");
        assert_eq!(cfg.merge.target, "master");

        let report = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("does not match any local branch")),
            "unborn repo on matching HEAD branch should not warn: {:?}",
            report.warnings
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extract_hardcoded_repo_requires_flag_boundaries_m5() {
        assert_eq!(
            super::extract_hardcoded_repo("gitgo merge train --report-drops"),
            None,
            "--report-drops must never match --repo"
        );
        assert_eq!(
            super::extract_hardcoded_repo("gitgo --report-drops --repo /opt/my-repo check"),
            Some("/opt/my-repo".to_owned())
        );
        assert_eq!(
            super::extract_hardcoded_repo("gitgo --repo=/opt/eq-repo check"),
            Some("/opt/eq-repo".to_owned())
        );
        assert_eq!(
            super::extract_hardcoded_repo("--repo '/tmp/my repo' check"),
            Some("/tmp/my repo".to_owned())
        );
        assert_eq!(super::extract_hardcoded_repo("foo--repo /opt/nope"), None);
        assert_eq!(
            super::extract_hardcoded_repo("gitgo --repo \"$CLAUDE_PROJECT_DIR\" check"),
            None
        );
    }

    #[test]
    fn doctor_detects_windsurf_hooks_path_and_mcp_url_warnings() {
        use std::process::Command;

        let home = scratch("doctor-enhanced-home");
        let repo = scratch("doctor-enhanced-repo");
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(repo.join("README.md"), "# demo\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);

        // Configure `core.hooksPath` inside the working tree so read-only containment check warns.
        std::fs::create_dir_all(repo.join(".githooks")).unwrap();
        git(&["config", "core.hooksPath", ".githooks"]);

        let fake_key = format!("{}{}", "gg_live_", "docbadurl");
        std::fs::create_dir_all(home.join(".codeium/windsurf")).unwrap();
        std::fs::write(
            home.join(".codeium/windsurf/mcp_config.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","args":["mcp"]}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::write(
            home.join(".cursor/mcp.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"{fake_key}","GITGO_API_URL":"http://remote.example.test"}}}}}}}}"#
            ),
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".gemini")).unwrap();
        std::fs::write(
            home.join(".gemini/settings.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_URL":"https://staging.example.test"}}}}"#,
        )
        .unwrap();

        let report = collect_doctor_with(&repo, Some(&home), None, McpBinaryCheck::NotFound);

        let windsurf = report
            .agents
            .iter()
            .find(|a| a.agent == "Windsurf")
            .expect("Windsurf agent entry");
        assert!(windsurf.detected && windsurf.gitgo_mcp_registered);

        let pre_commit = report
            .pre_commit_hook
            .as_ref()
            .expect("pre-commit hook inspected even when Repo::open is blocked");
        assert!(
            pre_commit
                .hooks_path_warning
                .as_deref()
                .is_some_and(|w| w.contains("core.hooksPath")),
            "{pre_commit:?}"
        );
        assert!(report.warnings.iter().any(|w| w.contains("core.hooksPath")));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Cursor MCP config") && w.contains("invalid GITGO_API_URL")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Gemini CLI MCP config")
                    && w.contains("https://staging.example.test")),
            "{:?}",
            report.warnings
        );

        std::fs::remove_dir_all(&home).unwrap();
        std::fs::remove_dir_all(&repo).unwrap();
    }

    #[test]
    fn doctor_checks_placeholder_key_and_stale_mcp_binary_version() {
        let dir = scratch("doctor-mcp-ver");
        let placeholder_note =
            gitgo_mcp::placeholder_key_note_for("$GITGO_API_KEY").expect("placeholder note");
        let stale = collect_doctor_with(
            &dir,
            None,
            Some(placeholder_note),
            McpBinaryCheck::Version("0.0.1".to_owned()),
        );
        assert!(
            stale
                .warnings
                .iter()
                .any(|w| w.contains("GITGO_API_KEY refers to the variable GITGO_API_KEY")),
            "{:?}",
            stale.warnings
        );
        assert!(
            stale
                .warnings
                .iter()
                .any(|w| w.contains("`gitgo-mcp` binary on PATH is version 0.0.1")),
            "{:?}",
            stale.warnings
        );
        assert_eq!(
            super::parse_mcp_version("gitgo-mcp 1.2.3\n").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(super::parse_mcp_version("something else"), None);

        // ANSI escape sequences in `gitgo-mcp --version` must be sanitized in both
        // `parse_mcp_version` and `render_doctor`.
        let ansi_parsed =
            super::parse_mcp_version("gitgo-mcp 1.0.0\x1b[31mFAKE\n").expect("sanitized ver");
        assert!(!ansi_parsed.contains('\x1b'), "{ansi_parsed:?}");
        assert!(ansi_parsed.contains("\\x1b"), "{ansi_parsed:?}");

        let mut raw_ansi_report = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        raw_ansi_report.mcp_binary_version = Some("0.9.0\x1b[2Jevil".to_owned());
        let rendered = super::render_doctor(&raw_ansi_report);
        assert!(
            rendered.contains("0.9.0\\x1b[2Jevil") && !rendered.contains("\x1b[2J"),
            "{rendered:?}"
        );

        // Unresponsive / pre-`--version` binary emits a clear warning instead of silent `None`.
        let unresp = collect_doctor_with(
            &dir,
            None,
            None,
            McpBinaryCheck::Unresponsive("`--version` failed with exit status 2".to_owned()),
        );
        assert!(unresp.mcp_binary_version.is_none());
        assert!(
            unresp.warnings.iter().any(
                |w| w.contains("did not report a valid version") && w.contains("exit status 2")
            ),
            "{:?}",
            unresp.warnings
        );

        let matching = collect_doctor_with(
            &dir,
            None,
            None,
            McpBinaryCheck::Version(env!("CARGO_PKG_VERSION").to_owned()),
        );
        assert!(
            !matching
                .warnings
                .iter()
                .any(|w| w.contains("`gitgo-mcp` binary on PATH")),
            "{:?}",
            matching.warnings
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collect_mcp_client_warnings_uses_home_scoped_saved_login() {
        let home = scratch("doctor-home-creds");
        std::fs::create_dir_all(home.join(".gemini")).unwrap();
        std::fs::write(
            home.join(".gemini/settings.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_URL":"https://staging.example.test"}}}}"#,
        )
        .unwrap();

        // Without saved login in `home`, keyless custom server triggers a warning.
        let mut warn_without = Vec::new();
        super::collect_mcp_client_warnings(&home, None, &mut warn_without);
        assert!(
            warn_without
                .iter()
                .any(|w| w.contains("https://staging.example.test")),
            "{warn_without:?}"
        );

        // With saved login inside `home/.config/gitgo/account.json` pointing to the same server,
        // no keyless-other-server warning is emitted (proving `home` is respected, not global env).
        let cfg_dir = home.join(".config/gitgo");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let acct = cfg_dir.join("account.json");
        let fake_key = format!("{}{}", "gg_live_", "homescopedtestkey123");
        std::fs::write(
            &acct,
            format!(
                r#"{{"api_url":"https://staging.example.test","storage":"file","api_key":"{fake_key}"}}"#
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&acct, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut warn_with = Vec::new();
        super::collect_mcp_client_warnings(&home, None, &mut warn_with);
        assert!(
            !warn_with
                .iter()
                .any(|w| w.contains("https://staging.example.test")),
            "expected home-scoped saved login to satisfy staging URL: {warn_with:?}"
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn probe_mcp_binary_handles_timeout_nonzero_empty_and_ansi_outputs() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, Instant};

        let dir = scratch("probe-mcp");
        let write_script = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            p
        };

        // 1. Hung shim is killed promptly at the bounded timeout.
        let hung = write_script("hung-mcp", "#!/bin/sh\nsleep 10\n");
        let t0 = Instant::now();
        let res_hung = super::probe_mcp_binary(hung.as_os_str(), Duration::from_millis(150));
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "hung probe took {:?}",
            t0.elapsed()
        );
        assert!(
            matches!(res_hung, McpBinaryCheck::Unresponsive(ref r) if r.contains("timed out")),
            "{res_hung:?}"
        );

        // 2. Older pre-`--version` binary exiting non-zero reports Unresponsive.
        let fail = write_script("fail-mcp", "#!/bin/sh\nexit 2\n");
        let res_fail = super::probe_mcp_binary(fail.as_os_str(), Duration::from_secs(2));
        assert!(
            matches!(res_fail, McpBinaryCheck::Unresponsive(ref r) if r.contains("exit status 2")),
            "{res_fail:?}"
        );

        // 3. Binary printing unrecognized output reports Unresponsive.
        let empty = write_script("empty-mcp", "#!/bin/sh\necho 'usage: gitgo-mcp'\n");
        let res_empty = super::probe_mcp_binary(empty.as_os_str(), Duration::from_secs(2));
        assert!(
            matches!(res_empty, McpBinaryCheck::Unresponsive(ref r) if r.contains("no recognized version")),
            "{res_empty:?}"
        );

        // 4. Rogue binary injecting ANSI escapes has version sanitized.
        let ansi = write_script(
            "ansi-mcp",
            "#!/bin/sh\nprintf 'gitgo-mcp 1.0.0\\033[31mFAKE\\n'\n",
        );
        let res_ansi = super::probe_mcp_binary(ansi.as_os_str(), Duration::from_secs(2));
        assert!(
            matches!(res_ansi, McpBinaryCheck::Version(ref v) if !v.contains('\x1b') && v.contains("\\x1b")),
            "{res_ansi:?}"
        );

        // 5. Missing binary returns NotFound.
        let missing = dir.join("does-not-exist-mcp");
        assert_eq!(
            super::probe_mcp_binary(missing.as_os_str(), Duration::from_secs(1)),
            McpBinaryCheck::NotFound
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_command_problem_flags_missing_scripts_binaries_and_refuses_symlink_package_json() {
        let dir = scratch("doctor-check-cmd");
        let fake_bin = scratch("doctor-check-cmd-bin");
        for pm in ["npm", "pnpm", "yarn", "npx"] {
            std::fs::write(fake_bin.join(pm), "").unwrap();
        }
        let path_env = Some(fake_bin.as_os_str());
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"w","scripts":{"typecheck":"tsc -p ."}}"#,
        )
        .unwrap();

        assert!(super::check_command_problem_in(&dir, "pnpm run typecheck", path_env).is_none());
        let missing = super::check_command_problem_in(&dir, "pnpm run lint", path_env)
            .expect("missing script");
        assert!(missing.contains("`lint` script"), "{missing}");
        assert!(super::check_command_problem_in(&dir, "npm test", path_env).is_some());

        assert!(super::check_command_problem_in(&dir, "yarn tsc --noEmit", path_env).is_some());
        assert!(super::check_command_problem_in(&dir, "npx tsc --noEmit", path_env).is_some());
        std::fs::create_dir_all(dir.join("node_modules/.bin")).unwrap();
        std::fs::write(dir.join("node_modules/.bin/tsc"), "").unwrap();
        assert!(super::check_command_problem_in(&dir, "yarn tsc --noEmit", path_env).is_none());
        assert!(
            super::check_command_problem_in(&dir, "pnpm exec tsc --noEmit", path_env).is_none()
        );
        assert!(super::check_command_problem_in(&dir, "npx tsc --noEmit", path_env).is_none());

        assert!(super::check_command_problem(&dir, "sh -c true").is_none());
        let bogus = super::check_command_problem(&dir, "gitgo-no-such-binary-xyz test")
            .expect("missing binary");
        assert!(bogus.contains("not on PATH"), "{bogus}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = scratch("doctor-pkg-outside");
            std::fs::write(
                outside.join("package.json"),
                r#"{"scripts":{"typecheck":"tsc"}}"#,
            )
            .unwrap();
            std::fs::remove_file(dir.join("package.json")).unwrap();
            symlink(outside.join("package.json"), dir.join("package.json")).unwrap();
            assert!(
                super::check_command_problem_in(&dir, "pnpm run typecheck", path_env).is_some(),
                "symlinked package.json must not be read"
            );
            let _ = std::fs::remove_dir_all(&outside);
        }

        let _ = std::fs::remove_dir_all(&fake_bin);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_warns_on_dirty_linked_worktrees_orphaned_detached_and_unsnapshotted_work() {
        use std::process::Command;

        let dir = scratch("doctor-multi-wt");
        let git = |at: &std::path::Path, args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(at)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        git(&dir, &["add", "base.txt"]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // 0-ahead dirty linked worktree.
        let wt_zero = dir.with_extension("wt-zero");
        git(
            &dir,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat/zero",
                wt_zero.to_str().unwrap(),
                "main",
            ],
        );
        std::fs::write(wt_zero.join("dirty.txt"), "dirty\n").unwrap();

        // Detached worktree with orphaned commit.
        let wt_det = dir.with_extension("wt-det");
        git(
            &dir,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                wt_det.to_str().unwrap(),
                "main",
            ],
        );
        std::fs::write(wt_det.join("orphan.txt"), "orphan\n").unwrap();
        git(&wt_det, &["add", "orphan.txt"]);
        git(&wt_det, &["commit", "-q", "-m", "orphan commit"]);

        let report = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        let r = report.repo.as_ref().expect("repo doctor present");
        assert_eq!(r.total_worktrees, 3);
        assert_eq!(r.dirty_worktrees, 1);
        assert_eq!(r.detached_worktrees, 1);
        assert_eq!(r.detached_unmerged_worktrees, 1);
        assert_eq!(r.dirty_zero_ahead_branches, 1);
        assert_eq!(r.unsnapshotted_dirty_worktrees, 1);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("detached worktree") && w.contains("unmerged commits")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("0 commits ahead")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("no saved snapshot")),
            "{:?}",
            report.warnings
        );

        let _ = std::fs::remove_dir_all(&wt_zero);
        let _ = std::fs::remove_dir_all(&wt_det);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_doctor_escapes_terminal_and_bidi_in_all_repo_fields() {
        let dir = scratch("doctor-escape");
        let mut report = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        report.repo = Some(super::RepoDoctor {
            root: "/tmp/repo\x1b[31mRED\u{202e}spoof".to_owned(),
            branch: Some("feat/\x1b]0;title\x07\u{202e}main".to_owned()),
            gitgo_dir: true,
            total_worktrees: 2,
            dirty_worktrees: 0,
            dirty_overlaps: 0,
            detached_worktrees: 1,
            detached_unmerged_worktrees: 1,
            detached_orphaned_worktrees: 0,
            dirty_zero_ahead_branches: 0,
            prunable_worktrees: 0,
            uninspected_worktrees: 0,
            unsnapshotted_dirty_worktrees: 0,
            snapshots: 0,
            stale_scratch_files: 0,
        });
        report.claude_snapshot_hook = Some(super::HookStatus {
            path: "/tmp/settings.json".to_owned(),
            configured: true,
            hardcoded_repo: Some("/tmp/hook\x1b[2J\u{202e}repo".to_owned()),
        });
        report
            .warnings
            .push("bad check `\x1b[31mevil\x1b]0;x\x07\u{202e}`".to_owned());
        report
            .next_steps
            .push("inspect \x1b[32mnext\u{202e}step".to_owned());

        let rendered = super::render_doctor(&report);
        for raw in [
            "\x1b[31m", "\x1b]0;", "\x1b[2J", "\x1b[32m", "\x07", "\u{202e}",
        ] {
            assert!(
                !rendered.contains(raw),
                "raw terminal/bidi sequence {raw:?} leaked into render_doctor: {rendered:?}"
            );
        }
        assert!(
            rendered.contains("\\x1b[31mRED\\u{202e}spoof"),
            "{rendered}"
        );
        assert!(
            rendered.contains("\\x1b]0;title\\x07\\u{202e}main"),
            "{rendered}"
        );
        assert!(rendered.contains("\\x1b[2J\\u{202e}repo"), "{rendered}");
        assert!(
            rendered.contains("\\x1b[32mnext\\u{202e}step"),
            "{rendered}"
        );
        assert!(
            rendered.contains("detached:        1 (1 ahead on another branch)"),
            "{rendered}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "sets up git repo with ahead-on-branch and multiple orphaned detached worktrees"
    )]
    fn doctor_distinguishes_orphaned_vs_ahead_on_branch_detached_worktrees_and_truncates() {
        use std::process::Command;

        let dir = scratch("doctor-det-dist");
        let git = |at: &std::path::Path, args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(at)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        git(&dir, &["add", "base.txt"]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // Create a real branch `feat/existing` ahead of `main`, then attach a detached worktree at `feat/existing`.
        git(&dir, &["checkout", "-q", "-b", "feat/existing"]);
        std::fs::write(dir.join("feat.txt"), "feat\n").unwrap();
        git(&dir, &["add", "feat.txt"]);
        git(&dir, &["commit", "-q", "-m", "feat commit"]);
        git(&dir, &["checkout", "-q", "main"]);

        let wt_on_branch = dir.with_extension("wt-on-branch");
        git(
            &dir,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                wt_on_branch.to_str().unwrap(),
                "feat/existing",
            ],
        );

        // When only ahead-on-branch detached worktree exists, NEVER say "not on any branch".
        let r_only_branch = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        let repo_doc = r_only_branch.repo.as_ref().unwrap();
        assert_eq!(repo_doc.detached_worktrees, 1);
        assert_eq!(repo_doc.detached_unmerged_worktrees, 1);
        assert_eq!(repo_doc.detached_orphaned_worktrees, 0);
        assert!(
            !r_only_branch
                .warnings
                .iter()
                .any(|w| w.contains("not on any branch")),
            "detached worktree on another branch must not claim 'not on any branch': {:?}",
            r_only_branch.warnings
        );
        assert!(
            r_only_branch
                .warnings
                .iter()
                .any(|w| w.contains("commits are on another branch")),
            "{:?}",
            r_only_branch.warnings
        );

        // Now add 4 truly orphaned detached worktrees to verify truncation includes `and 1 more`.
        let mut orphan_wts = Vec::new();
        for i in 0..4 {
            let wt = dir.with_extension(format!("wt-orph-{i}"));
            git(
                &dir,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "--detach",
                    wt.to_str().unwrap(),
                    "main",
                ],
            );
            std::fs::write(wt.join(format!("o{i}.txt")), "o\n").unwrap();
            git(&wt, &["add", "."]);
            git(&wt, &["commit", "-q", "-m", &format!("orphan {i}")]);
            orphan_wts.push(wt);
        }

        let r_both = collect_doctor_with(&dir, None, None, McpBinaryCheck::NotFound);
        let doc_both = r_both.repo.as_ref().unwrap();
        assert_eq!(doc_both.detached_worktrees, 5);
        assert_eq!(doc_both.detached_orphaned_worktrees, 4);
        assert_eq!(doc_both.detached_unmerged_worktrees, 5);
        assert!(
            r_both
                .warnings
                .iter()
                .any(|w| w.contains("not on any branch") && w.contains("and 1 more")),
            "{:?}",
            r_both.warnings
        );
        let rendered = super::render_doctor(&r_both);
        assert!(
            rendered.contains("detached:        5 (4 orphaned, 1 ahead on another branch)"),
            "{rendered}"
        );

        let _ = std::fs::remove_dir_all(&wt_on_branch);
        for wt in orphan_wts {
            let _ = std::fs::remove_dir_all(&wt);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_command_problem_handles_env_builtins_shorthand_cwd_pm_path_and_traversal() {
        let base = scratch("doctor-cmd-hardening");
        let root = base.join("repo");
        let fake_bin = base.join("bin");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        std::fs::create_dir_all(&fake_bin).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"scripts":{"typecheck":"tsc","lint":"eslint ."}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"scripts":{"build":"vite build"}}"#,
        )
        .unwrap();
        std::fs::write(root.join("scripts/check.sh"), "#!/bin/sh\ntrue\n").unwrap();
        std::fs::write(outside.join("secret.sh"), "#!/bin/sh\ntrue\n").unwrap();

        for pm in ["npm", "pnpm", "yarn", "bun", "npx", "cargo"] {
            std::fs::write(fake_bin.join(pm), "").unwrap();
        }
        let path_with_pms = Some(fake_bin.as_os_str());
        let empty_path = Some(std::ffi::OsStr::new(""));

        // 1. Leading VAR=VAL env assignments stripped cleanly.
        assert!(
            super::check_command_problem_in(&root, "CI=1 NODE_ENV=test cargo test", path_with_pms)
                .is_none()
        );
        let bad_after_env =
            super::check_command_problem_in(&root, "CI=1 missing-tool-xyz test", path_with_pms)
                .expect("missing binary after env");
        assert!(
            bad_after_env.contains("`missing-tool-xyz`"),
            "{bad_after_env}"
        );

        // 2. Shell builtins and subshells skipped conservatively without false flags.
        for cmd in [
            "cd apps/web && pnpm build",
            "(cd apps/web && cargo test)",
            "{ cargo test; }",
            "env FOO=1 cargo test",
            "bash -c 'echo ok'",
        ] {
            assert!(
                super::check_command_problem_in(&root, cmd, empty_path).is_none(),
                "shell builtin/subshell false-flagged: {cmd}"
            );
        }

        // 3. `yarn <script>` and `pnpm <script>` shorthand + `--cwd <dir>` flags.
        assert!(super::check_command_problem_in(&root, "yarn typecheck", path_with_pms).is_none());
        assert!(super::check_command_problem_in(&root, "pnpm typecheck", path_with_pms).is_none());
        assert!(
            super::check_command_problem_in(&root, "yarn --cwd apps/web build", path_with_pms)
                .is_none()
        );
        assert!(
            super::check_command_problem_in(&root, "pnpm --dir apps/web run build", path_with_pms)
                .is_none()
        );
        assert!(
            super::check_command_problem_in(&root, "yarn --cwd apps/web missing", path_with_pms)
                .is_some()
        );
        assert!(
            super::check_command_problem_in(&root, "pnpm missing_script", path_with_pms).is_some()
        );

        // 4. Missing package manager binary itself on PATH is flagged!
        let missing_pm = super::check_command_problem_in(&root, "pnpm run typecheck", empty_path)
            .expect("missing pnpm binary on PATH must be reported");
        assert!(missing_pm.contains("`pnpm` is not on PATH"), "{missing_pm}");

        // 5. In-repo relative script passes; `..`, absolute paths, and escaping symlinks are rejected!
        assert!(super::check_command_problem_in(&root, "./scripts/check.sh", empty_path).is_none());
        assert!(
            super::check_command_problem_in(&root, "../outside/secret.sh", empty_path).is_some()
        );
        assert!(
            super::check_command_problem_in(
                &root,
                outside.join("secret.sh").to_str().unwrap(),
                empty_path
            )
            .is_some()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(outside.join("secret.sh"), root.join("scripts/escape.sh")).unwrap();
            assert!(
                super::check_command_problem_in(&root, "./scripts/escape.sh", empty_path).is_some(),
                "symlink escaping root must be rejected"
            );
            symlink(&outside, root.join("linkdir")).unwrap();
            assert!(
                super::check_command_problem_in(&root, "./linkdir/secret.sh", empty_path).is_some(),
                "ancestor symlink escaping root must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
