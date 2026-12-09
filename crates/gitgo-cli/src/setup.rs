//! `gitgo doctor` and `gitgo init`: read-only local health diagnostics and
//! idempotent repository setup for developers and coding agents.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
struct AgentStatus {
    agent: &'static str,
    config_path: String,
    detected: bool,
    gitgo_mcp_registered: bool,
    register_command: &'static str,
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
    dirty_worktrees: usize,
    dirty_overlaps: usize,
    snapshots: usize,
    stale_scratch_files: usize,
}

#[derive(Debug, Serialize)]
struct CloudAuthStatus {
    configured: bool,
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
    git_version: Option<String>,
    git_ok: bool,
    cloud_auth: CloudAuthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<RepoDoctor>,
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

    let (snapshot_taken, snapshot_ref, snapshot_error) = if args.dry_run {
        (false, snapshot::current_ref(&repo).ok(), None)
    } else {
        match snapshot::take(&repo, &SnapshotOptions::default()) {
            Ok(Snapshot::Saved { refname, .. }) => (true, Some(refname), None),
            Ok(Snapshot::Unchanged { refname, .. }) => (false, Some(refname), None),
            Err(err) => (false, None, Some(err.to_string())),
        }
    };

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let agents = detect_agents(home.as_deref(), Some(repo.dir()));
    let agents_needing_mcp: Vec<AgentStatus> = agents
        .into_iter()
        .filter(|a| a.detected && !a.gitgo_mcp_registered)
        .collect();

    let mut next_steps = Vec::new();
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

#[allow(
    clippy::too_many_lines,
    reason = "single diagnostic pass over local tools, repository state, and agents"
)]
fn collect_doctor(repo_path: &Path, home: Option<&Path>) -> DoctorReport {
    let gitgo_binary = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());
    let (git_version, git_ok) = check_git_version();
    let mut warnings = Vec::new();
    let mut next_steps = Vec::new();

    if !git_ok {
        warnings.push("git 2.42 or newer is required for `gitgo merge`.".into());
    }

    let mut repo_root = None;
    let repo_info = match Repo::open(repo_path) {
        Ok(repo) => {
            repo_root = Some(repo.dir().to_path_buf());
            let branch = repo
                .run(&["symbolic-ref", "--quiet", "--short", "HEAD"])
                .ok()
                .filter(gitgo_merge::git::Output::success)
                .map(|o| o.text());
            let snapshots = snapshot::list(&repo).map_or(0, |v| v.len());
            let stale_scratch_files = count_stale_scratch(&repo.common_dir().join("gitgo-merge"));
            let repo_cfg = match gitgo_inventory::RepoConfig::load(repo.dir()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    warnings.push(format!("invalid `.gitgo/config.toml`: {err}"));
                    None
                }
            };
            let configured_target = repo_cfg.as_ref().map(|c| c.merge.target.as_str());
            if let Some(cfg_target) = configured_target
                && repo.branches().is_ok_and(|bs| {
                    !(bs.iter().any(|b| b.name == cfg_target)
                        || (bs.is_empty() && branch.as_deref() == Some(cfg_target)))
                })
            {
                warnings.push(format!(
                    "configured `merge.target = \"{cfg_target}\"` in `.gitgo/config.toml` does not match any local branch"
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
            let (dirty_worktrees, dirty_overlaps) =
                map::dirty_status(&repo, &policy).map_or((0, 0), |(dw, ov)| (dw.len(), ov.len()));
            let gitgo_dir = repo.dir().join(".gitgo").is_dir();

            if stale_scratch_files > 0 {
                warnings.push(format!(
                    "{} in {}/gitgo-merge (next `gitgo merge snapshot` cleans them automatically).",
                    plural(
                        stale_scratch_files,
                        "stale snapshot scratch file",
                        "stale snapshot scratch files"
                    ),
                    repo.common_dir().display()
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
                dirty_worktrees,
                dirty_overlaps,
                snapshots,
                stale_scratch_files,
            })
        }
        Err(gitgo_merge::Error::Invalid(why)) => {
            warnings.push(format!(
                "repository blocked by gitgo merge safety check: {why}"
            ));
            None
        }
        Err(_) => None,
    };

    let agents = detect_agents(home, repo_root.as_deref());
    for a in &agents {
        if a.detected && !a.gitgo_mcp_registered {
            next_steps.push(format!(
                "Register GitGo MCP in {}: {}",
                a.agent, a.register_command
            ));
        }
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

    let cloud_auth = collect_cloud_auth();
    if let Some(err) = &cloud_auth.error {
        warnings.push(format!(
            "GitGo Cloud credentials could not be loaded: {err}"
        ));
    }

    DoctorReport {
        gitgo_version: env!("CARGO_PKG_VERSION"),
        gitgo_binary,
        git_version,
        git_ok,
        cloud_auth,
        repo: repo_info,
        agents,
        claude_snapshot_hook,
        warnings,
        next_steps,
    }
}

fn collect_cloud_auth() -> CloudAuthStatus {
    match gitgo_mcp::load_account_creds() {
        Ok(Some(creds)) => CloudAuthStatus {
            configured: true,
            api_url: Some(creds.api_url),
            key_masked: Some(gitgo_mcp::mask_key(&creds.api_key)),
            source: Some(creds.source.as_str()),
            error: None,
        },
        Ok(None) => CloudAuthStatus {
            configured: false,
            api_url: None,
            key_masked: None,
            source: None,
            error: None,
        },
        Err(err) => CloudAuthStatus {
            configured: false,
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

fn check_git_version() -> (Option<String>, bool) {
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
fn detect_agents(home: Option<&Path>, repo_root: Option<&Path>) -> Vec<AgentStatus> {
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
    let idx = cmd.find("--repo")?;
    let rest = cmd[idx + "--repo".len()..].trim_start();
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
        None
    } else {
        Some(extracted.to_owned())
    }
}

fn render_doctor_repo(s: &mut String, r: &DoctorReport, style: Style) {
    if let Some(repo) = &r.repo {
        let _ = writeln!(s, "\n{} {}", style.bold("Repository:"), repo.root);
        let _ = writeln!(
            s,
            "  branch:          {}",
            repo.branch.as_deref().unwrap_or("(detached)")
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
        let _ = writeln!(s, "  dirty worktrees: {}", repo.dirty_worktrees);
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
        let _ = writeln!(s, "  binary: {bin}");
    }
    match &r.git_version {
        Some(v) => {
            let status = if r.git_ok {
                style.green("ok")
            } else {
                style.red_bold("too old (need >= 2.42)")
            };
            let _ = writeln!(s, "  git:    {v} [{status}]");
        }
        None => {
            let _ = writeln!(s, "  git:    {}", style.red_bold("not found"));
        }
    }
    if r.cloud_auth.configured {
        let api = r.cloud_auth.api_url.as_deref().unwrap_or("unknown");
        let key = r.cloud_auth.key_masked.as_deref().unwrap_or("***");
        let src = r.cloud_auth.source.unwrap_or("unknown");
        let _ = writeln!(
            s,
            "  cloud:  {} ({api}, {key} via {src})",
            style.green("configured")
        );
    } else if let Some(err) = &r.cloud_auth.error {
        let _ = writeln!(s, "  cloud:  {} ({err})", style.yellow("error"));
    } else {
        let _ = writeln!(
            s,
            "  cloud:  not connected (local-only mode; run `gitgo auth login` for Cloud MCP tools)"
        );
    }
    render_doctor_repo(&mut s, r, style);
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
            (true, Some(p)) => format!("configured (hardcoded to {p})"),
        };
        let _ = writeln!(s, "\n{} {state}", style.bold("Claude snapshot hook:"));
    }
    if !r.warnings.is_empty() {
        let _ = writeln!(s, "\n{}", style.yellow("Warnings:"));
        for w in &r.warnings {
            let _ = writeln!(s, "  - {w}");
        }
    }
    if !r.next_steps.is_empty() {
        let _ = writeln!(s, "\n{}", style.cyan("Next steps:"));
        for step in &r.next_steps {
            let _ = writeln!(s, "  - {step}");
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
        style.bold(&format!("{prefix}gitgo init: {}", r.repo))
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
        let _ = writeln!(
            s,
            "  detected ecosystems:     {}",
            r.detected_ecosystems.join(", ")
        );
    }
    if !r.detected_vendors.is_empty() {
        let _ = writeln!(
            s,
            "  detected vendors:        {}",
            r.detected_vendors.join(", ")
        );
    }
    if !r.detected_check_commands.is_empty() {
        let _ = writeln!(
            s,
            "  detected check_commands: {}",
            r.detected_check_commands.join(", ")
        );
    }
    match (&r.snapshot_taken, &r.snapshot_ref) {
        (true, Some(refname)) => {
            let _ = writeln!(s, "  saved initial snapshot to {refname}");
        }
        (false, Some(refname)) if r.dry_run => {
            let _ = writeln!(s, "  would snapshot working tree to {refname}");
        }
        (false, Some(refname)) => {
            let _ = writeln!(s, "  snapshot up to date ({refname})");
        }
        _ => {}
    }
    if let Some(err) = &r.snapshot_error {
        let _ = writeln!(s, "  warning: initial snapshot skipped ({err})");
    }
    if !r.next_steps.is_empty() {
        let _ = writeln!(s, "\nNext steps:");
        for step in &r.next_steps {
            let _ = writeln!(s, "  - {step}");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{
        collect_doctor, detect_agents, extract_hardcoded_repo, has_gitgo_mcp, inspect_claude_hook,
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

        let report = collect_doctor(&home, Some(&home));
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

        let report = collect_doctor(&dir, None);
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
        let blocked = collect_doctor(&dir, None);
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
        let bad = collect_doctor(&dir, None);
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

        let good = collect_doctor(&dir, None);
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

        let report = collect_doctor(&dir, None);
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
}
