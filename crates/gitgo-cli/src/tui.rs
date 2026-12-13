//! `gitgo ui` (aliases: `tui`, `dashboard`): pure-Rust terminal dashboard for
//! repository health, deterministic security findings, merge-train readiness,
//! detected external APIs & dependencies, and cloud/MCP agent setup.
//!
//! Zero external TUI crate dependencies and `#![forbid(unsafe_code)]` compliant.
//! Runs interactively in any ANSI terminal (macOS, Linux, SSH, tmux) using
//! alternate-screen rendering and raw single-key input, and automatically falls
//! back to a crisp single-frame box-drawn snapshot when stdout/stdin is not a
//! TTY or when `--once` is passed.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::{Args, ValueEnum};
use gitgo_inventory::{RepoConfig, RepoInventory, ScanLimits, scan_directory};
use gitgo_merge::map::{self, BranchMap, MapOptions, State};
use gitgo_merge::{Policy, Repo, snapshot};
use gitgo_sec::Severity as SecSeverity;

use crate::auth::{McpClientKey, scan_mcp_clients};
use crate::check::{CheckArgs, CheckFailOn, CheckReport};
use crate::cli_common::{canonical_dir, exit_ok, plural, write_stdout};
use crate::render::clean;
use crate::setup::{AgentStatus, check_git_version, detect_agents};
use crate::{CliError, ScanFormat};

const UI_AFTER_HELP: &str = "\
Interactive keys:
  1-5 / Tab / Shift-Tab   Switch panels (Overview, Security, Merge, APIs, Auth)
  j / k / Up / Down       Scroll list items
  PgUp / PgDn / Home      Jump scroll position
  r                       Refresh all repository & agent diagnostics
  ?                       Toggle keybinding help bar
  q / Esc / Ctrl-C        Quit

Headless / SSH / tmux usage:
  gitgo ui --once                  Print one static dashboard frame and exit
  gitgo ui --tab merge --once      Print the Merge & Worktrees panel once
  gitgo ui --no-color --once       Plain Unicode box output (also honors NO_COLOR)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum UiTab {
    #[default]
    Overview,
    Security,
    Merge,
    Apis,
    Auth,
}

impl UiTab {
    const ALL: [Self; 5] = [
        Self::Overview,
        Self::Security,
        Self::Merge,
        Self::Apis,
        Self::Auth,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Security => 1,
            Self::Merge => 2,
            Self::Apis => 3,
            Self::Auth => 4,
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::Security => "2 Security",
            Self::Merge => "3 Merge",
            Self::Apis => "4 APIs & Deps",
            Self::Auth => "5 Auth & Agents",
        }
    }

    const fn short_title(self) -> &'static str {
        match self {
            Self::Overview => "1 Over",
            Self::Security => "2 Sec",
            Self::Merge => "3 Merge",
            Self::Apis => "4 APIs",
            Self::Auth => "5 Auth",
        }
    }

    const fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    const fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Args)]
#[command(after_help = UI_AFTER_HELP)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent CLI flags for single-frame, full scan, and color control"
)]
pub(crate) struct UiArgs {
    /// Repository directory to inspect.
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    /// Initial panel to display.
    #[arg(long, value_enum, default_value_t = UiTab::Overview)]
    pub(crate) tab: UiTab,
    /// Render one static snapshot frame and exit (automatic when not a TTY).
    #[arg(long)]
    pub(crate) once: bool,
    /// Audit the entire tree for security checks instead of only dirty git files.
    #[arg(long)]
    pub(crate) full: bool,
    /// Disable ANSI colors (also honored automatically when `NO_COLOR` is set).
    #[arg(long)]
    pub(crate) no_color: bool,
    /// Target render width in columns when running with `--once` or without a TTY.
    #[arg(long, default_value_t = 100)]
    pub(crate) width: usize,
}

#[derive(Debug, Clone, Copy)]
struct Palette {
    color: bool,
}

impl Palette {
    const fn code(self, seq: &'static str) -> &'static str {
        if self.color { seq } else { "" }
    }

    const fn reset(self) -> &'static str {
        self.code("\x1b[0m")
    }
    const fn bold(self) -> &'static str {
        self.code("\x1b[1m")
    }
    const fn dim(self) -> &'static str {
        self.code("\x1b[2m")
    }
    const fn cyan(self) -> &'static str {
        self.code("\x1b[36m")
    }
    const fn green(self) -> &'static str {
        self.code("\x1b[32m")
    }
    const fn yellow(self) -> &'static str {
        self.code("\x1b[33m")
    }
    const fn red(self) -> &'static str {
        self.code("\x1b[31m")
    }
    const fn bg_tab(self) -> &'static str {
        self.code("\x1b[1;30;46m")
    }
}

struct DashboardData {
    root: PathBuf,
    repo_name: String,
    branch: Option<String>,
    config_loaded: bool,
    git_version: Option<String>,
    git_ok: bool,
    snapshots: usize,
    headless_env: bool,
    shell_auth_source: Option<String>,
    shell_auth_masked: Option<String>,
    shell_auth_url: Option<String>,
    shell_auth_error: Option<String>,
    agent_keys: Vec<McpClientKey>,
    agents: Vec<AgentStatus>,
    check: Option<CheckReport>,
    check_error: Option<String>,
    branch_map: Option<BranchMap>,
    map_error: Option<String>,
    inventory: RepoInventory,
    elapsed_ms: u128,
}

struct UiState {
    tab: UiTab,
    scroll: usize,
    show_help: bool,
    full_scan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Quit,
    TabNext,
    TabPrev,
    SelectTab(UiTab),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    Refresh,
    Help,
    Tick,
    Other,
}

#[allow(
    clippy::too_many_lines,
    reason = "interactive terminal event loop with throttled resize polling, scroll clamping, and non-TTY fallback"
)]
pub(crate) fn run(args: &UiArgs) -> Result<ExitCode, CliError> {
    let root = canonical_dir(&args.path)?;
    let use_color = !args.no_color && std::env::var_os("NO_COLOR").is_none();
    let interactive = !args.once && io::stdin().is_terminal() && io::stdout().is_terminal();

    let mut data = collect_dashboard(&root, args.full);
    let mut state = UiState {
        tab: args.tab,
        scroll: 0,
        show_help: false,
        full_scan: args.full,
    };

    if !interactive {
        let palette = Palette {
            color: use_color && io::stdout().is_terminal(),
        };
        let width = args.width.clamp(40, 220);
        let (frame, _) = render_frame(&data, &state, width, 36, palette, false);
        write_stdout(&frame)?;
        return Ok(exit_ok());
    }

    let palette = Palette { color: use_color };
    let Ok(_guard) = TerminalGuard::enter() else {
        // Fallback cleanly if cbreak mode (`stty`) is unavailable (e.g. Windows or restricted PTY).
        let (frame, _) = render_frame(&data, &state, args.width.clamp(40, 220), 36, palette, false);
        write_stdout(&frame)?;
        return Ok(exit_ok());
    };

    let mut stdin = io::stdin().lock();
    let mut last_size = terminal_size().unwrap_or((args.width.clamp(40, 220), 32));
    let mut last_size_check = Instant::now();
    let mut last_max_scroll = 0usize;
    let mut fast_eof_count = 0u8;
    let mut dirty = true;
    loop {
        if dirty || last_size_check.elapsed() >= Duration::from_millis(500) {
            let size = terminal_size().unwrap_or((args.width.clamp(40, 220), 32));
            last_size_check = Instant::now();
            if size != last_size {
                last_size = size;
                dirty = true;
            }
        }
        if dirty {
            let (cols, rows) = last_size;
            let (frame, max_scroll) = render_frame(&data, &state, cols, rows, palette, true);
            last_max_scroll = max_scroll;
            state.scroll = state.scroll.min(max_scroll);
            let mut stdout = io::stdout().lock();
            if write!(stdout, "\x1b[H\x1b[2J{frame}").is_err() || stdout.flush().is_err() {
                break;
            }
            drop(stdout);
            dirty = false;
        }

        match read_key(&mut stdin, &mut fast_eof_count) {
            Key::Quit => break,
            Key::Tick | Key::Other => {}
            Key::TabNext => {
                state.tab = state.tab.next();
                state.scroll = 0;
                dirty = true;
            }
            Key::TabPrev => {
                state.tab = state.tab.prev();
                state.scroll = 0;
                dirty = true;
            }
            Key::SelectTab(t) => {
                state.tab = t;
                state.scroll = 0;
                dirty = true;
            }
            Key::Down => {
                let next = state.scroll.saturating_add(1).min(last_max_scroll);
                if next != state.scroll {
                    state.scroll = next;
                    dirty = true;
                }
            }
            Key::Up => {
                let next = state.scroll.saturating_sub(1);
                if next != state.scroll {
                    state.scroll = next;
                    dirty = true;
                }
            }
            Key::PageDown => {
                let next = state.scroll.saturating_add(10).min(last_max_scroll);
                if next != state.scroll {
                    state.scroll = next;
                    dirty = true;
                }
            }
            Key::PageUp => {
                let next = state.scroll.saturating_sub(10);
                if next != state.scroll {
                    state.scroll = next;
                    dirty = true;
                }
            }
            Key::Home => {
                if state.scroll != 0 {
                    state.scroll = 0;
                    dirty = true;
                }
            }
            Key::Help => {
                state.show_help = !state.show_help;
                dirty = true;
            }
            Key::Refresh => {
                data = collect_dashboard(&root, state.full_scan);
                state.scroll = 0;
                dirty = true;
            }
        }
    }

    Ok(exit_ok())
}

/// Collects security, inventory, merge-map, and auth/agent diagnostics in
/// parallel so the terminal dashboard opens quickly even on large repositories.
#[allow(
    clippy::too_many_lines,
    reason = "parallel fan-out gathering four independent local diagnostic sources"
)]
fn collect_dashboard(root: &Path, full_scan: bool) -> DashboardData {
    let started = Instant::now();
    let repo_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| root.display().to_string(), ToOwned::to_owned);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let headless_env = gitgo_mcp::is_headless_env();

    let (check_res, inv, git_bundle, auth_bundle) = std::thread::scope(|s| {
        let check_handle = s.spawn(|| {
            let check_args = CheckArgs {
                path: root.to_path_buf(),
                security: true,
                deps: false,
                api: false,
                specs: None,
                staged: false,
                base: None,
                changeset: None,
                full: full_scan,
                offline: true,
                format: ScanFormat::Text,
                json: false,
                fail_on: CheckFailOn::Block,
                allowlist: Vec::new(),
            };
            crate::check::evaluate(&check_args)
        });

        let inv_handle = s.spawn(|| scan_directory(root, ScanLimits::default()));

        let git_handle = s.spawn(|| {
            let (git_version, git_ok) = check_git_version();
            let mut branch = None;
            let mut snapshots = 0usize;
            let mut config_loaded = RepoConfig::load(root).ok().flatten().is_some();
            let mut branch_map = None;
            let mut map_error = None;

            match Repo::open(root) {
                Ok(repo) => {
                    branch = repo
                        .run(&["symbolic-ref", "--quiet", "--short", "HEAD"])
                        .ok()
                        .filter(gitgo_merge::git::Output::success)
                        .map(|o| o.text())
                        .or_else(|| {
                            repo.run(&["rev-parse", "--short", "--verify", "HEAD"])
                                .ok()
                                .filter(gitgo_merge::git::Output::success)
                                .map(|o| format!("detached@{}", o.text()))
                        });
                    snapshots = snapshot::list(&repo).map_or(0, |l| l.len());
                    let repo_cfg = RepoConfig::load(repo.dir()).ok().flatten();
                    config_loaded = config_loaded || repo_cfg.is_some();
                    let mut policy = Policy::default();
                    if let Some(cfg) = repo_cfg {
                        policy.target = cfg.merge.target;
                        policy.stale_days = cfg.merge.stale_days;
                        policy.exclude_prefixes = cfg.merge.exclude_prefixes;
                    }
                    // If configured target doesn't exist yet, fall back to current
                    // branch (when attached) or the first local branch.
                    if let Ok(bs) = repo.branches()
                        && !bs.iter().any(|b| b.name == policy.target)
                    {
                        if let Some(ref cur) = branch
                            && !cur.starts_with("detached@")
                            && bs.iter().any(|b| b.name == *cur)
                        {
                            policy.target.clone_from(cur);
                        } else if let Some(first) = bs.first() {
                            policy.target.clone_from(&first.name);
                        }
                    }
                    match map::build(
                        &repo,
                        &policy,
                        &MapOptions {
                            pairs: false,
                            budget: Duration::from_secs(10),
                            only: Vec::new(),
                            compute_hunks: false,
                        },
                    ) {
                        Ok(m) => branch_map = Some(m),
                        Err(e) => map_error = Some(e.to_string()),
                    }
                }
                Err(e) => {
                    map_error = Some(e.to_string());
                }
            }
            (
                git_version,
                git_ok,
                branch,
                snapshots,
                config_loaded,
                branch_map,
                map_error,
            )
        });

        let auth_handle = s.spawn(|| {
            let creds = gitgo_mcp::load_account_creds();
            let agent_keys = home
                .as_deref()
                .map(|h| scan_mcp_clients(h, Some(root)).keys)
                .unwrap_or_default();
            let agents = detect_agents(home.as_deref(), Some(root));
            (creds, agent_keys, agents)
        });

        let check_res = check_handle
            .join()
            .unwrap_or_else(|_| Err(CliError::Model("security worker panicked".into())));
        let inv = inv_handle.join().unwrap_or_default();
        let git_bundle = git_handle.join().unwrap_or_else(|_| {
            (
                None,
                false,
                None,
                0,
                false,
                None,
                Some("git worker failed".into()),
            )
        });
        let auth_bundle = auth_handle
            .join()
            .unwrap_or_else(|_| (Ok(None), Vec::new(), Vec::new()));
        (check_res, inv, git_bundle, auth_bundle)
    });

    let (check, check_error) = match check_res {
        Ok(rep) => (Some(rep), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let (git_version, git_ok, branch, snapshots, config_loaded, branch_map, map_error) = git_bundle;
    let (creds_res, agent_keys, agents) = auth_bundle;
    let (shell_auth_source, shell_auth_masked, shell_auth_url, shell_auth_error) = match creds_res {
        Ok(Some(c)) => (
            Some(c.source.as_str().to_owned()),
            Some(gitgo_mcp::mask_key(&c.api_key)),
            Some(c.api_url),
            None,
        ),
        Ok(None) => (None, None, None, None),
        Err(e) => (None, None, None, Some(e)),
    };

    DashboardData {
        root: root.to_path_buf(),
        repo_name,
        branch,
        config_loaded,
        git_version,
        git_ok,
        snapshots,
        headless_env,
        shell_auth_source,
        shell_auth_masked,
        shell_auth_url,
        shell_auth_error,
        agent_keys,
        agents,
        check,
        check_error,
        branch_map,
        map_error,
        inventory: inv,
        elapsed_ms: started.elapsed().as_millis(),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "renders full terminal dashboard header, tab strip, active panel, and footer"
)]
fn render_frame(
    data: &DashboardData,
    state: &UiState,
    cols: usize,
    rows: usize,
    p: Palette,
    interactive: bool,
) -> (String, usize) {
    let w = cols.clamp(40, 220);
    let inner = w - 2;
    let mut out = String::with_capacity(4096);

    // Top border
    let _ = writeln!(out, "{}┌{}┐{}", p.cyan(), "─".repeat(inner), p.reset());

    // Header title bar
    let branch_label = data
        .branch
        .as_deref()
        .map_or_else(|| "no-git".to_owned(), |b| clean(b).into_owned());
    let mode_tag = if state.full_scan {
        "full-tree"
    } else {
        "dirty-scope"
    };
    let title_left = format!(
        " GitGo v{}  •  {}  [{}]  ({mode_tag})",
        env!("CARGO_PKG_VERSION"),
        clean(&data.repo_name),
        branch_label,
    );
    let title_right = format!("{} ms ", data.elapsed_ms);
    let right_w = visible_width(&title_right);
    let left_max = inner.saturating_sub(right_w + 1);
    let left_fit = truncate_chars(&title_left, left_max);
    let gap = inner.saturating_sub(visible_width(&left_fit) + right_w);
    let _ = writeln!(
        out,
        "{}│{}{}{}{}{}{}{}{}{}│{}",
        p.cyan(),
        p.reset(),
        p.bold(),
        left_fit,
        p.reset(),
        " ".repeat(gap),
        p.dim(),
        title_right,
        p.reset(),
        p.cyan(),
        p.reset(),
    );

    // Tab strip (switches to compact labels on narrow terminals so all 5 tabs stay visible)
    let compact_tabs = inner < 74;
    let mut tab_line = String::from(" ");
    for tab in UiTab::ALL {
        let name = if compact_tabs {
            tab.short_title()
        } else {
            tab.title()
        };
        let label = if tab == state.tab && !p.color {
            format!("[{name}]")
        } else {
            format!(" {name} ")
        };
        if tab == state.tab {
            let _ = write!(tab_line, "{}{}{} ", p.bg_tab(), label, p.reset());
        } else {
            let _ = write!(tab_line, "{}{}{} ", p.dim(), label, p.reset());
        }
    }
    write_boxed_line(&mut out, &tab_line, inner, p);
    let _ = writeln!(out, "{}├{}┤{}", p.cyan(), "─".repeat(inner), p.reset());

    // Body lines for active tab
    let body_lines = match state.tab {
        UiTab::Overview => render_overview(data, inner, p),
        UiTab::Security => render_security(data, inner, p),
        UiTab::Merge => render_merge(data, inner, p),
        UiTab::Apis => render_apis(data, inner, p),
        UiTab::Auth => render_auth(data, inner, p),
    };

    // Frame chrome rows: 4 header (top, title, tabs, divider) + footer divider (1)
    // + footer lines (1 or 3) + bottom border (1) = 7 (or 9 with help).
    let chrome_rows = if state.show_help { 9 } else { 7 };
    let body_budget = if interactive {
        rows.saturating_sub(chrome_rows).max(4)
    } else {
        body_lines.len().clamp(10, 48)
    };
    let max_scroll = body_lines.len().saturating_sub(body_budget);
    let start = state.scroll.min(max_scroll);
    let end = (start + body_budget).min(body_lines.len());

    for line in &body_lines[start..end] {
        write_boxed_line(&mut out, line, inner, p);
    }
    if interactive {
        for _ in (end - start)..body_budget {
            write_boxed_line(&mut out, "", inner, p);
        }
    }

    // Footer bar
    let _ = writeln!(out, "{}├{}┤{}", p.cyan(), "─".repeat(inner), p.reset());
    let scroll_info = if body_lines.len() > body_budget {
        format!("lines {}-{}/{}", start + 1, end, body_lines.len())
    } else {
        format!("{} lines", body_lines.len())
    };
    let footer = if interactive {
        format!(
            " [1-5/Tab] Switch  [j/k/↑↓] Scroll  [r] Refresh  [?] Help  [q] Quit   ({scroll_info})"
        )
    } else if body_lines.len() > body_budget {
        format!(
            " Snapshot ({}, {scroll_info}) • Interactive: `gitgo ui` • --tab overview|security|merge|apis|auth",
            state.tab.title()
        )
    } else {
        format!(
            " Snapshot ({}) • Interactive: `gitgo ui` • Tabs: --tab overview|security|merge|apis|auth",
            state.tab.title()
        )
    };
    write_boxed_line(
        &mut out,
        &format!("{}{}{}", p.dim(), footer, p.reset()),
        inner,
        p,
    );
    if state.show_help {
        write_boxed_line(
            &mut out,
            &format!(
                " {}Keys:{} 1=Overview 2=Security 3=Merge 4=APIs 5=Auth | PgUp/PgDn/Home | Headless: `gitgo ui --once`",
                p.bold(),
                p.reset()
            ),
            inner,
            p,
        );
        write_boxed_line(
            &mut out,
            &format!(
                " {}CLI:{}  `gitgo check --full --offline` | `gitgo merge status` | `gitgo auth login --headless`",
                p.bold(),
                p.reset()
            ),
            inner,
            p,
        );
    }
    if interactive {
        // Omit trailing newline on the final row so the terminal does not
        // scroll row 1 (`┌──┐`) off the top of an exact-height viewport.
        let _ = write!(out, "{}└{}┘{}", p.cyan(), "─".repeat(inner), p.reset());
    } else {
        let _ = writeln!(out, "{}└{}┘{}", p.cyan(), "─".repeat(inner), p.reset());
    }
    (out, max_scroll)
}

#[allow(
    clippy::too_many_lines,
    reason = "renders repository, health summary, and tailored next-steps overview sections"
)]
fn render_overview(data: &DashboardData, inner: usize, p: Palette) -> Vec<String> {
    let mut lines = Vec::new();
    let root_str = clean(&data.root.display().to_string()).into_owned();
    lines.push(format!(" {}REPOSITORY{}", p.bold(), p.reset()));
    lines.push(format!(
        "   Path:      {}",
        truncate_chars(&root_str, inner.saturating_sub(15))
    ));
    let git_label = match (&data.git_version, data.git_ok) {
        (Some(v), true) => format!("{}ok ({}){}", p.green(), clean(v), p.reset()),
        (Some(v), false) => format!(
            "{}outdated ({}, need 2.42+){}",
            p.yellow(),
            clean(v),
            p.reset()
        ),
        (None, _) => format!("{}not found{}", p.red(), p.reset()),
    };
    let cfg_label = if data.config_loaded {
        format!("{}loaded (.gitgo/config.toml){}", p.green(), p.reset())
    } else {
        format!(
            "{}defaults (run `gitgo init` to customize){}",
            p.dim(),
            p.reset()
        )
    };
    lines.push(format!(
        "   Git:       {git_label}   •   Config: {cfg_label}"
    ));
    lines.push(format!(
        "   Files:     {} tracked/scanned ({})   •   Snapshots: {}",
        data.inventory.files,
        format_bytes(data.inventory.bytes),
        data.snapshots
    ));
    lines.push(String::new());

    // Health summary cards
    lines.push(format!(" {}HEALTH SUMMARY{}", p.bold(), p.reset()));
    if let Some(ref rep) = data.check {
        let status = if rep.blocking > 0 {
            format!("{}{} blocking{}", p.red(), rep.blocking, p.reset())
        } else if rep.warnings > 0 {
            format!("{}{} warning(s){}", p.yellow(), rep.warnings, p.reset())
        } else {
            format!("{}clean (0 blocking, 0 warnings){}", p.green(), p.reset())
        };
        lines.push(format!(
            "   Security:  {status}  ({} scanned, offline)",
            plural(rep.files_scanned, "file", "files")
        ));
    } else if let Some(ref err) = data.check_error {
        lines.push(format!(
            "   Security:  {}error: {}{}",
            p.red(),
            clean(err),
            p.reset()
        ));
    }

    if let Some(ref m) = data.branch_map {
        let clean_n = m
            .branches
            .iter()
            .filter(|b| b.state == State::Clean)
            .count();
        let conflict_n = m
            .branches
            .iter()
            .filter(|b| b.state == State::Conflicts)
            .count();
        let merged_n = m
            .branches
            .iter()
            .filter(|b| b.state == State::Merged)
            .count();
        let dirty_wt = m.dirty_worktrees.len();
        let overlaps = m.dirty_overlaps.len();
        lines.push(format!(
            "   Merge:     target `{}` — {}{} clean{}, {}{}{}, {} merged | {} ({} dirty, {})",
            clean(&m.target),
            p.green(),
            clean_n,
            p.reset(),
            if conflict_n > 0 { p.red() } else { p.dim() },
            plural(conflict_n, "conflict", "conflicts"),
            p.reset(),
            merged_n,
            plural(m.worktrees.len(), "worktree", "worktrees"),
            dirty_wt,
            plural(overlaps, "overlap", "overlaps"),
        ));
    } else if let Some(ref err) = data.map_error {
        lines.push(format!(
            "   Merge:     {}unavailable ({}){}",
            p.dim(),
            clean(err),
            p.reset()
        ));
    }

    let vendor_names: Vec<String> = data
        .inventory
        .vendors
        .iter()
        .take(8)
        .map(|v| clean(&v.vendor).into_owned())
        .collect();
    let vendor_line = if vendor_names.is_empty() {
        "none detected".to_owned()
    } else if data.inventory.vendors.len() > vendor_names.len() {
        format!(
            "{} (+{} more)",
            vendor_names.join(", "),
            data.inventory.vendors.len() - vendor_names.len()
        )
    } else {
        vendor_names.join(", ")
    };
    lines.push(format!(
        "   APIs/Deps: {}, {} | vendors: {}",
        plural(data.inventory.manifests.len(), "manifest", "manifests"),
        plural(data.inventory.packages.len(), "package", "packages"),
        vendor_line
    ));

    let auth_summary =
        if let (Some(src), Some(masked)) = (&data.shell_auth_source, &data.shell_auth_masked) {
            format!("{}connected{} ({masked} via {src})", p.green(), p.reset())
        } else if let Some(first) = data.agent_keys.first() {
            format!(
                "{}in {} only{} ({}) — run `gitgo auth login --from-agent`",
                p.yellow(),
                first.source,
                p.reset(),
                gitgo_mcp::mask_key(&first.api_key),
            )
        } else {
            format!(
                "{}not connected{} — run `gitgo auth login`",
                p.dim(),
                p.reset()
            )
        };
    let registered_agents = data
        .agents
        .iter()
        .filter(|a| a.gitgo_mcp_registered)
        .count();
    lines.push(format!(
        "   Account:   {auth_summary} | MCP agents: {registered_agents}/{}",
        data.agents.len()
    ));
    lines.push(String::new());

    // Actionable next steps
    lines.push(format!(" {}RECOMMENDED NEXT STEPS{}", p.bold(), p.reset()));
    let mut tips = Vec::new();
    if let Some(ref rep) = data.check
        && rep.blocking > 0
    {
        tips.push(format!(
            "Press [2] Security to inspect {} blocking finding(s) before committing.",
            rep.blocking
        ));
    }
    if let Some(ref m) = data.branch_map {
        if !m.dirty_overlaps.is_empty() {
            tips.push(format!(
                "Press [3] Merge to review {} cross-worktree file overlap(s).",
                m.dirty_overlaps.len()
            ));
        }
        let clean_n = m
            .branches
            .iter()
            .filter(|b| b.state == State::Clean)
            .count();
        if clean_n > 0 {
            tips.push(format!(
                "{} ready to land — run `gitgo merge train --dry-run` to preview.",
                plural(clean_n, "clean branch is", "clean branches are")
            ));
        }
    }
    if data.shell_auth_source.is_none() && !data.agent_keys.is_empty() {
        tips.push(
            "Run `gitgo auth login --from-agent` to connect this shell using your existing agent key."
                .to_owned(),
        );
    } else if data.shell_auth_source.is_none() {
        tips.push(
            "Run `gitgo auth login` (or `--headless --api-key-stdin` over SSH) to connect GitGo Cloud."
                .to_owned(),
        );
    }
    if !data.config_loaded {
        tips.push(
            "Run `gitgo init` to create `.gitgo/config.toml` and take a safety snapshot."
                .to_owned(),
        );
    }
    if tips.is_empty() {
        tips.push(
            "Everything looks healthy. Press [2]-[5] to drill into any subsystem.".to_owned(),
        );
    }
    for tip in tips {
        lines.push(format!(
            "   • {}",
            truncate_chars(&tip, inner.saturating_sub(6))
        ));
    }
    lines
}

fn render_security(data: &DashboardData, inner: usize, p: Palette) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(ref rep) = data.check else {
        lines.push(format!(
            " {}Security check unavailable:{} {}",
            p.red(),
            p.reset(),
            clean(data.check_error.as_deref().unwrap_or("unknown error"))
        ));
        return lines;
    };
    lines.push(format!(
        " {}SECURITY CHECK{} ({} scanned • {}{} blocking{} • {}{} warnings{})",
        p.bold(),
        p.reset(),
        plural(rep.files_scanned, "file", "files"),
        if rep.blocking > 0 { p.red() } else { p.green() },
        rep.blocking,
        p.reset(),
        if rep.warnings > 0 {
            p.yellow()
        } else {
            p.dim()
        },
        rep.warnings,
        p.reset(),
    ));
    lines.push(String::new());
    if rep.findings.is_empty() {
        lines.push(format!(
            "   {}✓ No blocking findings or warnings in this scope.{}",
            p.green(),
            p.reset()
        ));
        lines.push(format!(
            "   {}Tip: run `gitgo ui --full` or `gitgo check --full --offline` to audit every file in the tree.{}",
            p.dim(),
            p.reset()
        ));
    } else {
        for f in &rep.findings {
            let (sev_color, sev_tag) = match f.severity {
                SecSeverity::Block => (p.red(), "BLOCK"),
                SecSeverity::Warn => (p.yellow(), "WARN "),
            };
            let loc = format!("{}:{}", clean(&f.path), f.line);
            let header = format!(
                " {sev_color}[{sev_tag}]{} {} ({})",
                p.reset(),
                loc,
                clean(&f.rule_code)
            );
            lines.push(header);
            let detail = format!("{} — {}", clean(&f.title), clean(&f.detail));
            lines.push(format!(
                "         {}",
                truncate_chars(&detail, inner.saturating_sub(10))
            ));
        }
    }
    if !rep.notes.is_empty() {
        lines.push(String::new());
        lines.push(format!(" {}NOTES{}", p.bold(), p.reset()));
        for note in rep.notes.iter().take(8) {
            lines.push(format!(
                "   • {}",
                truncate_chars(&clean(note), inner.saturating_sub(6))
            ));
        }
    }
    lines
}

#[allow(
    clippy::too_many_lines,
    reason = "renders branches, worktrees, and dirty overlaps tables for the merge panel"
)]
fn render_merge(data: &DashboardData, inner: usize, p: Palette) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(ref m) = data.branch_map else {
        lines.push(format!(
            " {}Merge map unavailable:{} {}",
            p.yellow(),
            p.reset(),
            clean(data.map_error.as_deref().unwrap_or("not a git repository"))
        ));
        return lines;
    };
    lines.push(format!(
        " {}MERGE TRAIN & WORKTREES{}  target: {}  ({}, {}, {})",
        p.bold(),
        p.reset(),
        clean(&m.target),
        plural(m.branches.len(), "branch", "branches"),
        plural(m.worktrees.len(), "worktree", "worktrees"),
        plural(m.dirty_overlaps.len(), "dirty overlap", "dirty overlaps"),
    ));
    lines.push(String::new());

    lines.push(format!(" {}BRANCHES{}", p.bold(), p.reset()));
    if m.branches.is_empty() {
        lines.push(format!(
            "   {}No local branches other than `{}`.{}",
            p.dim(),
            clean(&m.target),
            p.reset()
        ));
    } else {
        for b in &m.branches {
            let (color, badge) = match &b.state {
                State::Clean => (p.green(), "CLEAN    "),
                State::Conflicts => (p.red(), "CONFLICTS"),
                State::Merged => (p.dim(), "MERGED   "),
                State::Uncommitted => (p.yellow(), "DIRTY    "),
                State::Unrelated => (p.yellow(), "UNRELATED"),
                State::Excluded { .. } => (p.dim(), "EXCLUDED "),
            };
            let ab = format!("+{} -{}", b.ahead, b.behind);
            let stale_tag = if b.stale { " [stale]" } else { "" };
            let name_fit = truncate_chars(&clean(&b.name), 28);
            let subj_budget = inner.saturating_sub(54);
            let subj_fit = truncate_chars(&clean(&b.subject), subj_budget);
            lines.push(format!(
                "   {color}{badge}{} {:<28} {:>9}{stale_tag}  {}",
                p.reset(),
                name_fit,
                ab,
                subj_fit
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        " {}WORKTREES ({} total, {} dirty){}",
        p.bold(),
        m.worktrees.len(),
        m.dirty_worktrees.len(),
        p.reset()
    ));
    for wt in &m.worktrees {
        let label = wt
            .branch
            .as_deref()
            .map_or_else(|| "(detached)".to_owned(), |b| clean(b).into_owned());
        let state = if let Some(ref err) = wt.error {
            format!(
                "{}error: {}{}",
                p.red(),
                truncate_chars(&clean(err), 17),
                p.reset()
            )
        } else if wt.total_dirty_files > 0 {
            format!(
                "{}{} dirty{} (S:{} M:{} U:{})",
                p.yellow(),
                wt.total_dirty_files,
                p.reset(),
                wt.counts.staged,
                wt.counts.modified,
                wt.counts.untracked
            )
        } else {
            format!("{}clean{}", p.green(), p.reset())
        };
        let path_fit = truncate_chars(&clean(&wt.path), inner.saturating_sub(52));
        lines.push(format!(
            "   {} {} {}",
            pad_visible(&truncate_chars(&label, 24), 24),
            pad_visible(&state, 24),
            path_fit
        ));
    }

    if !m.dirty_overlaps.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            " {}TOP DIRTY OVERLAPS ({} total){}",
            p.bold(),
            m.dirty_overlaps.len(),
            p.reset()
        ));
        for ov in m.dirty_overlaps.iter().take(15) {
            let holders = ov
                .holders
                .iter()
                .map(|h| clean(h).into_owned())
                .collect::<Vec<_>>()
                .join(", ");
            let row = format!("{}  ←  {}", clean(&ov.file), holders);
            lines.push(format!(
                "   • {}",
                truncate_chars(&row, inner.saturating_sub(6))
            ));
        }
    }
    lines
}

fn render_apis(data: &DashboardData, inner: usize, p: Palette) -> Vec<String> {
    let mut lines = Vec::new();
    let inv = &data.inventory;
    lines.push(format!(
        " {}EXTERNAL APIS & DEPENDENCIES{}  ({} vendors • {} manifests • {} packages)",
        p.bold(),
        p.reset(),
        inv.vendors.len(),
        inv.manifests.len(),
        inv.packages.len(),
    ));
    lines.push(String::new());

    lines.push(format!(" {}DETECTED VENDOR APIS{}", p.bold(), p.reset()));
    if inv.vendors.is_empty() {
        lines.push(format!(
            "   {}No external API vendors detected.{}",
            p.dim(),
            p.reset()
        ));
    } else {
        for v in &inv.vendors {
            let ev = v
                .evidence
                .iter()
                .take(3)
                .map(|e| clean(e).into_owned())
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "   {}{:<16}{} {:<18} {}",
                p.cyan(),
                truncate_chars(&clean(&v.vendor), 16),
                p.reset(),
                format!("{} file(s), {} ref(s)", v.source_files, v.mentions),
                truncate_chars(&ev, inner.saturating_sub(40))
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!(" {}LANGUAGES{}", p.bold(), p.reset()));
    for lang in inv.languages.iter().take(10) {
        lines.push(format!(
            "   {:<18} {:>6} files   {:>8} lines   {:>10}",
            truncate_chars(&clean(&lang.name), 18),
            lang.files,
            lang.lines,
            format_bytes(lang.bytes)
        ));
    }

    lines.push(String::new());
    lines.push(format!(" {}MANIFESTS & LOCKFILES{}", p.bold(), p.reset()));
    if inv.manifests.is_empty() {
        lines.push(format!(
            "   {}No supported manifests found.{}",
            p.dim(),
            p.reset()
        ));
    } else {
        for m in inv.manifests.iter().take(15) {
            let kind = if m.lockfile { "lockfile" } else { "manifest" };
            lines.push(format!(
                "   {:<10} {:<10} {:>5} deps   {}",
                m.ecosystem.as_str(),
                kind,
                m.dependencies.len(),
                truncate_chars(&clean(&m.path), inner.saturating_sub(36))
            ));
        }
    }
    lines
}

fn render_auth(data: &DashboardData, inner: usize, p: Palette) -> Vec<String> {
    let mut lines = Vec::new();
    let env_tag = if data.headless_env {
        format!("{}headless / SSH / CI detected{}", p.yellow(), p.reset())
    } else {
        format!("{}local interactive workstation{}", p.green(), p.reset())
    };
    lines.push(format!(
        " {}GITGO CLOUD AUTH & CODING AGENTS{}  ({env_tag})",
        p.bold(),
        p.reset()
    ));
    lines.push(String::new());

    lines.push(format!(" {}SHELL CREDENTIALS{}", p.bold(), p.reset()));
    if let (Some(src), Some(masked), Some(url)) = (
        &data.shell_auth_source,
        &data.shell_auth_masked,
        &data.shell_auth_url,
    ) {
        lines.push(format!(
            "   Status:  {}connected{} (from {src})",
            p.green(),
            p.reset()
        ));
        lines.push(format!("   API:     {}", clean(url)));
        lines.push(format!("   Key:     {masked}"));
    } else if let Some(ref err) = data.shell_auth_error {
        lines.push(format!(
            "   Status:  {}error{} — {}",
            p.red(),
            p.reset(),
            clean(err)
        ));
    } else {
        lines.push(format!(
            "   Status:  {}not configured in this shell{}",
            p.yellow(),
            p.reset()
        ));
        if !data.agent_keys.is_empty() {
            let first = &data.agent_keys[0];
            lines.push(format!(
                "   Quick fix: run `gitgo auth login --from-agent` (imports {} key {})",
                first.source,
                gitgo_mcp::mask_key(&first.api_key)
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        " {}HEADLESS / TERMINAL LOGIN COMMANDS{}",
        p.bold(),
        p.reset()
    ));
    lines.push("   • Interactive:   gitgo auth login".to_owned());
    lines.push("   • From agent:    gitgo auth login --from-agent".to_owned());
    lines.push("   • Headless/SSH:  printf '%s\\n' \"$KEY\" | gitgo auth login --api-key-stdin --storage file".to_owned());
    lines.push("   • Env/CI:        export GITGO_API_KEY=ak_... && gitgo auth status".to_owned());

    lines.push(String::new());
    lines.push(format!(
        " {}CODING AGENT MCP REGISTRATIONS{}",
        p.bold(),
        p.reset()
    ));
    for a in &data.agents {
        let status = if a.gitgo_mcp_registered {
            format!("{}✓ registered{}", p.green(), p.reset())
        } else if a.detected {
            format!("{}○ installed (not registered){}", p.yellow(), p.reset())
        } else {
            format!("{}· not detected{}", p.dim(), p.reset())
        };
        lines.push(format!(
            "   {:<16} {} {}",
            a.agent,
            pad_visible(&status, 30),
            truncate_chars(&clean(&a.config_path), inner.saturating_sub(51))
        ));
    }
    lines
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = (bytes % MIB) * 10 / MIB;
        format!("{whole}.{tenths} MiB")
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = (bytes % KIB) * 10 / KIB;
        format!("{whole}.{tenths} KiB")
    } else {
        format!("{bytes} B")
    }
}

fn write_boxed_line(out: &mut String, content: &str, inner: usize, p: Palette) {
    let vis = visible_width(content);
    let fitted = if vis > inner {
        truncate_ansi(content, inner)
    } else {
        content.to_owned()
    };
    let pad = inner.saturating_sub(visible_width(&fitted));
    let _ = writeln!(
        out,
        "{}│{}{}{}{}{}│{}",
        p.cyan(),
        p.reset(),
        fitted,
        p.reset(),
        " ".repeat(pad),
        p.cyan(),
        p.reset()
    );
}

/// Approximate terminal cell width of a Unicode scalar value without external
/// crates: 0 for combining/zero-width marks, 2 for East Asian Wide/Fullwidth
/// and Emoji blocks, 1 otherwise.
const fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if cp < 0x20 || (cp >= 0x7f && cp < 0xa0) {
        return 0;
    }
    // Combining marks, variation selectors, zero-width joiners/spaces.
    if matches!(
        cp,
        0x0300..=0x036f
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x200b..=0x200f
            | 0x2060..=0x206f
            | 0x20d0..=0x20ff
            | 0xfe00..=0xfe0f
            | 0xfe20..=0xfe2f
            | 0xfeff
            | 0xe0100..=0xe01ef
    ) {
        return 0;
    }
    // East Asian Wide / Fullwidth and common Emoji ranges.
    if matches!(
        cp,
        0x1100..=0x115f
            | 0x231a..=0x231b
            | 0x2329..=0x232a
            | 0x23e9..=0x23f3
            | 0x23f8..=0x23fa
            | 0x25fd..=0x25fe
            | 0x2600..=0x27bf
            | 0x2b50
            | 0x2b55
            | 0x2e80..=0x303e
            | 0x3040..=0xa4cf
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe6f
            | 0xff01..=0xff60
            | 0xffe0..=0xffe6
            | 0x1f300..=0x1faff
            | 0x20000..=0x3fffd
    ) {
        return 2;
    }
    1
}

fn is_csi_final(ch: char) -> bool {
    ('@'..='~').contains(&ch)
}

fn visible_width(s: &str) -> usize {
    let mut width = 0usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if let Some(next) = chars.next()
                && next == '['
            {
                for c in chars.by_ref() {
                    if is_csi_final(c) {
                        break;
                    }
                }
            }
            continue;
        }
        width += char_display_width(ch);
    }
    width
}

fn pad_visible(s: &str, width: usize) -> String {
    let vis = visible_width(s);
    if vis >= width {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(width - vis))
    }
}

fn truncate_chars(s: &str, max_cells: usize) -> String {
    if max_cells == 0 {
        return String::new();
    }
    if visible_width(s) <= max_cells {
        return s.to_owned();
    }
    if max_cells == 1 {
        return "…".to_owned();
    }
    let limit = max_cells - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = char_display_width(ch);
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn truncate_ansi(s: &str, max_visible: usize) -> String {
    if max_visible == 0 {
        return String::new();
    }
    let limit = max_visible.saturating_sub(1);
    let mut out = String::with_capacity(s.len());
    let mut vis = 0usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            out.push(ch);
            if let Some(next) = chars.next() {
                out.push(next);
                if next == '[' {
                    for c in chars.by_ref() {
                        out.push(c);
                        if is_csi_final(c) {
                            break;
                        }
                    }
                }
            }
            continue;
        }
        let w = char_display_width(ch);
        if vis + w > limit {
            out.push('…');
            break;
        }
        out.push(ch);
        vis += w;
    }
    out
}

fn read_key(stdin: &mut impl Read, fast_eof_count: &mut u8) -> Key {
    let mut first = [0u8; 1];
    let started = Instant::now();
    match stdin.read(&mut first) {
        Ok(0) => {
            // With `stty min 0 time 2` (200ms timeout), a genuine timeout waits
            // ~200ms, while a closed PTY / SSH EOF returns Ok(0) immediately.
            if started.elapsed() < Duration::from_millis(25) {
                *fast_eof_count = fast_eof_count.saturating_add(1);
                if *fast_eof_count >= 3 {
                    return Key::Quit;
                }
            } else {
                *fast_eof_count = 0;
            }
            Key::Tick
        }
        Ok(_) => {
            *fast_eof_count = 0;
            decode_key_bytes(first[0], stdin)
        }
        Err(_) => Key::Quit,
    }
}

fn decode_key_bytes(b: u8, rest: &mut impl Read) -> Key {
    match b {
        b'q' | b'Q' | 3 | 4 => Key::Quit,
        b'\t' | b'l' | b'L' => Key::TabNext,
        b'1' => Key::SelectTab(UiTab::Overview),
        b'2' => Key::SelectTab(UiTab::Security),
        b'3' => Key::SelectTab(UiTab::Merge),
        b'4' => Key::SelectTab(UiTab::Apis),
        b'5' => Key::SelectTab(UiTab::Auth),
        b'j' | b'J' => Key::Down,
        b'k' | b'K' => Key::Up,
        b'h' | b'H' => Key::TabPrev,
        b'g' => Key::Home,
        b'r' | b'R' => Key::Refresh,
        b'?' => Key::Help,
        0x1b => {
            let mut next = [0u8; 1];
            if rest.read(&mut next).ok() != Some(1) {
                return Key::Quit;
            }
            match next[0] {
                b'O' => {
                    // SS3 sequences (`Home`, `End`, application-mode arrows, F1-F4).
                    let mut final_b = [0u8; 1];
                    if rest.read(&mut final_b).ok() != Some(1) {
                        return Key::Other;
                    }
                    match final_b[0] {
                        b'A' => Key::Up,
                        b'B' => Key::Down,
                        b'C' => Key::TabNext,
                        b'D' => Key::TabPrev,
                        b'H' => Key::Home,
                        _ => Key::Other,
                    }
                }
                b'[' => {
                    // Drain full CSI sequence (`0x20..=0x3f` params until `0x40..=0x7e` final byte)
                    // so multi-byte sequences (e.g. `\x1b[1;5A`, `\x1b[15~`) never leak digits as hotkeys.
                    let mut seq = Vec::with_capacity(8);
                    for _ in 0..16 {
                        let mut byte = [0u8; 1];
                        if rest.read(&mut byte).ok() != Some(1) {
                            break;
                        }
                        seq.push(byte[0]);
                        if (0x40..=0x7e).contains(&byte[0]) {
                            break;
                        }
                    }
                    match seq.as_slice() {
                        [b'A'] => Key::Up,
                        [b'B'] => Key::Down,
                        [b'C'] => Key::TabNext,
                        [b'D' | b'Z'] => Key::TabPrev,
                        [b'H'] | [b'1' | b'7', b'~'] => Key::Home,
                        [b'5', b'~'] => Key::PageUp,
                        [b'6', b'~'] => Key::PageDown,
                        _ => Key::Other,
                    }
                }
                // `Alt+<char>` or other ESC prefix: never accidentally quit.
                _ => Key::Other,
            }
        }
        _ => Key::Other,
    }
}

fn terminal_size() -> Option<(usize, usize)> {
    let out = Command::new("stty")
        .arg("size")
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    let rows: usize = parts.next()?.parse().ok()?;
    let cols: usize = parts.next()?.parse().ok()?;
    if rows == 0 || cols == 0 {
        return None;
    }
    Some((cols, rows))
}

struct TerminalGuard {
    saved_stty: Option<String>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        let saved = Command::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty());
        // Use cbreak (`-icanon -echo`) rather than `raw` so kernel `opost`/`onlcr`
        // (preventing stair-stepping) and `isig` (`Ctrl-C` signal delivery) remain intact.
        let ok = Command::new("stty")
            .args(["-icanon", "-echo", "min", "0", "time", "2"])
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            if let Some(ref prev) = saved {
                let _ = Command::new("stty")
                    .arg(prev)
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            return Err(io::Error::other("stty -icanon -echo failed"));
        }
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\x1b[?1049h\x1b[?25l");
        let _ = stdout.flush();
        Ok(Self { saved_stty: saved })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout().lock();
        let _ = write!(stdout, "\x1b[?25h\x1b[?1049l");
        let _ = stdout.flush();
        drop(stdout);
        let arg = self.saved_stty.as_deref().unwrap_or("sane");
        let _ = Command::new("stty")
            .arg(arg)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(test)]
mod tests {
    use gitgo_sec::Finding;

    use super::*;

    fn sample_data() -> DashboardData {
        DashboardData {
            root: PathBuf::from("/tmp/sample-repo"),
            repo_name: "sample-repo".to_owned(),
            branch: Some("main\x1b[31m-evil".to_owned()),
            config_loaded: true,
            git_version: Some("2.45.0".to_owned()),
            git_ok: true,
            snapshots: 2,
            headless_env: true,
            shell_auth_source: None,
            shell_auth_masked: None,
            shell_auth_url: None,
            shell_auth_error: None,
            agent_keys: Vec::new(),
            agents: Vec::new(),
            check: Some(crate::check::CheckReport::sample_for_tui_test(vec![
                Finding {
                    rule_code: "sec:secret_content".to_owned(),
                    pattern_key: "secret_content".to_owned(),
                    severity: SecSeverity::Block,
                    path: "src/app.ts".to_owned(),
                    line: 42,
                    title: "Hardcoded secret\x1b[2J".to_owned(),
                    detail: "redacted".to_owned(),
                },
            ])),
            check_error: None,
            branch_map: None,
            map_error: Some("not a git repo".to_owned()),
            inventory: RepoInventory::default(),
            elapsed_ms: 42,
        }
    }

    #[test]
    fn renders_all_tabs_cleanly_without_ansi_when_no_color() {
        let mut data = sample_data();
        data.branch = Some("feat/🚀-日本語\x1b[31m-evil".to_owned());
        for color in [false, true] {
            let palette = Palette { color };
            for width in [44usize, 64, 80, 100, 140] {
                for tab in UiTab::ALL {
                    let state = UiState {
                        tab,
                        scroll: 0,
                        show_help: true,
                        full_scan: false,
                    };
                    let (frame, _) = render_frame(&data, &state, width, 30, palette, false);
                    assert!(frame.contains("GitGo v"), "missing header on {tab:?}");
                    if !color {
                        assert!(
                            !frame.contains('\x1b'),
                            "no_color output must strip all ANSI escapes (including injected repo text): {frame}"
                        );
                    }
                    for (line_idx, line) in frame.lines().enumerate() {
                        assert_eq!(
                            visible_width(line),
                            width,
                            "border width mismatch on {tab:?} color={color} width={width} line {}: {line:?}",
                            line_idx + 1
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn interactive_frame_matches_exact_viewport_rows_without_trailing_newline() {
        let data = sample_data();
        let palette = Palette { color: true };
        for show_help in [false, true] {
            let state = UiState {
                tab: UiTab::Overview,
                scroll: 0,
                show_help,
                full_scan: false,
            };
            let (frame, _) = render_frame(&data, &state, 90, 24, palette, true);
            assert!(
                !frame.ends_with('\n'),
                "interactive frame must omit final newline so row 1 does not scroll off-screen"
            );
            assert_eq!(frame.lines().count(), 24);
        }
    }

    #[test]
    fn pad_visible_ignores_ansi_sequences() {
        let colored = "\x1b[32m✓ registered\x1b[0m";
        let padded = pad_visible(colored, 20);
        assert_eq!(visible_width(&padded), 20);
        assert!(padded.starts_with(colored));
    }

    #[test]
    fn decodes_navigation_ss3_modified_csi_and_eof_safely() {
        let mut empty = io::Cursor::new(Vec::<u8>::new());
        assert_eq!(decode_key_bytes(b'q', &mut empty), Key::Quit);
        assert_eq!(
            decode_key_bytes(b'3', &mut empty),
            Key::SelectTab(UiTab::Merge)
        );
        assert_eq!(decode_key_bytes(b'\t', &mut empty), Key::TabNext);
        assert_eq!(decode_key_bytes(b'r', &mut empty), Key::Refresh);

        // Standalone Esc quits, whereas Alt+x and SS3 Home/arrows must NOT quit.
        let mut bare_esc = io::Cursor::new(Vec::<u8>::new());
        assert_eq!(decode_key_bytes(0x1b, &mut bare_esc), Key::Quit);
        let mut alt_x = io::Cursor::new(b"x".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut alt_x), Key::Other);
        let mut ss3_home = io::Cursor::new(b"OH".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut ss3_home), Key::Home);
        let mut ss3_up = io::Cursor::new(b"OA".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut ss3_up), Key::Up);

        // Standard CSI arrows & Shift-Tab
        let mut up = io::Cursor::new(b"[A".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut up), Key::Up);
        let mut down = io::Cursor::new(b"[B".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut down), Key::Down);
        let mut shift_tab = io::Cursor::new(b"[Z".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut shift_tab), Key::TabPrev);

        // Multi-byte modified CSI (`\x1b[1;5A` followed by `q`): must drain `;5A`
        // completely without leaking `5` as SelectTab(Auth)!
        let mut mod_csi = io::Cursor::new(b"[1;5Aq".to_vec());
        assert_eq!(decode_key_bytes(0x1b, &mut mod_csi), Key::Other);
        let mut next = [0u8; 1];
        assert_eq!(mod_csi.read(&mut next).unwrap(), 1);
        assert_eq!(next[0], b'q');

        // Repeated immediate 0-byte reads (closed PTY / EOF) must terminate with Key::Quit.
        let mut eof_stream = io::Cursor::new(Vec::<u8>::new());
        let mut fast_eof = 0u8;
        assert_eq!(read_key(&mut eof_stream, &mut fast_eof), Key::Tick);
        assert_eq!(read_key(&mut eof_stream, &mut fast_eof), Key::Tick);
        assert_eq!(read_key(&mut eof_stream, &mut fast_eof), Key::Quit);
    }

    #[test]
    fn truncate_chars_handles_multibyte_and_wide_chars_safely() {
        assert_eq!(truncate_chars("héllo 🌍 world", 6), "héllo…");
        let trunc_10 = truncate_chars("feat/🚀-日本語", 10);
        assert_eq!(trunc_10, "feat/🚀-…");
        assert!(visible_width(&trunc_10) <= 10);
        let trunc_11 = truncate_chars("feat/🚀-日本語", 11);
        assert_eq!(trunc_11, "feat/🚀-日…");
        assert_eq!(visible_width(&trunc_11), 11);
        assert_eq!(truncate_chars("short", 10), "short");
    }
}
