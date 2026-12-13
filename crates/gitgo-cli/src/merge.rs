//! `gitgo merge`: keep many branches merging into one target without losing
//! work. See the `gitgo-merge` crate for what each step checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use gitgo_merge::holds::{Holds, short_name};
use gitgo_merge::map::{self, MapOptions, State};
use gitgo_merge::resolve::{self, FinishOptions, Pick, Prepared};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};
use gitgo_merge::train::{self, Outcome, TargetMove, TrainOptions};
use gitgo_merge::{Error, Policy, Repo};

use crate::render::plural;

// Everything printed here may carry repository text (paths, commit subjects,
// branch names): print it with control and invisible characters escaped.
//
// A failed write never panics: `std::println!` panics when the reader has
// gone (`gitgo merge train | head`, a closed pipe), and by then a train may
// already have moved the target, so the exit status comes from the work. A
// closed pipe is the reader's choice and is ignored; any other failure (a
// full disk under `--json > file`) is remembered and turns a clean exit into
// exit 2, so a cut-off report is never taken as complete.
macro_rules! println {
    () => { out("\n") };
    ($($t:tt)*) => { out(&format!("{}\n", gitgo_merge::visible(&format!($($t)*)))) };
}
macro_rules! print {
    ($($t:tt)*) => { out(&gitgo_merge::visible(&format!($($t)*))) };
}
macro_rules! eprintln {
    ($($t:tt)*) => { err(&format!("{}\n", gitgo_merge::visible(&format!($($t)*)))) };
}

static OUTPUT_FAILED: std::sync::OnceLock<std::io::Error> = std::sync::OnceLock::new();

fn out(text: &str) {
    use std::io::Write as _;
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        let _ = OUTPUT_FAILED.set(e);
    }
}

fn err(text: &str) {
    use std::io::Write as _;
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

pub(crate) fn out_text(text: &str) {
    out(&gitgo_merge::visible(text));
}

pub(crate) fn out_err(text: &str) {
    err(&gitgo_merge::visible(text));
}

pub(crate) fn print_json_value<T: serde::Serialize>(v: &T) -> Result<(), Error> {
    print_json(v)
}

#[derive(Debug, Args)]
pub(crate) struct MergeArgs {
    /// The repository (any directory inside it).
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,
    /// The branch everything merges into (defaults to `.gitgo/config.toml` `merge.target`, or `main`).
    #[arg(long, global = true, env = "GITGO_MERGE_TARGET")]
    target: Option<String>,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Output format: text or json (`--format json` is equivalent to `--json`).
    #[arg(long, global = true, value_enum, conflicts_with = "json")]
    format: Option<crate::Format>,
    #[command(subcommand)]
    command: MergeCommand,
}

impl MergeArgs {
    pub(crate) fn wants_json(&self) -> bool {
        self.json || self.format == Some(crate::Format::Json)
    }
}

/// How the commands fit together, under `gitgo merge --help`.
pub(crate) const GUIDE: &str = "\
How it fits together:
  gitgo merge map                    which branches merge cleanly, which conflict, and where
  gitgo merge check                  deterministic security, secret, and conflict-marker check
  gitgo merge train                  merge every clean branch into the target; the rest are held
  gitgo merge ship                   fetch, verify pins, run checks, merge, and push safely
  gitgo merge resolve start BRANCH   put BRANCH's conflicts in a folder to edit
  gitgo merge resolve finish BRANCH  check the edits and save them; the next train merges them
  gitgo merge snapshot               save uncommitted work; nothing in the checkout changes
  gitgo merge snapshot --list        list saved work; to get a file back, save
                                     what you have now (gitgo merge snapshot), then
                                     git restore --source=COMMIT -- PATH
                                     (this overwrites PATH)

Work is never dropped silently: the train holds a branch whose merge drops
lines the target added, and a resolution that drops them needs --accept-drops.

Merge drivers and merge attributes (merge=union, custom drivers) are never
run, for safety: files git would merge with them show up as conflicts here.

Exit status: 0 done; 1 needs you (a branch held, a conflict left, the target
not moved, or a blocking check finding); 2 error.";

#[derive(Debug, Subcommand)]
enum MergeCommand {
    /// Every branch against the target and against each other: ahead and
    /// behind, whether it merges, which files conflict, which branches touch
    /// the same files. Changes no branch and checks nothing out; trial merges
    /// write objects to the object store, which `git gc` prunes.
    #[command(visible_alias = "status")]
    Map {
        /// Skip merging pairs of branches that touch the same files.
        #[arg(long)]
        no_pairs: bool,
        /// Seconds for pairwise merges.
        #[arg(long, default_value_t = 30)]
        budget: u64,
        /// Only these branches.
        #[arg(long = "only")]
        only: Vec<String>,
        /// Flag branches forked more than this many days ago as stale (0: no
        /// limit). Defaults to `.gitgo/config.toml` or 7.
        #[arg(long)]
        stale_days: Option<u32>,
        /// Omit per-branch and per-overlap full file lists in `--json` output
        /// (retains `file_count` and conflict lists for compact agent/CI payloads).
        #[arg(long)]
        summary: bool,
    },
    /// Merge every ready branch into the target, check the result, and move
    /// the target only if nobody else moved it meanwhile.
    Train(TrainArgs),
    /// Run deterministic security, secret, conflict-marker, and hygiene checks
    /// on uncommitted working-tree changes, staged changes, or `BASE..HEAD`.
    /// Read-only and offline: zero LLM tokens, never mutates files or git state.
    Check {
        /// Check committed changes `BASE..HEAD` instead of uncommitted files.
        #[arg(long, value_name = "REF", conflicts_with = "staged")]
        base: Option<String>,
        /// Check staged index changes (`--cached`) instead of working-tree files.
        #[arg(long, conflicts_with = "base")]
        staged: bool,
    },
    /// Fetch remote, verify branch `@SHA` pins, run `--check` via the merge
    /// train, verify every landed branch matches its pin, and push fast-forward
    /// only (rolling back automatically on a push race or unpinned landing).
    Ship(crate::ship::ShipArgs),
    /// Conflict-resolution jobs.
    Resolve(ResolveArgs),
    /// Keep a branch out of the train until released.
    Hold {
        /// The branch to keep out.
        branch: String,
        /// Why, shown by the map and the train.
        reason: Vec<String>,
    },
    /// Let a held branch back into the train.
    Release {
        /// The held branch.
        branch: String,
    },
    /// Save uncommitted work (untracked files included) to
    /// refs/gitgo/snapshots/heads/<branch>. Never touches the index, HEAD or
    /// files. Get a file back: snapshot first (the older snapshot stays in
    /// the chain), then `git restore --source=COMMIT -- PATH`, which
    /// overwrites PATH.
    Snapshot {
        /// Every worktree of the repository, not only this one.
        #[arg(long)]
        all_worktrees: bool,
        /// List snapshots instead of taking one.
        #[arg(long)]
        list: bool,
        /// Print nothing unless something went wrong.
        #[arg(long, short)]
        quiet: bool,
        /// Leave untracked files out.
        #[arg(long)]
        tracked_only: bool,
        /// Also append one line per worktree (time, result, what was left
        /// out) to FILE, kept under 256 KiB: what a hook saved stays
        /// readable.
        #[arg(long, value_name = "FILE")]
        log: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "each is a command-line flag")]
struct TrainArgs {
    /// Decide everything, move nothing, record no holds.
    #[arg(long)]
    dry_run: bool,
    /// A shell command run in a checkout of the result (exit 0 passes); the
    /// branch that breaks it is found by bisection and held. Defaults to
    /// `.gitgo/config.toml` `merge.check_commands` unless `--no-check` or
    /// `--dry-run` is set.
    #[arg(long)]
    check: Option<String>,
    /// Skip `.gitgo/config.toml` `merge.check_commands`.
    #[arg(long)]
    no_check: bool,
    /// Disable the automatic built-in API conformance and bump check.
    #[arg(long)]
    no_api_check: bool,
    /// Disable the automatic built-in lockfile/dependency delta check.
    #[arg(long)]
    no_deps_check: bool,
    /// Directory containing vendor API specs for built-in API bump checks.
    #[arg(long, value_name = "DIR")]
    specs: Option<PathBuf>,
    /// Keep the built-in dependency check offline (the default).
    #[arg(long)]
    offline: bool,
    /// Let the built-in dependency check look up advisories at api.osv.dev,
    /// which sends package names and versions. Off by default, so the train
    /// makes no network calls. A failed lookup falls back to the offline
    /// check and never holds a branch.
    #[arg(long, conflicts_with = "offline")]
    deps_online: bool,
    /// Seconds the check may run.
    #[arg(long, default_value_t = 1800)]
    check_timeout: u64,
    /// Only report merges that drop lines the target has, instead of holding
    /// them.
    #[arg(long)]
    report_drops: bool,
    /// Seconds the drop check may spend on each branch; a branch it cannot
    /// finish is deferred.
    #[arg(long, default_value_t = 30, value_name = "SECS")]
    drop_budget: u64,
    /// Never move a target that is checked out in a worktree; leave the
    /// result at refs/gitgo/train/<target>.
    #[arg(long)]
    no_update_checkout: bool,
    /// Branches merged per run (defaults to `.gitgo/config.toml` or 8).
    #[arg(long)]
    batch: Option<usize>,
    /// Where the check runs (default: ~/.cache/gitgo-merge/check/<repo>,
    /// outside the repository).
    #[arg(long)]
    check_dir: Option<PathBuf>,
    /// Wait until a branch's tip is this many seconds old.
    #[arg(long, default_value_t = 0)]
    settle: u64,
    /// Only these branches.
    #[arg(long = "only")]
    only: Vec<String>,
    /// Hold branches forked more than this many days ago (0: no limit).
    /// Defaults to `.gitgo/config.toml` or 7.
    #[arg(long)]
    stale_days: Option<u32>,
    /// Merge branches whose commits declare a breaking change (`feat!:`, a
    /// `BREAKING CHANGE:` footer); by default they wait for a person.
    #[arg(long)]
    allow_breaking: bool,
    /// Merge branches that change CI configuration (`.github/workflows`,
    /// `.gitlab-ci.yml`, …) or git hooks; by default they wait for a person.
    #[arg(long)]
    allow_ci: bool,
    /// Explicitly hydrate missing promisor objects in a partial clone before
    /// running branch checks (disabled by default so runs stay offline).
    #[arg(long)]
    hydrate_partial: bool,
    /// Merge a branch whose API impact the built-in check could not compare
    /// (no API description for the version). The summary says so. By default
    /// such a branch waits.
    #[arg(long)]
    allow_unchecked_api: bool,
    /// Merge a dependency change that moves a direct dependency to a new minor
    /// or major version when no build or test command is configured. By
    /// default such a branch waits.
    #[arg(long)]
    allow_unbuilt_deps: bool,
    /// Merge branches that still have uncommitted changes in a linked worktree
    /// (only their committed tips are merged, with a warning). By default
    /// dirty branches wait until committed or stashed.
    #[arg(long)]
    allow_dirty_branches: bool,
    /// Disable speculative parallel deterministic gate pre-validation and run
    /// all branch checks strictly serially.
    #[arg(long = "no-parallel-gates")]
    no_parallel_gates: bool,
    /// Do not append a GitGo `Co-authored-by` trailer to merge commits.
    #[arg(long)]
    no_co_author: bool,
}

#[derive(Debug, Args)]
struct ResolveArgs {
    /// Do not append a GitGo `Co-authored-by` trailer to the resolution commit.
    #[arg(long, global = true)]
    no_co_author: bool,
    #[command(subcommand)]
    command: ResolveCommand,
}

#[derive(Debug, Subcommand)]
enum ResolveCommand {
    /// Write a branch's conflicted files (diff3 markers) to a job directory
    /// to edit.
    Start {
        /// The branch whose conflicts with the target to resolve.
        branch: String,
        /// Who works on the job (a session id); another owner may take it
        /// over after 30 minutes.
        #[arg(long, default_value = "cli")]
        owner: String,
        /// Replace an existing job.
        #[arg(long)]
        force: bool,
        /// Start again from the branch tip, ignoring an earlier resolution;
        /// finishing replaces it.
        #[arg(long)]
        redo: bool,
    },
    /// Check the edited files and commit the resolution to
    /// resolve/<tip8>/<branch>.
    Finish {
        /// The branch whose job to finish.
        branch: String,
        /// PATH=ours|theirs|delete|edited for conflicts without markers:
        /// ours keeps the branch's version, theirs the target's.
        #[arg(long = "pick", value_parser = parse_pick)]
        picks: Vec<(String, Pick)>,
        /// Finish even though the resolution drops lines the target added.
        #[arg(long)]
        accept_drops: bool,
        /// Run every check, write nothing.
        #[arg(long)]
        check_only: bool,
    },
    /// Drop a job; the branch is left as it was.
    Abort {
        /// The branch whose job to drop.
        branch: String,
    },
    /// Open jobs.
    List,
}

fn parse_pick(s: &str) -> Result<(String, Pick), String> {
    let (path, pick) = s
        .rsplit_once('=')
        .ok_or("expected PATH=ours|theirs|delete|edited")?;
    Ok((
        path.to_owned(),
        pick.parse().map_err(|e: Error| e.to_string())?,
    ))
}

pub(crate) fn run(args: &MergeArgs) -> ExitCode {
    let code = run_inner(args);
    match OUTPUT_FAILED.get() {
        Some(e) => {
            eprintln!("gitgo merge: could not write the output: {e}");
            if code == ExitCode::SUCCESS {
                ExitCode::from(2)
            } else {
                code
            }
        }
        None => code,
    }
}

fn run_inner(args: &MergeArgs) -> ExitCode {
    match dispatch(args) {
        Ok(code) => code,
        Err(Error::Conflict(msg)) => {
            eprintln!("gitgo merge: {msg}");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("gitgo merge: {err}");
            ExitCode::from(2)
        }
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per subcommand")]
fn dispatch(args: &MergeArgs) -> Result<ExitCode, Error> {
    let read_only = matches!(args.command, MergeCommand::Check { .. });
    let repo = open_repo(&args.repo, read_only)?;
    let repo_cfg = match gitgo_inventory::RepoConfig::load(repo.dir()) {
        Ok(cfg) => cfg,
        Err(e) => return Err(Error::Invalid(e)),
    };
    let mut policy = Policy::default();
    let mut cfg_check_commands: Vec<String> = Vec::new();
    let mut cfg_deps_enabled = true;
    let mut cfg_vendors: Vec<String> = Vec::new();
    if let Some(cfg) = repo_cfg {
        policy.target = cfg.merge.target;
        policy.batch = cfg.merge.batch;
        policy.max_file_bytes = cfg.merge.max_file_bytes;
        policy.mass_delete = cfg.merge.mass_delete;
        policy.stale_days = cfg.merge.stale_days;
        policy.allow_breaking = cfg.merge.allow_breaking;
        policy.allow_ci = cfg.merge.allow_ci;
        policy.ignore_paths = cfg.merge.ignore_paths;
        for p in cfg.security.ignore_paths {
            if !policy.ignore_paths.contains(&p) {
                policy.ignore_paths.push(p);
            }
        }
        policy.exclude_prefixes = cfg.merge.exclude_prefixes;
        policy.security_scan = cfg.security.enabled;
        policy.co_author = cfg.git.effective_co_author_trailer();
        cfg_check_commands = cfg.merge.check_commands;
        cfg_deps_enabled = cfg.deps.enabled;
        cfg_vendors = cfg.apis.vendors;
    }
    if let Some(ref target) = args.target {
        policy.target.clone_from(target);
    }
    let json = args.wants_json();
    let cmd = command_prefix(args, &policy.target);
    // Names a person typed: a typo is an error, not a quiet no-op.
    let named: Vec<&String> = match &args.command {
        MergeCommand::Map { only, .. } => only.iter().collect(),
        MergeCommand::Train(t) => t.only.iter().collect(),
        MergeCommand::Hold { branch, .. } => vec![branch],
        _ => Vec::new(),
    };
    let needs_target = matches!(
        &args.command,
        MergeCommand::Map { .. }
            | MergeCommand::Train(_)
            | MergeCommand::Resolve(ResolveArgs {
                command: ResolveCommand::Start { .. } | ResolveCommand::Finish { .. },
                ..
            })
    );
    if needs_target || !named.is_empty() {
        check_branches(&repo, &policy.target, needs_target, &named)?;
    }
    match &args.command {
        MergeCommand::Map {
            no_pairs,
            budget,
            only,
            stale_days,
            summary,
        } => {
            if let Some(days) = stale_days {
                policy.stale_days = (*days > 0).then_some(*days);
            }
            let summary_json = json && *summary;
            let m = map::build(
                &repo,
                &policy,
                &MapOptions {
                    pairs: !no_pairs,
                    budget: Duration::from_secs(*budget),
                    only: only.iter().map(|n| short_name(n).to_owned()).collect(),
                    compute_hunks: !summary_json,
                },
            )?;
            if json {
                let mut v = serde_json::to_value(&m)?;
                if let Some(rows) = v["branches"].as_array_mut() {
                    for (b, row) in m.branches.iter().zip(rows) {
                        shown_paths(&b.conflicts, &mut row["conflicts"]);
                        if *summary && let Some(obj) = row.as_object_mut() {
                            let file_count = b.files.len();
                            obj.remove("files");
                            obj.insert("file_count".to_owned(), serde_json::json!(file_count));
                        }
                    }
                }
                if *summary && let Some(rows) = v["overlaps"].as_array_mut() {
                    for (ov, row) in m.overlaps.iter().zip(rows) {
                        if let Some(obj) = row.as_object_mut() {
                            let file_count = ov.files.len();
                            obj.remove("files");
                            obj.insert("file_count".to_owned(), serde_json::json!(file_count));
                        }
                    }
                }
                if *summary && let Some(rows) = v["dirty_worktrees"].as_array_mut() {
                    for (dw, row) in m.dirty_worktrees.iter().zip(rows) {
                        if let Some(obj) = row.as_object_mut() {
                            obj.remove("files");
                            obj.insert(
                                "file_count".to_owned(),
                                serde_json::json!(dw.total_dirty_files),
                            );
                        }
                    }
                }
                if *summary && let Some(rows) = v["worktrees"].as_array_mut() {
                    for row in rows {
                        if let Some(obj) = row.as_object_mut() {
                            obj.remove("dirty_files");
                        }
                    }
                }
                if *summary {
                    const SUMMARY_OVERLAP_CAP: usize = 50;
                    let total_overlaps = m.dirty_overlaps.len();
                    let truncated = total_overlaps > SUMMARY_OVERLAP_CAP;
                    if let Some(rows) = v["dirty_overlaps"].as_array_mut()
                        && truncated
                    {
                        rows.truncate(SUMMARY_OVERLAP_CAP);
                    }
                    if let Some(root_obj) = v.as_object_mut() {
                        root_obj.insert(
                            "dirty_overlaps_total".to_owned(),
                            serde_json::json!(total_overlaps),
                        );
                        root_obj.insert(
                            "dirty_overlaps_truncated".to_owned(),
                            serde_json::json!(truncated),
                        );
                        root_obj.insert("hunks_computed".to_owned(), serde_json::json!(false));
                    }
                }
                print_json(&v)?;
            } else {
                print!("{}", render_map(&m, &cmd));
            }
            Ok(ExitCode::SUCCESS)
        }
        MergeCommand::Train(t) => {
            if let Some(batch) = t.batch {
                policy.batch = batch;
            }
            policy.settle_secs = t.settle;
            if let Some(days) = t.stale_days {
                policy.stale_days = (days > 0).then_some(days);
            }
            policy.allow_breaking |= t.allow_breaking;
            policy.allow_ci |= t.allow_ci;
            if t.no_co_author {
                policy.co_author = None;
            }
            let checks = build_train_check(
                &repo,
                &policy,
                t,
                &cfg_check_commands,
                cfg_deps_enabled,
                &cfg_vendors,
            )?;
            let r = train::run(
                &repo,
                &policy,
                &TrainOptions {
                    dry_run: t.dry_run,
                    check: checks.build,
                    check_is_build: checks.has_build_check,
                    analysis: checks.analysis,
                    allow_unchecked_api: t.allow_unchecked_api,
                    allow_dirty_branches: t.allow_dirty_branches,
                    defer: checks.defer,
                    deps_check: checks.deps_check,
                    check_timeout: Duration::from_secs(t.check_timeout),
                    block_drops: !t.report_drops,
                    drop_budget: Duration::from_secs(t.drop_budget.max(1)),
                    only: t.only.iter().map(|n| short_name(n).to_owned()).collect(),
                    auto_resolve: true,
                    update_checkout: !t.no_update_checkout,
                    check_dir: t.check_dir.clone(),
                    hydrate_partial: t.hydrate_partial,
                    parallel_gates: !t.no_parallel_gates,
                },
            )?;
            if json {
                print_json(&TrainJsonReport {
                    report: &r,
                    skipped_config_checks: checks.skipped_config_checks.clone(),
                })?;
            } else {
                print!(
                    "{}",
                    render_train(&r, t.dry_run, &cmd, &checks.skipped_config_checks)
                );
            }
            let attention = r.branches.iter().any(|b| b.outcome.needs_attention())
                || matches!(
                    r.target_move,
                    TargetMove::Raced { .. }
                        | TargetMove::Parked { .. }
                        | TargetMove::TargetFailsCheck { .. }
                )
                // Nothing moved and branches wait for something other than
                // time: a run that landed nothing.
                || (r.target_move == TargetMove::Unchanged
                    && r.branches.iter().any(|b| {
                        matches!(b.outcome, Outcome::Deferred { .. }) && !b.outcome.is_settling()
                    }));
            Ok(if attention {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        MergeCommand::Check { base, staged } => {
            let scope = if let Some(ref_name) = base.as_deref() {
                gitgo_merge::gate::CheckScope::Base(ref_name)
            } else if *staged {
                gitgo_merge::gate::CheckScope::Staged
            } else {
                gitgo_merge::gate::CheckScope::WorkingTree
            };
            let report = gitgo_merge::gate::check_scope(&repo, &policy, scope)?;
            if json {
                print_json(&report)?;
            } else {
                print!("{}", render_check(&report));
            }
            Ok(if report.blocking > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        MergeCommand::Ship(s) => crate::ship::run(&repo, &policy, s, json),
        MergeCommand::Resolve(r) => {
            if r.no_co_author {
                policy.co_author = None;
            }
            resolve_cmd(&repo, &policy, &r.command, json, &cmd)
        }
        MergeCommand::Hold { branch, reason } => {
            let reason = if reason.is_empty() {
                "held by hand".to_owned()
            } else {
                reason.join(" ")
            };
            let branch = short_name(branch);
            Holds::hold(&repo, branch, &reason)?;
            if json {
                print_json(&serde_json::json!({"branch": branch, "held": true, "reason": reason}))?;
            } else {
                println!("held {branch}: {reason}");
            }
            Ok(ExitCode::SUCCESS)
        }
        MergeCommand::Release { branch } => {
            let branch = short_name(branch);
            let released = Holds::release(&repo, branch)?;
            if json {
                print_json(&serde_json::json!({"branch": branch, "released": released}))?;
            } else if released {
                println!("released {branch}");
            } else {
                println!("{branch} was not held");
            }
            Ok(ExitCode::SUCCESS)
        }
        MergeCommand::Snapshot {
            all_worktrees,
            list,
            quiet,
            tracked_only,
            log,
        } => {
            if *list {
                let v = snapshot::list_chain(&repo, snapshot::DEFAULT_LIST_LIMIT)?;
                if json {
                    let v: Vec<serde_json::Value> = v
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "ref": e.refname,
                                "commit": e.commit,
                                "time": e.timestamp,
                                "subject": e.subject,
                            })
                        })
                        .collect();
                    print_json(&v)?;
                } else {
                    if v.is_empty() {
                        println!("no snapshots yet: {cmd} snapshot saves one");
                    }
                    for e in &v {
                        let summary = e.subject.strip_prefix("snapshot: ").unwrap_or(&e.subject);
                        if summary.is_empty() {
                            println!("{} {} ({})", e.commit.short(), e.refname, ago(e.timestamp));
                        } else {
                            println!(
                                "{} {} ({}) — {summary}",
                                e.commit.short(),
                                e.refname,
                                ago(e.timestamp)
                            );
                        }
                    }
                    // This checkout's latest, else the newest overall; in full:
                    // a short id can turn ambiguous as snapshots pile up.
                    let here = snapshot::current_ref(&repo).ok();
                    let pick = v
                        .iter()
                        .find(|e| Some(&e.refname) == here.as_ref())
                        .or_else(|| v.iter().max_by_key(|e| e.timestamp));
                    if let Some(entry) = pick {
                        let restore_git = if args.repo == std::path::Path::new(".") {
                            "git".to_owned()
                        } else {
                            format!("git -C {}", shell_word(&args.repo.to_string_lossy()))
                        };
                        println!(
                            "get a file back: {cmd} snapshot first (restore overwrites the file), then {restore_git} restore --source={} -- PATH",
                            entry.commit
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            snapshot_cmd(
                &repo,
                &SnapshotRun {
                    all_worktrees: *all_worktrees,
                    quiet: *quiet,
                    tracked_only: *tracked_only,
                    log: log.as_deref(),
                    json,
                },
            )
        }
    }
}

/// What `gitgo merge snapshot` was asked to take.
#[allow(clippy::struct_excessive_bools, reason = "each is a command-line flag")]
struct SnapshotRun<'a> {
    all_worktrees: bool,
    quiet: bool,
    tracked_only: bool,
    log: Option<&'a std::path::Path>,
    json: bool,
}

/// The most passes one run takes for runs that found it busy.
const SNAPSHOT_PASSES: usize = 3;

/// Takes snapshots, one run per working tree at a time. A hook can start
/// runs faster than a loaded machine finishes them, and each run repeats the
/// same work. So a run that finds a working tree's `snapshot.lock` held
/// takes nothing there: it marks that tree's `snapshot.pending` and moves
/// on (a run for this tree alone exits 0). The run holding the lock sees the
/// mark when its pass ends and takes another, at most three passes in all,
/// so work saved while it ran is not left out. Each linked worktree has its
/// own lock: a run in one never leaves its work to a run in another. The
/// lock file stays; the system drops the lock when the process exits.
fn snapshot_cmd(repo: &Repo, run: &SnapshotRun<'_>) -> Result<ExitCode, Error> {
    let mut failed = false;
    let mut json = Vec::new();
    if run.all_worktrees {
        let trees = snapshot::worktrees(repo)?;
        // Worktrees each get their own line when there are several.
        let many = trees.len() > 1;
        for (dir, opened) in trees {
            // One worktree's error is said with the others' results.
            let results = match opened {
                Ok(wt) => match locked_passes(&wt, run, many, &mut json) {
                    Ok(Some(f)) => {
                        failed |= f;
                        continue;
                    }
                    Ok(None) => vec![(
                        dir,
                        snapshot::current_ref(&wt).map(|refname| Snapshot::Unchanged {
                            refname,
                            left_out: Vec::new(),
                            skipped: Some(snapshot::BUSY.into()),
                        }),
                    )],
                    Err(e) => vec![(dir, Err(e))],
                },
                Err(e) => vec![(dir, Err(e))],
            };
            failed |= snapshot_report(results, run, many, &mut json);
        }
    } else {
        match locked_passes(repo, run, false, &mut json)? {
            Some(f) => failed = f,
            None => return snapshot_skipped(repo, run),
        }
    }
    if run.json {
        print_json(&json)?;
    }
    Ok(if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// Passes over the working tree `repo` runs in, and its submodules, under
/// that tree's snapshot lock; whether any failed. `None` when another run
/// holds the lock: then its `snapshot.pending` is marked and nothing taken.
fn locked_passes(
    repo: &Repo,
    run: &SnapshotRun<'_>,
    many: bool,
    json: &mut Vec<serde_json::Value>,
) -> Result<Option<bool>, Error> {
    let dir = snapshot::lock_dir(repo)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("snapshot.lock"))?;
    let pending = dir.join("snapshot.pending");
    let mut passes = 0;
    let mut failed = false;
    loop {
        if !try_lock(&lock)? {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&pending)?;
            // The holder may have let go between the try and the mark, and
            // then nobody would read the mark: try once more.
            if !try_lock(&lock)? {
                if passes == 0 {
                    return Ok(None);
                }
                break;
            }
        }
        while passes < SNAPSHOT_PASSES {
            // Cleared before the pass: a mark set from here on asks for one
            // more. A mark that cannot be cleared costs at most two passes.
            let _ = std::fs::remove_file(&pending);
            passes += 1;
            failed |= snapshot_pass(repo, run, many, json);
            if !marked(&pending) {
                break;
            }
        }
        lock.unlock()?;
        // A run that found the lock held after the last look, but before the
        // unlock, left a mark that only this run will see.
        if passes >= SNAPSHOT_PASSES || !marked(&pending) {
            break;
        }
    }
    Ok(Some(failed))
}

/// Takes the lock if no one holds it; false if someone does.
fn try_lock(file: &std::fs::File) -> Result<bool, Error> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Whether a run asked for another pass. A mark that cannot be read counts.
fn marked(pending: &std::path::Path) -> bool {
    !matches!(std::fs::symlink_metadata(pending), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Reports a run that left the snapshot to the run already taking one.
fn snapshot_skipped(repo: &Repo, run: &SnapshotRun<'_>) -> Result<ExitCode, Error> {
    const NOTE: &str = "another snapshot is running; it will run again";
    if run.json {
        print_json(&serde_json::json!([{"dir": repo.dir(), "skipped": NOTE}]))?;
    } else if !run.quiet {
        println!("{NOTE}");
    }
    let line = format!(
        "{} {}: {NOTE}\n",
        utc(gitgo_merge::now()),
        repo.dir().display()
    );
    if let Some(path) = run.log
        && let Err(e) = append_log(path, &line)
    {
        eprintln!("gitgo merge: cannot write {}: {e}", path.display());
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

/// One pass over the working tree `repo` runs in and its submodules:
/// prints and logs each result, adds it to `json`, and says whether any
/// failed.
fn snapshot_pass(
    repo: &Repo,
    run: &SnapshotRun<'_>,
    many: bool,
    json: &mut Vec<serde_json::Value>,
) -> bool {
    let opts = SnapshotOptions {
        untracked: !run.tracked_only,
        ..SnapshotOptions::default()
    };
    snapshot_report(snapshot::take_with_submodules(repo, &opts), run, many, json)
}

/// Prints and logs each result, adds it to `json`, and says whether any
/// failed. `many`: name each one's folder even when there is only one.
fn snapshot_report(
    results: Vec<snapshot::WorktreeSnapshot>,
    run: &SnapshotRun<'_>,
    many: bool,
    json: &mut Vec<serde_json::Value>,
) -> bool {
    let mut failed = false;
    let mut logged = String::new();
    // Worktrees and submodules each get their own line.
    let many = many || results.len() > 1;
    for (dir, r) in results {
        let at = if many {
            format!("{}: ", dir.display())
        } else {
            String::new()
        };
        let _ = writeln!(
            logged,
            "{} {}: {}",
            utc(gitgo_merge::now()),
            dir.display(),
            match &r {
                Ok(Snapshot::Saved {
                    refname,
                    commit,
                    changed,
                    left_out,
                }) => format!(
                    "saved {changed} path(s) to {refname} ({}){}",
                    commit.short(),
                    left_out_note(left_out)
                ),
                Ok(Snapshot::Unchanged {
                    skipped: Some(note),
                    ..
                }) => note.clone(),
                Ok(Snapshot::Unchanged { left_out, .. }) =>
                    format!("nothing new{}", left_out_note(left_out)),
                Err(e) => format!("error: {e}"),
            }
        );
        match r {
            Ok(s) => {
                if !run.quiet && !run.json {
                    match &s {
                        Snapshot::Saved {
                            refname,
                            commit,
                            changed,
                            left_out,
                        } => {
                            println!(
                                "{at}saved {changed} path(s) to {refname} ({})",
                                commit.short()
                            );
                            for l in left_out {
                                println!("  left out: {l}");
                            }
                        }
                        Snapshot::Unchanged {
                            skipped: Some(note),
                            ..
                        } => println!("{at}{note}"),
                        Snapshot::Unchanged {
                            refname, left_out, ..
                        } => {
                            println!("{at}nothing new ({refname})");
                            for l in left_out {
                                println!("  left out: {l}");
                            }
                        }
                    }
                }
                json.push(serde_json::json!({"dir": dir, "snapshot": s}));
            }
            Err(e) => {
                failed = true;
                eprintln!("gitgo merge: snapshot of {}: {e}", dir.display());
                json.push(serde_json::json!({"dir": dir, "error": e.to_string()}));
            }
        }
    }
    if let Some(path) = run.log
        && let Err(e) = append_log(path, &logged)
    {
        eprintln!("gitgo merge: cannot write {}: {e}", path.display());
        failed = true;
    }
    failed
}

#[allow(clippy::too_many_lines, reason = "one arm per resolve step")]
fn resolve_cmd(
    repo: &Repo,
    policy: &Policy,
    sub: &ResolveCommand,
    json: bool,
    cmd: &str,
) -> Result<ExitCode, Error> {
    match sub {
        ResolveCommand::Start {
            branch,
            owner,
            force,
            redo,
        } => {
            let p = if *redo {
                resolve::redo(repo, policy, branch, owner, *force)?
            } else {
                resolve::prepare(repo, policy, branch, owner, *force)?
            };
            if json {
                print_json(&p)?;
                return Ok(ExitCode::SUCCESS);
            }
            match p {
                Prepared::Clean => println!(
                    "{branch} merges with {} cleanly: nothing to resolve",
                    policy.target
                ),
                Prepared::AlreadyMerged => println!("{branch} is already in {}", policy.target),
                Prepared::Resolved { resolution } => println!(
                    "{branch} already has a resolution, {resolution}, that merges cleanly: {cmd} train merges it\nto redo it: {cmd} resolve start {} --redo",
                    shell_word(branch)
                ),
                Prepared::Job { job } => {
                    println!(
                        "{} conflicted file(s) of {branch} against {} ({}), in {}",
                        job.conflicts.len(),
                        policy.target,
                        job.target_tip.short(),
                        job.work_dir().display()
                    );
                    if let Some(warn) = &job.source_worktree_dirty {
                        println!("warning: {}", gitgo_merge::one_line(warn));
                    }
                    for c in &job.conflicts {
                        let how = if c
                            .kinds
                            .contains(&gitgo_merge::tree::ConflictKind::FileDirectory)
                        {
                            resolve::file_directory_help(c, branch)
                        } else if c.editable() {
                            "edit".to_owned()
                        } else {
                            format!(
                                "pick one: --pick={}=ours keeps {branch}'s, =theirs keeps {}'s{}",
                                shell_word(&c.path),
                                policy.target,
                                if c.deleted_on_one_side() {
                                    ", =delete removes it"
                                } else {
                                    ""
                                }
                            )
                        };
                        println!("  {} [{}] {how}", c.display_path(), c.labels().join(", "));
                    }
                    println!(
                        "Each side's version is under {}. When done: {cmd} resolve finish {}",
                        job.dir.join("sides").display(),
                        shell_word(branch)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ResolveCommand::Finish {
            branch,
            picks,
            accept_drops,
            check_only,
        } => {
            let done = resolve::finish(
                repo,
                policy,
                branch,
                &FinishOptions {
                    picks: picks.iter().cloned().collect::<BTreeMap<_, _>>(),
                    accept_drops: *accept_drops,
                    check_only: *check_only,
                },
            )?;
            if json {
                print_json(&done)?;
            } else {
                if *check_only {
                    println!(
                        "the resolution passes every check (nothing saved; `git show {}` shows the merge)",
                        done.commit.short()
                    );
                } else {
                    println!(
                        "resolved {}: saved to branch {} ({})",
                        plural(done.resolved.len(), "file", "files"),
                        done.branch,
                        done.commit.short()
                    );
                }
                for l in &done.lost {
                    let who = if l.side == "target" {
                        policy.target.as_str()
                    } else {
                        branch.as_str()
                    };
                    println!("  note: {}", l.describe(who));
                }
                for p in &done.problems {
                    println!(
                        "  warning: {} {}: {}",
                        p.code,
                        p.path.as_deref().unwrap_or(""),
                        p.detail
                    );
                }
                for l in &done.train_holds {
                    println!(
                        "  the train will hold it for: {}",
                        l.describe(&policy.target)
                    );
                }
                if done.drops_unread {
                    println!(
                        "the drop check ran out of time before reading every file; the train reads the rest and may hold the result"
                    );
                }
                if let Some(kept) = &done.kept {
                    println!(
                        "the job folder is kept in {}: {} changed after finish read it or is not in the commit: {}",
                        kept.display(),
                        plural(done.unsaved.len(), "file", "files"),
                        done.unsaved.join(", ")
                    );
                }
                if !done.train_holds.is_empty() {
                    println!(
                        "these were dropped before this resolution (in the automatic merge or an earlier one on {branch}): put them back and finish again, or, if dropping them is right, {cmd} train --report-drops --only {}",
                        shell_word(&done.branch)
                    );
                } else if !*check_only {
                    println!(
                        "next: {cmd} train merges it into {} (or `{cmd} train --only {}` for just this resolution)",
                        policy.target,
                        shell_word(&done.branch)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ResolveCommand::Abort { branch } => {
            let done = resolve::abort(repo, branch)?;
            if json {
                print_json(&done)?;
            } else {
                match done {
                    resolve::Aborted::NoJob => println!("no job for {branch}"),
                    resolve::Aborted::Dropped => {
                        println!("dropped the job for {branch}; the branch is unchanged");
                    }
                    resolve::Aborted::SetAside { dir } => {
                        println!(
                            "stopped the job for {branch}; its edits are kept in {}",
                            dir.display()
                        );
                        match resolve::unsaved_in(repo, &dir) {
                            Ok(files) if !files.is_empty() => {
                                println!("  edited or new: {}", files.join(", "));
                            }
                            Ok(_) => {}
                            Err(e) => println!("  cannot list which files: {e}"),
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ResolveCommand::List => {
            let jobs = resolve::list(repo)?;
            if json {
                let mut v = serde_json::to_value(&jobs)?;
                if let Some(rows) = v.as_array_mut() {
                    for (j, row) in jobs.iter().zip(rows) {
                        shown_paths(&j.conflicts, &mut row["conflicts"]);
                    }
                }
                print_json(&v)?;
            } else if jobs.is_empty() {
                println!("no open jobs");
            } else {
                for j in jobs {
                    println!(
                        "{} ({} file(s), owner {}, {}) in {}",
                        j.branch,
                        j.conflicts.len(),
                        j.owner,
                        ago(j.created_at),
                        j.work_dir().display()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Maximum pairwise conflict paths shown per overlap in text output.
const MAX_TEXT_CONFLICT_PATHS: usize = 5;
/// Maximum pairwise branch overlap rows printed in text output before capping.
const MAX_TEXT_PAIR_OVERLAPS: usize = 15;
/// Maximum active dirty overlap rows printed in text output before capping.
const MAX_TEXT_DIRTY_OVERLAPS: usize = 25;

fn short_worktree_path(path: &str) -> String {
    let p = std::path::Path::new(path);
    let clean = match (p.parent().and_then(|d| d.file_name()), p.file_name()) {
        (Some(parent), Some(name)) => {
            format!("{}/{}", parent.to_string_lossy(), name.to_string_lossy())
        }
        (None, Some(name)) => name.to_string_lossy().into_owned(),
        _ => path.to_owned(),
    };
    gitgo_merge::one_line(&clean).into_owned()
}

fn format_dirty_counts(c: &map::DirtyCounts) -> String {
    let mut parts = vec![
        format!("{} staged", c.staged),
        format!("{} mod", c.modified),
        format!("{} untr", c.untracked),
    ];
    if c.unmerged > 0 {
        parts.push(format!("{} unmerged", c.unmerged));
    }
    parts.join(", ")
}

#[allow(
    clippy::too_many_lines,
    reason = "linear text formatter for branch map, detached worktrees, overlaps, and next steps"
)]
fn render_map(m: &map::BranchMap, cmd: &str) -> String {
    let mut s = String::new();
    let target_wt = m
        .worktrees
        .iter()
        .find(|w| w.branch.as_deref() == Some(m.target.as_str()));
    let target_name = gitgo_merge::one_line(&m.target);
    if let Some(wt) = target_wt
        && wt.total_dirty_files > 0
    {
        let _ = writeln!(
            s,
            "{target_name} at {} ({} uncommitted: {} — train will park)",
            m.target_tip.short(),
            wt.total_dirty_files,
            format_dirty_counts(&wt.counts)
        );
    } else if let Some(wt) = target_wt
        && let Some(err) = &wt.error
    {
        let _ = writeln!(
            s,
            "{target_name} at {} (worktree uninspected: {} — train will park)",
            m.target_tip.short(),
            gitgo_merge::one_line(err)
        );
    } else {
        let _ = writeln!(s, "{target_name} at {}", m.target_tip.short());
    }
    if !m.capabilities.is_standard() {
        let mut notes = Vec::new();
        if m.capabilities.partial_clone {
            match &m.capabilities.partial_filter {
                Some(filter) => {
                    notes.push(format!("partial clone ({})", gitgo_merge::one_line(filter)));
                }
                None => notes.push("partial clone".to_owned()),
            }
        }
        if m.capabilities.shallow {
            notes.push("shallow clone".to_owned());
        }
        if m.capabilities.jj_colocated {
            notes.push("colocated jj".to_owned());
        }
        let _ = writeln!(s, "repo: {}", notes.join(", "));
    }
    if m.branches.is_empty() {
        let _ = writeln!(s, "no other branches");
    }
    let width = m
        .branches
        .iter()
        .map(|b| gitgo_merge::one_line(&b.name).len())
        .max()
        .unwrap_or(0)
        .max(6);
    if !m.branches.is_empty() {
        let _ = writeln!(
            s,
            "  {:<9}  {:<width$}  {:>5}  {:>6}  files",
            "state", "branch", "ahead", "behind"
        );
    }
    for b in &m.branches {
        let (label, detail) = match &b.state {
            State::Merged => ("merged", String::new()),
            State::Uncommitted => {
                let d = match &b.worktree {
                    Some(wt) if wt.error.is_some() => format!(
                        "worktree uninspected: {} in {}",
                        gitgo_merge::one_line(wt.error.as_deref().unwrap_or("")),
                        short_worktree_path(&wt.path)
                    ),
                    Some(wt) => format!(
                        "{} uncommitted ({}) in {}",
                        wt.total_dirty_files,
                        format_dirty_counts(&wt.counts),
                        short_worktree_path(&wt.path)
                    ),
                    None => "uncommitted changes".to_owned(),
                };
                ("DIRTY", d)
            }
            State::Clean => ("clean", format!("{} file(s)", b.files.len())),
            State::Conflicts => {
                let listed: Vec<String> = b
                    .conflicts
                    .iter()
                    .take(4)
                    .map(|c| {
                        format!(
                            "{} ({})",
                            gitgo_merge::one_line(&c.display_path()),
                            c.labels().join(", ")
                        )
                    })
                    .collect();
                let more = b.conflicts.len().saturating_sub(listed.len());
                let mut detail = listed.join(", ");
                if more > 0 {
                    let _ = write!(detail, " and {more} more (`{cmd} --json map` lists them all)");
                }
                ("CONFLICTS", detail)
            }
            State::Unrelated if m.shallow => (
                "UNRELATED",
                "no common commit in this shallow clone; fetch more history (git fetch --unshallow)"
                    .to_owned(),
            ),
            State::Unrelated => ("UNRELATED", "no common history".to_owned()),
            State::Excluded { reason } => ("excluded", gitgo_merge::one_line(reason).into_owned()),
        };
        let mut flags = Vec::new();
        if !matches!(b.state, State::Uncommitted)
            && let Some(wt) = &b.worktree
        {
            if let Some(err) = &wt.error {
                flags.push(format!(
                    "worktree uninspected: {} in {}",
                    gitgo_merge::one_line(err),
                    short_worktree_path(&wt.path)
                ));
            } else if wt.total_dirty_files > 0 {
                flags.push(format!(
                    "{} uncommitted ({}) in {}",
                    wt.total_dirty_files,
                    format_dirty_counts(&wt.counts),
                    short_worktree_path(&wt.path)
                ));
            }
        }
        if b.stale {
            flags.push(format!("stale: {} days behind", b.behind_days.unwrap_or(0)));
        }
        if b.draft {
            flags.push("draft tip".to_owned());
        }
        if let Some(h) = &b.hold {
            flags.push(format!("held: {}", gitgo_merge::one_line(h)));
        }
        let flags = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join("; "))
        };
        let row = format!(
            "  {label:<9}  {:<width$}  {:>5}  {:>6}  {detail}{flags}",
            gitgo_merge::one_line(&b.name),
            b.ahead,
            b.behind
        );
        let _ = writeln!(s, "{}", row.trim_end());
    }
    let detached_wts: Vec<&map::WorktreeStatus> =
        m.worktrees.iter().filter(|w| w.detached).collect();
    if !detached_wts.is_empty() {
        let _ = writeln!(s, "Detached worktrees:");
        for w in detached_wts {
            let tag = if w.orphaned_commits > 0 {
                "ORPHANED"
            } else {
                "detached"
            };
            let head_s = w
                .head
                .as_ref()
                .map_or_else(|| "unborn  ".to_owned(), |o| o.short().to_owned());
            let delta = match (w.ahead, w.behind) {
                (Some(a), Some(b)) => format!("+{a}/-{b}"),
                _ => String::new(),
            };
            let dirty_s = if let Some(err) = &w.error {
                format!("uninspected ({})", gitgo_merge::one_line(err))
            } else if w.prunable {
                "prunable (directory missing)".to_owned()
            } else if w.total_dirty_files > 0 {
                format!(
                    "{} uncommitted ({})",
                    w.total_dirty_files,
                    format_dirty_counts(&w.counts)
                )
            } else {
                "clean".to_owned()
            };
            let mut notes = Vec::new();
            if w.orphaned_commits > 0 {
                notes.push(format!(
                    "{} not on any branch",
                    plural(w.orphaned_commits, "commit", "commits")
                ));
            }
            if matches!(w.merge_state, Some(State::Conflicts)) {
                notes.push(format!("CONFLICTS ({} files)", w.conflicts.len()));
            }
            let suffix = if notes.is_empty() {
                String::new()
            } else {
                format!(" [{}]", notes.join("; "))
            };
            let _ = writeln!(
                s,
                "  {tag:<9}  {}  {head_s}  {delta:<7}  {dirty_s}{suffix}",
                short_worktree_path(&w.path)
            );
        }
    }
    if !m.overlaps.is_empty() {
        let _ = writeln!(s, "Branches touching the same files:");
        let mut sorted_overlaps: Vec<&map::Overlap> = m.overlaps.iter().collect();
        sorted_overlaps.sort_by_key(|o| o.conflicts.as_ref().is_none_or(Vec::is_empty));
        for o in sorted_overlaps.iter().take(MAX_TEXT_PAIR_OVERLAPS) {
            let conflicts = match &o.conflicts {
                Some(c) if c.is_empty() => "merge cleanly".to_owned(),
                Some(c) => {
                    let preview: Vec<String> = c
                        .iter()
                        .take(MAX_TEXT_CONFLICT_PATHS)
                        .map(|p| gitgo_merge::one_line(p).into_owned())
                        .collect();
                    let extra = c.len().saturating_sub(preview.len());
                    if extra > 0 {
                        format!(
                            "CONFLICT in {} ... and {extra} more (use --json for all)",
                            preview.join(", ")
                        )
                    } else {
                        format!("CONFLICT in {}", preview.join(", "))
                    }
                }
                None => "not checked".to_owned(),
            };
            let files_preview: Vec<String> = o
                .files
                .iter()
                .take(4)
                .map(|f| gitgo_merge::one_line(f).into_owned())
                .collect();
            let files = if o.files.len() > 4 {
                format!(
                    "{} and {} more",
                    files_preview.join(", "),
                    o.files.len() - 4
                )
            } else {
                files_preview.join(", ")
            };
            let _ = writeln!(
                s,
                "  {} + {}: {files} ({conflicts})",
                gitgo_merge::one_line(&o.a),
                gitgo_merge::one_line(&o.b)
            );
        }
        if m.overlaps.len() > MAX_TEXT_PAIR_OVERLAPS {
            let _ = writeln!(
                s,
                "  ... and {} more pairs (use --json for all)",
                m.overlaps.len() - MAX_TEXT_PAIR_OVERLAPS
            );
        }
    }
    if m.partial {
        let _ = writeln!(s, "(time budget reached: some pairs not checked)");
    }
    if !m.dirty_worktrees.is_empty() {
        let _ = writeln!(s, "Uncommitted worktrees:");
        for w in &m.dirty_worktrees {
            let label = w.branch.as_deref().map_or_else(
                || "(detached)".to_owned(),
                |b| gitgo_merge::one_line(b).into_owned(),
            );
            let total = w.total_dirty_files.max(w.files.len());
            let preview_items: Vec<String> = w
                .files
                .iter()
                .take(4)
                .map(|f| gitgo_merge::one_line(f).into_owned())
                .collect();
            let preview = if total > 4 {
                let trunc = if w.dirty_files_truncated {
                    ", truncated"
                } else {
                    ""
                };
                format!(
                    "{} and {} more ({}{trunc})",
                    preview_items.join(", "),
                    total.saturating_sub(4),
                    format_dirty_counts(&w.counts)
                )
            } else if !w.counts.is_empty() {
                format!(
                    "{} ({})",
                    preview_items.join(", "),
                    format_dirty_counts(&w.counts)
                )
            } else {
                preview_items.join(", ")
            };
            let _ = writeln!(
                s,
                "  {label} ({}): {preview}",
                gitgo_merge::one_line(&w.path)
            );
        }
    }
    if !m.dirty_overlaps.is_empty() {
        let _ = writeln!(
            s,
            "Active uncommitted file overlaps ({}):",
            plural(m.dirty_overlaps.len(), "file", "files")
        );
        for o in m.dirty_overlaps.iter().take(MAX_TEXT_DIRTY_OVERLAPS) {
            let holders: Vec<String> = o
                .holders
                .iter()
                .map(|h| gitgo_merge::one_line(h).into_owned())
                .collect();
            let hunk_note = match o.hunk_overlap {
                Some(true) => " (hunks overlap)",
                Some(false) => " (disjoint hunks)",
                None => "",
            };
            let _ = writeln!(
                s,
                "  {}: {}{hunk_note}",
                gitgo_merge::one_line(&o.file),
                holders.join(", ")
            );
        }
        if m.dirty_overlaps.len() > MAX_TEXT_DIRTY_OVERLAPS {
            let _ = writeln!(
                s,
                "  ... and {} more (use --json for all)",
                m.dirty_overlaps.len() - MAX_TEXT_DIRTY_OVERLAPS
            );
        }
    }
    if m.uninspected_worktrees > 0 || m.worktrees_truncated {
        let _ = writeln!(
            s,
            "warning: {} could not be safely inspected{}",
            plural(m.uninspected_worktrees, "worktree", "worktrees"),
            if m.worktrees_truncated {
                " (worktree scan cap/budget reached)"
            } else {
                ""
            }
        );
    }
    map_next_steps(m, cmd, &mut s);
    s
}

fn render_check(r: &gitgo_merge::gate::CheckReport) -> String {
    let mut s = String::new();
    let label = match &r.base {
        Some(b) => format!("{b}..HEAD"),
        None => r.scope.replace('_', " "),
    };
    if r.problems.is_empty() {
        let _ = writeln!(
            s,
            "ok ({label}): {} checked, 0 findings",
            plural(r.files_checked, "file", "files")
        );
        if let Some(line) = crate::badge::check_line(r.blocking, r.warnings) {
            let _ = writeln!(s, "{line}");
        }
        return s;
    }
    let _ = writeln!(
        s,
        "{} ({label}): {} checked, {} blocking, {} warning(s)",
        if r.blocking > 0 { "FAIL" } else { "ok" },
        plural(r.files_checked, "file", "files"),
        r.blocking,
        r.warnings
    );
    for p in &r.problems {
        let sev = match p.severity {
            gitgo_merge::gate::Severity::Block => "block",
            gitgo_merge::gate::Severity::Warn => "warn ",
        };
        let at = p
            .path
            .as_deref()
            .map(|x| format!(" {x}"))
            .unwrap_or_default();
        let _ = writeln!(s, "  {sev} {}{at}: {}", p.code, p.detail);
    }
    if let Some(line) = crate::badge::check_line(r.blocking, r.warnings) {
        let _ = writeln!(s, "{line}");
    }
    s
}

/// What to run next after the map: the train for clean branches, a
/// resolution for conflicting ones, and guidance for dirty/orphaned worktrees.
#[allow(
    clippy::too_many_lines,
    reason = "linear rendering of prioritized actionable next-step suggestions for the branch map"
)]
fn map_next_steps(m: &map::BranchMap, cmd: &str, s: &mut String) {
    let is_branch_dirty = |b: &map::BranchStatus| {
        b.worktree
            .as_ref()
            .is_some_and(|w| w.total_dirty_files > 0 || w.error.is_some())
    };
    let clean_names: std::collections::HashSet<&str> = m
        .branches
        .iter()
        .filter(|b| matches!(b.state, State::Clean) && b.hold.is_none() && !is_branch_dirty(b))
        .map(|b| b.name.as_str())
        .collect();
    let clean = clean_names.len();
    let dirty_branches = m
        .branches
        .iter()
        .filter(|b| matches!(b.state, State::Uncommitted) || is_branch_dirty(b))
        .count();
    let clean_pairwise_conflicts = m.overlaps.iter().any(|o| {
        clean_names.contains(o.a.as_str())
            && clean_names.contains(o.b.as_str())
            && o.conflicts.as_ref().is_some_and(|c| !c.is_empty())
    });
    let names: std::collections::BTreeSet<&str> =
        m.branches.iter().map(|b| b.name.as_str()).collect();
    let mut conflicted: Vec<&str> = Vec::new();
    for b in m
        .branches
        .iter()
        .filter(|b| matches!(b.state, State::Conflicts))
    {
        // A resolution that conflicts again is redone from its branch; a
        // branch whose resolution is waiting is the train's, not a person's.
        let name = resolve::resolution_of(&b.name).unwrap_or(&b.name);
        let waiting =
            name == b.name && names.contains(resolve::resolve_branch(&b.name, &b.tip).as_str());
        if !waiting && !conflicted.contains(&name) {
            conflicted.push(name);
        }
    }
    if dirty_branches > 0 {
        let _ = writeln!(
            s,
            "next: commit or stash uncommitted edits in {} (or snapshot via `{cmd} snapshot --all-worktrees`) before running `{cmd} train`",
            plural(
                dirty_branches,
                "dirty branch worktree",
                "dirty branch worktrees"
            )
        );
    }
    if clean > 0 {
        let target_dirty = m.worktrees.iter().any(|w| {
            w.branch.as_deref() == Some(m.target.as_str())
                && (w.total_dirty_files > 0 || w.error.is_some())
        });
        let park_note = if target_dirty {
            format!(
                " (will park at refs/gitgo/train/{} while {} has uncommitted changes)",
                gitgo_merge::one_line(&m.target),
                gitgo_merge::one_line(&m.target)
            )
        } else {
            String::new()
        };
        if clean_pairwise_conflicts {
            let _ = writeln!(
                s,
                "next: {cmd} train merges the clean branches (deferring mutually conflicting ones){park_note}"
            );
        } else {
            let _ = writeln!(
                s,
                "next: {cmd} train merges the {}{park_note}",
                plural(clean, "clean branch", "clean branches")
            );
        }
    }
    let orphaned_detached = m
        .worktrees
        .iter()
        .filter(|w| w.detached && w.orphaned_commits > 0)
        .count();
    if orphaned_detached > 0 {
        let _ = writeln!(
            s,
            "review detached: {} hold commits not on any branch; create a branch in each worktree to include them in the train",
            plural(orphaned_detached, "detached worktree", "detached worktrees")
        );
    }
    if let Some((first, rest)) = conflicted.split_first() {
        let also = if rest.is_empty() {
            String::new()
        } else {
            let rest_clean: Vec<String> = rest
                .iter()
                .map(|r| gitgo_merge::one_line(r).into_owned())
                .collect();
            format!(" (then {})", rest_clean.join(", "))
        };
        let _ = writeln!(
            s,
            "fix a conflict: {cmd} resolve start {}{also}",
            shell_word(first)
        );
    }
}

#[derive(Debug, serde::Serialize)]
struct TrainJsonReport<'a> {
    #[serde(flatten)]
    report: &'a train::TrainReport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    skipped_config_checks: Vec<String>,
}

#[allow(
    clippy::too_many_lines,
    reason = "linear text formatter for train outcomes, warnings, drops, target move, and badge"
)]
fn render_train(
    r: &train::TrainReport,
    dry_run: bool,
    cmd: &str,
    skipped_config_checks: &[String],
) -> String {
    let mut s = String::new();
    // A dry run records nothing: say what would happen.
    // Merged into a result the target did not move to: ready, not landed.
    let landed = matches!(
        r.target_move,
        TargetMove::Moved { .. } | TargetMove::Unchanged
    );
    let (merged, held) = if dry_run {
        ("would merge ", "WOULD HOLD  ")
    } else if landed {
        ("merged     ", "HELD       ")
    } else {
        ("ready      ", "HELD       ")
    };
    for b in &r.branches {
        let line = match &b.outcome {
            Outcome::Merged { fast_forward, .. } => {
                format!(
                    "{merged}{}{}",
                    b.branch,
                    if *fast_forward { " (fast-forward)" } else { "" }
                )
            }
            Outcome::Ready { fast_forward, .. } => format!(
                "ready      {}{}",
                b.branch,
                if *fast_forward { " (fast-forward)" } else { "" }
            ),
            Outcome::AlreadyMerged => continue,
            Outcome::Skipped { reason } => format!("skipped    {}: {reason}", b.branch),
            Outcome::Deferred { reason } => format!("deferred   {}: {reason}", b.branch),
            Outcome::Held { reason } => format!("{held}{}: {reason}", b.branch),
        };
        let _ = writeln!(s, "{line}");
        for p in b
            .problems
            .iter()
            .filter(|p| p.severity == gitgo_merge::gate::Severity::Warn)
        {
            let at = p
                .path
                .as_deref()
                .map(|x| format!(" {x}"))
                .unwrap_or_default();
            let _ = writeln!(s, "           warning: {}{at}: {}", p.code, p.detail);
        }
        if let Some(d) = &b.dropped {
            for f in &d.files {
                let _ = writeln!(
                    s,
                    "           drops {} line(s) in {}, e.g. `{}`",
                    f.count,
                    f.path,
                    gitgo_merge::gate::redact(f.sample.first().map_or("", String::as_str))
                );
            }
        }
    }
    let _ = match &r.target_move {
        TargetMove::Unchanged => writeln!(s, "{} unchanged at {}", r.target, r.from.short()),
        TargetMove::Moved { to, dry_run: true } => {
            writeln!(
                s,
                "dry run: {} would move {} -> {}",
                r.target,
                r.from.short(),
                to.short()
            )
        }
        TargetMove::Moved { to, .. } => {
            writeln!(s, "{} moved {} -> {}", r.target, r.from.short(), to.short())
        }
        TargetMove::Raced { now } => writeln!(
            s,
            "{} moved during the run (now {}); nothing written, run again",
            r.target,
            now.as_ref().map_or("deleted", gitgo_merge::Oid::short)
        ),
        TargetMove::Parked {
            parked,
            to,
            why,
            dry_run: true,
        } => {
            writeln!(
                s,
                "dry run: {} would park at {parked} ({}): {}",
                gitgo_merge::one_line(&r.target),
                to.short(),
                gitgo_merge::one_line(why)
            )
        }
        TargetMove::Parked {
            parked,
            to,
            why,
            dry_run: false,
        } => {
            writeln!(
                s,
                "{} not moved: {}\nnext: run the train again once that is fixed (the merged result waits at {parked}, {})",
                gitgo_merge::one_line(&r.target),
                gitgo_merge::one_line(why),
                to.short()
            )
        }
        TargetMove::TargetFailsCheck { output } => {
            writeln!(
                s,
                "the check fails on {} itself; no branch blamed:\n{output}",
                r.target
            )
        }
    };
    if let Some(note) = &r.api_not_checked {
        let _ = writeln!(s, "API impact not checked: {}", gitgo_merge::one_line(note));
    }
    if !r.detached_unmerged_worktrees.is_empty() {
        let all_orphaned = r
            .detached_unmerged_worktrees
            .iter()
            .all(|d| d.orphaned_commits > 0);
        let summary = if all_orphaned {
            "hold unmerged commits not on any branch"
        } else {
            "hold orphaned/unmerged or uncommitted work"
        };
        let _ = writeln!(
            s,
            "note: {} detached worktree(s) {summary} (run `{cmd} status` to inspect):",
            r.detached_unmerged_worktrees.len()
        );
        for d in &r.detached_unmerged_worktrees {
            let head_s = d
                .head
                .as_ref()
                .map_or_else(|| "unborn".to_owned(), |o| o.short().to_owned());
            let mut bits = Vec::new();
            if d.orphaned_commits > 0 {
                bits.push(format!(
                    "{} orphaned",
                    plural(d.orphaned_commits, "commit", "commits")
                ));
            } else if let Some(a) = d.ahead
                && a > 0
            {
                bits.push(format!("+{a} ahead"));
            }
            if d.total_dirty_files > 0 {
                bits.push(format!("{} uncommitted", d.total_dirty_files));
            }
            if let Some(err) = &d.error {
                bits.push(format!("uninspected: {}", gitgo_merge::one_line(err)));
            }
            let _ = writeln!(
                s,
                "  {} ({head_s}): {}",
                short_worktree_path(&d.path),
                bits.join(", ")
            );
        }
    }
    if r.hydrated_objects > 0 {
        let _ = writeln!(
            s,
            "hydrated: {} from promisor remote",
            plural(r.hydrated_objects, "missing object", "missing objects")
        );
    }
    if r.checks_run > 0 {
        let _ = writeln!(s, "check runs: {}", r.checks_run);
    }
    if !skipped_config_checks.is_empty() {
        let _ = writeln!(
            s,
            "note: --dry-run skipped `.gitgo/config.toml` `merge.check_commands` ({}); pass `--check` explicitly or omit `--dry-run` to run them",
            skipped_config_checks.join("; ")
        );
    }
    train_next_steps(r, cmd, &mut s);
    if let Some(line) = crate::badge::train_line(r) {
        let _ = writeln!(s, "{line}");
    }
    s
}

/// One line per branch waiting on a person: what to run about it.
fn train_next_steps(r: &train::TrainReport, cmd: &str, s: &mut String) {
    let names: std::collections::BTreeSet<&str> =
        r.branches.iter().map(|b| b.branch.as_str()).collect();
    let waiting: Vec<(&str, &str)> = r
        .branches
        .iter()
        // A branch whose resolution is in this run: that one's line says
        // what to do ("resolve start" would only point back at it).
        .filter(|b| !names.contains(resolve::resolve_branch(&b.branch, &b.tip).as_str()))
        .filter_map(|b| match &b.outcome {
            Outcome::Held { reason }
            | Outcome::Skipped { reason }
            | Outcome::Deferred { reason }
                if b.outcome.needs_attention() =>
            {
                Some((b.branch.as_str(), reason.as_str()))
            }
            _ => None,
        })
        .collect();
    if !waiting.is_empty() {
        let _ = writeln!(s, "next:");
        for (branch, reason) in waiting {
            let _ = writeln!(s, "  {branch}: {}", next_step(cmd, branch, reason));
        }
    }
}

/// What a person does about a branch the train holds.
fn next_step(cmd: &str, branch: &str, reason: &str) -> String {
    let reason = reason.strip_prefix(train::STILL_HELD).unwrap_or(reason);
    // In commands a person pastes: quoted, so `fix$(…)` is a name, not a
    // command substitution.
    let b = &shell_word(branch);
    if reason.contains(train::FILE_DIRECTORY) {
        format!(
            "rename the file or the directory on {branch} and commit; the next train tries again"
        )
    } else if reason.starts_with("conflicts with") {
        format!("{cmd} resolve start {b}, edit, then {cmd} resolve finish {b}")
    } else if reason.starts_with("stale:") {
        format!("merge the target into {branch}, or {cmd} train --stale-days 0 --only {b}")
    } else if let Some(made_for) = resolve::resolution_of(branch)
        && reason.starts_with("drops ")
    {
        format!(
            "redo it: {cmd} resolve start {} --redo; or, if dropping those lines is right: {cmd} release {b} && {cmd} train --report-drops --only {b}",
            shell_word(made_for)
        )
    } else if reason.starts_with("drops ") {
        format!(
            "put those lines back on {branch}, or merge it anyway: {cmd} release {b} && {cmd} train --report-drops --only {b}"
        )
    } else if reason.starts_with(train::UNCHECKED) {
        format!(
            "compare those files on {branch} with the target by hand; if nothing is lost: {cmd} release {b} && {cmd} train --report-drops --only {b}"
        )
    } else if reason.starts_with(train::DROP_CHECK_TIMED_OUT) {
        format!("give it longer: {cmd} train --drop-budget 300 --only {b}")
    } else if reason.starts_with(train::DIRTY_WORKTREE) {
        format!(
            "commit or stash uncommitted changes in that worktree, or run `{cmd} train --allow-dirty-branches --only {b}`"
        )
    } else if reason.starts_with(train::WORKTREE_UNINSPECTED) {
        format!("fix the worktree error above before merging {branch}")
    } else if reason.starts_with(train::API_NOT_CHECKED) {
        format!(
            "pass `--specs DIR` (see `gitgo bump --list-specs`), or `{cmd} train --allow-unchecked-api --only {b}`"
        )
    } else if reason.starts_with(train::DEPS_UNBUILT) {
        format!(
            "add `merge.check_commands` in `.gitgo/config.toml` (or `--check CMD`), or `{cmd} train --allow-unbuilt-deps --only {b}`"
        )
    } else if reason.starts_with(train::DROP_CHECK_FAILED) {
        format!(
            "fix what git reported and run the train again; or compare {branch} with the target by hand and, if nothing is lost: {cmd} train --report-drops --only {b}"
        )
    } else {
        format!("push a fix to {branch} (a new commit is tried again), or {cmd} release {b}")
    }
}

/// `gitgo merge` plus the `--repo` and `--target` this run used, so a
/// suggested command works when pasted.
fn command_prefix(args: &MergeArgs, target: &str) -> String {
    let mut s = "gitgo merge".to_owned();
    if args.repo != std::path::Path::new(".") {
        let _ = write!(s, " --repo {}", shell_word(&args.repo.to_string_lossy()));
    }
    if target != "main" {
        let _ = write!(s, " --target {}", shell_word(target));
    }
    s
}

#[derive(Debug, Default)]
struct BuiltinCheckScope {
    any_lockfile: bool,
    any_manifest_or_api_source: bool,
}

fn is_manifest_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "package.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "Cargo.toml"
            | "go.mod"
            | "Gemfile"
            | "composer.json"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
    )
}

fn is_api_source_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let ext = base.rsplit_once('.').map_or("", |(_, e)| e);
    matches!(
        ext,
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "go"
            | "rs"
            | "rb"
            | "java"
            | "kt"
            | "php"
            | "cs"
    )
}

fn repo_mentions_known_vendor(repo_dir: &std::path::Path) -> bool {
    use std::io::Read as _;
    const MAX_MANIFEST_HINT_BYTES: u64 = 512 * 1024;
    const VENDOR_HINTS: &[&str] = &[
        "stripe",
        "openai",
        "@anthropic-ai",
        "anthropic",
        "twilio",
        "@octokit",
        "supabase",
        "@aws-sdk",
        "boto3",
        "sendgrid",
        "resend",
        "plaid",
        "slack",
        "linear",
    ];
    for file in [
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "Cargo.toml",
        "go.mod",
        "Gemfile",
        "composer.json",
    ] {
        let path = repo_dir.join(file);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(crate::cli_common::open_nofollow_nonblock_flags());
        }
        let Ok(f) = opts.open(&path) else {
            continue;
        };
        if !f.metadata().is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
        let mut raw = Vec::new();
        if f.take(MAX_MANIFEST_HINT_BYTES)
            .read_to_end(&mut raw)
            .is_ok()
        {
            let lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            if VENDOR_HINTS.iter().any(|hint| lower.contains(hint)) {
                return true;
            }
        }
    }
    false
}

/// The checks one train or ship run composes: the user's build or test
/// command, the built-in analysis, branches deferred before the run, the
/// active dependency check mode, and any config commands skipped by `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrainChecks {
    pub(crate) build: Option<String>,
    pub(crate) has_build_check: bool,
    pub(crate) analysis: Option<String>,
    pub(crate) defer: BTreeMap<String, String>,
    pub(crate) deps_check: gitgo_merge::sides::DepsCheckMode,
    pub(crate) skipped_config_checks: Vec<String>,
}

fn resolve_effective_only(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target_tip: &gitgo_merge::Oid,
    branches: &[gitgo_merge::BranchRef],
    only: &[String],
) -> Option<std::collections::HashSet<String>> {
    if only.is_empty() {
        return None;
    }
    let by_name: std::collections::HashMap<&str, &gitgo_merge::BranchRef> =
        branches.iter().map(|b| (b.name.as_str(), b)).collect();
    let normalized: Vec<&str> = only.iter().map(|s| short_name(s)).collect();
    let explicit_resolve_for: std::collections::HashSet<&str> = normalized
        .iter()
        .filter_map(|name| resolve::resolution_of(name))
        .collect();
    let mut picked = std::collections::HashSet::with_capacity(normalized.len());
    for name in normalized {
        if name != policy.target
            && resolve::resolution_of(name).is_none()
            && !explicit_resolve_for.contains(name)
            && let Some(b) = by_name.get(name)
            && policy.excluded(&b.name).is_none()
            && !repo.is_ancestor(&b.tip, target_tip).unwrap_or(false)
            && !holds.get(&b.name, &b.tip).is_some_and(|h| {
                h.manual
                    || !(h.reason.starts_with("conflicts with")
                        || h.reason.starts_with("check `")
                        || h.reason.starts_with("stale:"))
            })
        {
            let res_name = resolve::resolve_branch(&b.name, &b.tip);
            if let Some(res) = by_name.get(res_name.as_str())
                && policy.excluded(&res.name).is_none()
                && repo.is_ancestor(&b.tip, &res.tip).unwrap_or(false)
            {
                picked.insert(res_name);
                continue;
            }
        }
        picked.insert(name.to_owned());
    }
    Some(picked)
}

fn inspect_candidate_changes(
    repo: &Repo,
    policy: &Policy,
    only: &[String],
    configured_vendors: &[String],
    has_specs: bool,
) -> BuiltinCheckScope {
    let Ok(target_tip) = repo.commit(&policy.target) else {
        return BuiltinCheckScope::default();
    };
    let Ok(branches) = repo.branches() else {
        return BuiltinCheckScope::default();
    };
    let holds = Holds::load(repo).unwrap_or_default();
    let effective_only = resolve_effective_only(repo, policy, &holds, &target_tip, &branches, only);
    let has_vendors =
        !configured_vendors.is_empty() || has_specs || repo_mentions_known_vendor(repo.dir());
    let mut scope = BuiltinCheckScope::default();
    for b in &branches {
        if b.name == policy.target {
            continue;
        }
        if effective_only
            .as_ref()
            .is_some_and(|set| !set.contains(b.name.as_str()))
        {
            continue;
        }
        if policy.excluded(&b.name).is_some() {
            continue;
        }
        if repo.is_ancestor(&b.tip, &target_tip).unwrap_or(false) {
            continue;
        }
        if let Some(h) = holds.get(&b.name, &b.tip) {
            let flag_set = (policy.allow_ci && h.reason.contains("--allow-ci"))
                || (policy.allow_breaking && h.reason.contains("--allow-breaking"));
            if h.manual || !flag_set {
                continue;
            }
        }
        let base = repo
            .merge_bases(&target_tip, &b.tip)
            .ok()
            .and_then(|v| v.into_iter().next())
            .unwrap_or_else(|| target_tip.clone());
        let Ok(changes) = repo.diff_tree(&base, &b.tip) else {
            continue;
        };
        for c in changes {
            let path = c.path();
            if gitgo_merge::sides::is_lockfile(path) {
                scope.any_lockfile = true;
            }
            if is_manifest_path(path) || (has_vendors && is_api_source_path(path)) {
                scope.any_manifest_or_api_source = true;
            }
        }
        if scope.any_lockfile && scope.any_manifest_or_api_source {
            break;
        }
    }
    scope
}

/// One check command in its own subshell. The newlines keep a trailing
/// `# comment` from swallowing the closing parenthesis.
fn subshell(command: &str) -> String {
    format!("(\n{command}\n)")
}

/// The configured check commands joined so each must pass.
pub(crate) fn compose_check_commands(commands: &[String]) -> Option<String> {
    let parts: Vec<String> = commands
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(subshell)
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" && "))
    }
}

/// Switches for the built-in analysis steps.
#[derive(Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "internal CLI flag bundle passed to analysis_check"
)]
struct AnalysisOpts<'a> {
    specs: Option<&'a std::path::Path>,
    no_api_check: bool,
    no_deps_check: bool,
    deps_online: bool,
    cfg_deps_enabled: bool,
    cfg_vendors: &'a [String],
    only: &'a [String],
}

/// Exit code of the bump step when the API impact could not be compared
/// (`gitgo bump --require-checked`): the train defers the branch.
const BUMP_NOT_CHECKED: u8 = 3;

/// The built-in analysis for a run: the dependency delta, then the API
/// check and the bump. Each step is its own subshell in a chain, so a
/// failure stops the chain with its own exit code; only the bump step
/// reports "not checked" (exit 3).
fn analysis_check(
    repo: &Repo,
    policy: &Policy,
    o: AnalysisOpts<'_>,
) -> Result<(Option<String>, gitgo_merge::sides::DepsCheckMode), Error> {
    let scope = inspect_candidate_changes(repo, policy, o.only, o.cfg_vendors, o.specs.is_some());
    let deps_needed = !o.no_deps_check && o.cfg_deps_enabled && scope.any_lockfile;
    let api_needed = !o.no_api_check && scope.any_manifest_or_api_source;
    if !deps_needed && !api_needed {
        return Ok((None, gitgo_merge::sides::DepsCheckMode::Unchecked));
    }
    // Looked up only when a step runs: without it the built-in checks
    // cannot run, so that is an error, never a quiet skip.
    let exe = std::env::current_exe().map_err(|e| {
        Error::Invalid(format!(
            "cannot find the gitgo binary to run the built-in checks: {e}"
        ))
    })?;
    let exe_q = posix_shell_word(&exe.to_string_lossy(), "gitgo executable path")?;
    let target_tip = repo.commit(&policy.target)?;
    let base_q = posix_shell_word(target_tip.as_str(), "target commit")?;
    let mut parts: Vec<String> = Vec::new();
    let mut deps_check = gitgo_merge::sides::DepsCheckMode::Unchecked;
    if deps_needed {
        let offline = format!("{exe_q} check --base {base_q} --deps --fail-on block --offline .");
        if o.deps_online {
            deps_check = gitgo_merge::sides::DepsCheckMode::Online;
            // `check` exits 2 when it cannot finish, as when the
            // advisory lookup fails: run it again offline then, so an
            // outage never holds a branch.
            parts.push(subshell(&format!(
                "{exe_q} check --base {base_q} --deps --fail-on block .\n\
                 s=$?\n\
                 if [ \"$s\" -ne 2 ]; then exit \"$s\"; fi\n\
                 echo \"warning: OSV advisory lookup failed; fell back to offline dependency checks\" >&2\n\
                 {offline}"
            )));
        } else {
            deps_check = gitgo_merge::sides::DepsCheckMode::Offline;
            parts.push(offline);
        }
    }
    if api_needed {
        let specs_q = match o.specs {
            Some(specs) => {
                let abs_specs = if specs.is_absolute() {
                    specs.to_path_buf()
                } else {
                    std::env::current_dir().map_or_else(|_| specs.to_path_buf(), |d| d.join(specs))
                };
                Some(posix_shell_word(
                    &abs_specs.to_string_lossy(),
                    "--specs path",
                )?)
            }
            None => None,
        };
        let mut api_cmd = format!("{exe_q} check --base {base_q} --api --fail-on block");
        if let Some(ref sq) = specs_q {
            let _ = write!(api_cmd, " --specs {sq}");
        }
        api_cmd.push_str(" .");
        parts.push(api_cmd);

        let mut bump = format!("{exe_q} bump --base {base_q} --fail-on breaking --require-checked");
        if let Some(ref sq) = specs_q {
            let _ = write!(bump, " --specs {sq}");
        }
        bump.push_str(" .");
        // Exit 2 here is bump refusing the flag or failing to run: the API
        // was not compared, so it is never a pass.
        parts.push(subshell(&format!(
            "{bump}\n\
             s=$?\n\
             if [ \"$s\" -eq 2 ]; then\n\
             echo \"API impact could not be compared: gitgo bump exited 2\" >&2\n\
             exit {BUMP_NOT_CHECKED}\n\
             fi\n\
             exit \"$s\""
        )));
    }
    Ok((Some(parts.join(" && ")), deps_check))
}

/// Manifests whose direct dependencies a lockfile pins in the same folder.
const MANIFEST_NAMES: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
    "go.mod",
    "Gemfile",
    "composer.json",
];

/// The (major, minor) of a locked version, or `None` when it has none.
fn major_minor(version: &str) -> Option<(u64, u64)> {
    let v = version.trim_start_matches(|c: char| !c.is_ascii_digit());
    let mut parts = v.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Largest lockfile or manifest read for the dependency check.
const DEPS_FILE_MAX: u64 = 16 << 20;

/// What a file read at one commit gives: nothing, a file that cannot be
/// read (with the reason), or its text.
enum Read {
    Absent,
    Unreadable(String),
    Text(String),
}

fn read_text(repo: &Repo, commit: &gitgo_merge::Oid, path: &str) -> Result<Read, Error> {
    let Some(entry) = repo.file_at(commit, path)? else {
        return Ok(Read::Absent);
    };
    if entry.kind != "blob" {
        return Ok(Read::Unreadable("it is not a regular file".into()));
    }
    Ok(match repo.blob(&entry.oid, DEPS_FILE_MAX)? {
        Some(bytes) => Read::Text(String::from_utf8_lossy(&bytes).into_owned()),
        None => Read::Unreadable("it is larger than 16 MiB".into()),
    })
}

/// The major numbers a dependency's requirements mention, and whether some
/// requirement names none (then any locked copy may be the declared one).
#[derive(Default)]
struct Declared {
    majors: BTreeSet<u64>,
    any: bool,
}

type DeclaredMap = BTreeMap<(gitgo_inventory::Ecosystem, String), Declared>;

/// Every dependency declared by a manifest anywhere in the tree at `tip`, so
/// a workspace member's dependencies count. The flag is false when a
/// manifest could not be read.
fn declared_dependencies(
    repo: &Repo,
    tip: &gitgo_merge::Oid,
) -> Result<(DeclaredMap, bool), Error> {
    let listed = repo.ok(&[
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        "--name-only",
        tip.as_str(),
    ])?;
    let mut out = DeclaredMap::new();
    let mut complete = true;
    for raw in listed.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let path = String::from_utf8_lossy(raw).into_owned();
        let file = path.rsplit('/').next().unwrap_or(path.as_str());
        if !MANIFEST_NAMES.contains(&file) {
            continue;
        }
        let Read::Text(text) = read_text(repo, tip, &path)? else {
            complete = false;
            continue;
        };
        let Some(m) = gitgo_inventory::parse_manifest(&path, &text) else {
            continue;
        };
        for d in &m.dependencies {
            let entry = out
                .entry((m.ecosystem, m.ecosystem.normalize(&d.name)))
                .or_default();
            let req = d
                .requirement
                .as_deref()
                .or(d.version.as_deref())
                .unwrap_or("");
            let nums: BTreeSet<u64> = req
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|t| t.parse().ok())
                .collect();
            if nums.is_empty() {
                entry.any = true;
            } else {
                entry.majors.extend(nums);
            }
        }
    }
    Ok((out, complete))
}

/// What one lockfile's change came to for the dependency check.
enum Moves {
    Found(Vec<String>),
    Unreadable(String),
}

/// Direct dependencies of one lockfile whose locked minor or major version
/// changed in `tip` (a dependency added or removed is not a move). A
/// lockfile that cannot be read at all is reported as such, never as "no
/// moves".
fn lockfile_moves(
    repo: &Repo,
    base: &gitgo_merge::Oid,
    tip: &gitgo_merge::Oid,
    lock_path: &str,
    declared: &DeclaredMap,
) -> Result<Moves, Error> {
    type Copies = BTreeSet<(u64, u64)>;
    let file = lock_path.rsplit('/').next().unwrap_or(lock_path);
    let unreadable = |why: &str| Moves::Unreadable(format!("`{file}` could not be read: {why}"));
    let (old_text, new_text) = match (
        read_text(repo, base, lock_path)?,
        read_text(repo, tip, lock_path)?,
    ) {
        // Added or removed is not a move.
        (Read::Absent, _) | (_, Read::Absent) => return Ok(Moves::Found(Vec::new())),
        (Read::Unreadable(why), _) | (_, Read::Unreadable(why)) => return Ok(unreadable(&why)),
        (Read::Text(o), Read::Text(n)) => (o, n),
    };
    let (old_pkgs, new_pkgs) = match (
        gitgo_inventory::parse_lockfile(lock_path, &old_text),
        gitgo_inventory::parse_lockfile(lock_path, &new_text),
    ) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) | (_, Err(e)) => return Ok(unreadable(&e)),
    };
    let mut copies: BTreeMap<(gitgo_inventory::Ecosystem, String), (Copies, Copies)> =
        BTreeMap::new();
    // A declared dependency whose version cannot be read as major.minor
    // cannot be shown unmoved: it counts as moved.
    let mut moved: BTreeSet<String> = BTreeSet::new();
    for (pkgs, side) in [(&old_pkgs, 0), (&new_pkgs, 1)] {
        for p in pkgs {
            let key = (p.ecosystem, p.name.clone());
            if !declared.contains_key(&key) {
                continue;
            }
            match major_minor(&p.version) {
                Some(mm) => {
                    let slot = copies.entry(key).or_default();
                    if side == 0 {
                        slot.0.insert(mm);
                    } else {
                        slot.1.insert(mm);
                    }
                }
                None => {
                    moved.insert(p.name.clone());
                }
            }
        }
    }
    for (key, (old, new)) in copies {
        // A name can have several locked copies (a transitive one beside
        // the declared one): only the copies the manifests' requirements
        // name are compared. None named, or none matching: all of them.
        let Some(d) = declared.get(&key) else {
            continue;
        };
        let pick = |set: Copies| -> Copies {
            let named: Copies = set
                .iter()
                .copied()
                .filter(|(major, _)| d.any || d.majors.contains(major))
                .collect();
            if named.is_empty() { set } else { named }
        };
        let (old, new) = (pick(old), pick(new));
        // Added or removed is not a move: only a version on both sides.
        if !old.is_empty() && !new.is_empty() && old != new {
            moved.insert(key.1);
        }
    }
    Ok(Moves::Found(moved.into_iter().collect()))
}

/// The reason a branch waits when its dependency change was not built or
/// tested. `detail` says what was found.
fn deps_defer_reason(detail: &str) -> String {
    format!(
        "{}{detail}; add check_commands under [merge] in .gitgo/config.toml, or pass --allow-unbuilt-deps",
        gitgo_merge::train::DEPS_UNBUILT
    )
}

/// Branches whose lockfile moves a direct dependency to a new minor or
/// major version, or whose lockfile cannot be read: they are deferred when
/// no build or test runs. Patch and transitive moves stay warnings.
fn unbuilt_dependency_defers(
    repo: &Repo,
    policy: &Policy,
    only: &[String],
) -> Result<BTreeMap<String, String>, Error> {
    let mut out = BTreeMap::new();
    let target_tip = repo.commit(&policy.target)?;
    let branches = repo.branches()?;
    let holds = Holds::load(repo).unwrap_or_default();
    let effective_only = resolve_effective_only(repo, policy, &holds, &target_tip, &branches, only);
    for b in branches {
        if b.name == policy.target
            || effective_only
                .as_ref()
                .is_some_and(|set| !set.contains(b.name.as_str()))
            || policy.excluded(&b.name).is_some()
            || repo.is_ancestor(&b.tip, &target_tip).unwrap_or(false)
        {
            continue;
        }
        // Nothing to compare against is a reason to wait, never a pass.
        let base = match repo.merge_bases(&target_tip, &b.tip) {
            Ok(v) => {
                if let Some(base) = v.into_iter().next() {
                    base
                } else {
                    out.insert(
                        b.name.clone(),
                        deps_defer_reason("no common commit with the target"),
                    );
                    continue;
                }
            }
            Err(e) => {
                out.insert(
                    b.name.clone(),
                    deps_defer_reason(&format!("could not compare with the target: {e}")),
                );
                continue;
            }
        };
        let changes = match repo.diff_tree(&base, &b.tip) {
            Ok(c) => c,
            Err(e) => {
                out.insert(
                    b.name.clone(),
                    deps_defer_reason(&format!("could not read the branch's changes: {e}")),
                );
                continue;
            }
        };
        let lockfiles: Vec<&str> = changes
            .iter()
            .filter(|c| c.status != 'D' && gitgo_merge::sides::is_lockfile(c.path()))
            .map(gitgo_merge::Change::path)
            .collect();
        if lockfiles.is_empty() {
            continue;
        }
        let (declared, complete) = declared_dependencies(repo, &b.tip)?;
        let mut names: Vec<String> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        if !complete {
            problems.push("a manifest in the tree could not be read".to_owned());
        }
        for lock in lockfiles {
            match lockfile_moves(repo, &base, &b.tip, lock, &declared)? {
                Moves::Found(found) => names.extend(found),
                Moves::Unreadable(why) => problems.push(why),
            }
        }
        let mut parts = Vec::new();
        if !names.is_empty() {
            names.sort();
            names.dedup();
            parts.push(format!("{} (minor or major)", names.join(", ")));
        }
        parts.extend(problems);
        if !parts.is_empty() {
            out.insert(b.name.clone(), deps_defer_reason(&parts.join("; ")));
        }
    }
    Ok(out)
}

fn build_train_check(
    repo: &Repo,
    policy: &Policy,
    t: &TrainArgs,
    cfg_check_commands: &[String],
    cfg_deps_enabled: bool,
    cfg_vendors: &[String],
) -> Result<TrainChecks, Error> {
    let mut skipped_config_checks: Vec<String> = Vec::new();
    let build = if let Some(cmd) = t.check.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(subshell(cmd))
    } else if !t.no_check {
        let non_empty_cfg: Vec<String> = cfg_check_commands
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect();
        if t.dry_run {
            skipped_config_checks = non_empty_cfg;
            None
        } else {
            compose_check_commands(&non_empty_cfg)
        }
    } else {
        None
    };
    let has_build_check = build.is_some();
    let (analysis, deps_check) = analysis_check(
        repo,
        policy,
        AnalysisOpts {
            specs: t.specs.as_deref(),
            no_api_check: t.no_api_check,
            no_deps_check: t.no_deps_check,
            deps_online: t.deps_online && !t.offline,
            cfg_deps_enabled,
            cfg_vendors,
            only: &t.only,
        },
    )?;
    // Nothing built or tested: a direct dependency that moved minor or major
    // waits for a person (or a build check) instead of merging unbuilt.
    let defer = if build.is_none() && skipped_config_checks.is_empty() && !t.allow_unbuilt_deps {
        unbuilt_dependency_defers(repo, policy, &t.only)?
    } else {
        BTreeMap::new()
    };
    Ok(TrainChecks {
        build,
        has_build_check,
        analysis,
        defer,
        deps_check,
        skipped_config_checks,
    })
}

/// The built-in analysis `merge ship` runs with its check (no API spec
/// directory is given: an API impact then waits, see `--allow-unchecked-api`).
pub(crate) fn ship_analysis(
    repo: &Repo,
    policy: &Policy,
    only: &[String],
    cfg_deps_enabled: bool,
    cfg_vendors: &[String],
) -> Result<(Option<String>, gitgo_merge::sides::DepsCheckMode), Error> {
    analysis_check(
        repo,
        policy,
        AnalysisOpts {
            specs: None,
            no_api_check: false,
            no_deps_check: false,
            deps_online: false,
            cfg_deps_enabled,
            cfg_vendors,
            only,
        },
    )
}

/// Strict POSIX `/bin/sh` single-quoting for commands passed to `/bin/sh -c`.
/// Rejects any control character (including newlines and NULs) rather than
/// emitting bash-only `$'...'` syntax that POSIX `dash` misparses.
fn posix_shell_word(word: &str, label: &str) -> Result<String, Error> {
    if word.chars().any(char::is_control) {
        return Err(Error::Invalid(format!(
            "{label} contains control characters and cannot be passed to `/bin/sh`"
        )));
    }
    Ok(posix_quote(word))
}

fn posix_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@+,".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// `word`, quoted for a POSIX shell when it needs to be (never emits
/// bash-only `$'...'` syntax; control characters are flattened for one-line
/// display safety).
fn shell_word(word: &str) -> String {
    if word.chars().any(char::is_control) {
        let safe = gitgo_merge::one_line(word);
        posix_quote(&safe)
    } else {
        posix_quote(word)
    }
}

/// Opens `path`, saying plainly what is wrong with it when that fails.
/// When `read_only` is true (e.g. `gitgo merge check`), uses [`Repo::open_read_only`]
/// so harmless CI/LFS config keys (`filter.lfs.clean`, `core.editor`, etc.) do not
/// block read-only checks while still enforcing the `GIT_DIR` guard.
fn open_repo(path: &std::path::Path, read_only: bool) -> Result<Repo, Error> {
    if !path.is_dir() {
        return Err(Error::NotFound(format!(
            "{}: no such directory (pass --repo with a path inside a git repository)",
            path.display()
        )));
    }
    let opened = if read_only {
        Repo::open_read_only(path)
    } else {
        Repo::open(path)
    };
    let repo = opened.map_err(|e| match e {
        Error::Git(m) if m.contains("not a git repository") => Error::NotFound(format!(
            "{} is not inside a git repository (pass --repo with a path inside one)",
            path.display()
        )),
        e => e,
    })?;
    // git itself would follow `GIT_DIR`; gitgo merge works on --repo only.
    // Moving the target of a repository other than the one meant is worse
    // than stopping.
    if let Some(dir) = std::env::var_os("GIT_DIR").filter(|d| !d.is_empty()) {
        let canon = |p: &std::path::Path| {
            std::path::absolute(p)
                .ok()
                .and_then(|p| p.canonicalize().ok())
                .unwrap_or_else(|| p.to_path_buf())
        };
        let want = canon(std::path::Path::new(&dir));
        if want != canon(repo.git_dir()) && want != canon(repo.common_dir()) {
            return Err(Error::Invalid(format!(
                "GIT_DIR is {}, but {} belongs to the repository at {}; gitgo merge works on --repo only: unset GIT_DIR, or pass --repo for the one you mean",
                want.display(),
                path.display(),
                repo.common_dir().display()
            )));
        }
    }
    Ok(repo)
}

/// The target (when the command needs it) and every branch in `named`
/// exist; a missing one is an error naming what is there.
fn check_branches(
    repo: &Repo,
    target: &str,
    needs_target: bool,
    named: &[&String],
) -> Result<(), Error> {
    let branches: Vec<String> = repo.branches()?.into_iter().map(|b| b.name).collect();
    let has = |n: &str| branches.iter().any(|b| b == n);
    if needs_target && !has(target) {
        let usual: Vec<&str> = ["main", "master", "trunk", "develop"]
            .into_iter()
            .filter(|n| *n != target && has(n))
            .collect();
        let hint = match usual.first() {
            Some(n) => format!("; pass --target {n}"),
            None if branches.is_empty() => " (the repository has no branches yet)".to_owned(),
            None => "; pass --target with the branch the others merge into".to_owned(),
        };
        return Err(Error::NotFound(format!("no branch `{target}`{hint}")));
    }
    let missing: Vec<&str> = named
        .iter()
        .map(|n| gitgo_merge::holds::short_name(n))
        .filter(|n| !has(n))
        .collect();
    if !missing.is_empty() {
        let mut known = branches.clone();
        known.truncate(20);
        return Err(Error::NotFound(format!(
            "no branch {}; branches here: {}",
            missing
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(", "),
            known.join(", ")
        )));
    }
    Ok(())
}

fn left_out_note(left_out: &[String]) -> String {
    if left_out.is_empty() {
        String::new()
    } else {
        format!("; left out: {}", left_out.join(", "))
    }
}

/// The first line of a log that `--log` started. Only a file that starts
/// with it is ever trimmed; any other file is only appended to.
const LOG_HEADER: &str =
    "# gitgo merge snapshot log: one line per run, older half dropped past 256 KiB\n";

/// Appends `text` to `path`. See [`append_capped`].
fn append_log(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    append_capped(path, text, 256 << 10)
}

/// Appends `text` to `path` under a lock on the file, so two runs never
/// interleave. A new file starts with [`LOG_HEADER`]. A file that starts
/// with it, is not a link, and is over `cap` bytes is trimmed: its newer
/// half and `text` go to a new file beside it, renamed over it, so a
/// reader or a crash sees the old log or the new one. Any other file (a
/// mistyped `--log notes.md`) is only appended to, never cut.
fn append_capped(path: &std::path::Path, text: &str, cap: u64) -> std::io::Result<()> {
    use std::io::Write as _;
    // Another run may rename a trimmed log over the file this one opened
    // while it waits for the lock: then the new file is locked instead.
    for _ in 0..100 {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        file.lock()?;
        if !still_at(&file, path) {
            continue;
        }
        let len = file.metadata()?.len();
        if len == 0 {
            return file.write_all(format!("{LOG_HEADER}{text}").as_bytes());
        }
        let link = std::fs::symlink_metadata(path)?.file_type().is_symlink();
        if len <= cap || link || !starts_with_header(&file)? {
            return file.write_all(text.as_bytes());
        }
        return match trim_into(path, &file, text) {
            Ok(()) => Ok(()),
            Err(e) => {
                // The line is kept even when trimming fails.
                file.write_all(text.as_bytes())?;
                Err(std::io::Error::new(
                    e.kind(),
                    format!("appended, but could not trim it: {e}"),
                ))
            }
        };
    }
    Err(std::io::Error::other(
        "the file kept being replaced while waiting for its lock",
    ))
}

/// Whether `path` still names the file `file` has open.
fn still_at(file: &std::fs::File, path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match (file.metadata(), std::fs::metadata(path)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
        true
    }
}

/// Whether the open log starts with [`LOG_HEADER`].
fn starts_with_header(file: &std::fs::File) -> std::io::Result<bool> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = file;
    f.seek(SeekFrom::Start(0))?;
    let mut head = Vec::new();
    f.take(LOG_HEADER.len() as u64).read_to_end(&mut head)?;
    Ok(head == LOG_HEADER.as_bytes())
}

/// Writes the header, the newer half of the locked log `file` and `text`
/// to a new file beside `path`, then renames it over `path`.
fn trim_into(path: &std::path::Path, file: &std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = file;
    f.seek(SeekFrom::Start(0))?;
    let mut old = Vec::new();
    f.read_to_end(&mut old)?;
    let start = LOG_HEADER.len().min(old.len());
    let half = start + (old.len() - start) / 2;
    let cut = old[half..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(old.len(), |i| half + i + 1);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => std::path::Path::new("."),
    };
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = dir.join(format!(".{name}.gitgo-{}-{nanos}", std::process::id()));
    let parts = [LOG_HEADER.as_bytes(), &old[cut..], text.as_bytes()];
    replace_with_new_file(path, &tmp, file.metadata()?.permissions(), &parts)
}

/// Writes `parts` to `tmp`, a file that must not exist yet, with
/// `permissions`, flushes it, and renames it over `path`. `tmp` is removed
/// on failure only once this call made it: a file already there under that
/// name is someone else's, and is left alone.
fn replace_with_new_file(
    path: &std::path::Path,
    tmp: &std::path::Path,
    permissions: std::fs::Permissions,
    parts: &[&[u8]],
) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    let written = out
        .set_permissions(permissions)
        .and_then(|()| parts.iter().try_for_each(|p| out.write_all(p)))
        .and_then(|()| out.sync_all())
        .and_then(|()| std::fs::rename(tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    written
}

/// `t` (Unix seconds) as `YYYY-MM-DDTHH:MM:SSZ`.
#[allow(
    clippy::many_single_char_names,
    reason = "the published algorithm's names"
)]
fn utc(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn ago(t: i64) -> String {
    let d = gitgo_merge::now() - t;
    match d {
        ..60 => format!("{d}s ago"),
        60..3600 => format!("{}m ago", d / 60),
        3600..86_400 => format!("{}h ago", d / 3600),
        _ => format!("{}d ago", d / 86_400),
    }
}

/// In JSON, a file/directory conflict's path as people know it (`conf`),
/// with git's stand-in name (`conf~<id>`) under `stand_in`.
fn shown_paths(conflicts: &[gitgo_merge::tree::ConflictFile], v: &mut serde_json::Value) {
    let Some(rows) = v.as_array_mut() else {
        return;
    };
    for (c, row) in conflicts.iter().zip(rows) {
        if c.shown_path() != c.path {
            row["stand_in"] = c.path.clone().into();
            row["path"] = c.shown_path().into();
        }
    }
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<(), Error> {
    // Sampled lines (lines a merge drops) may hold a secret.
    fn redact(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if k == "sample"
                        && let serde_json::Value::Array(lines) = x
                    {
                        for l in lines.iter_mut() {
                            if let Some(t) = l.as_str() {
                                *l = gitgo_merge::gate::redact(t).into();
                            }
                        }
                    } else {
                        redact(x);
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(redact),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(v)?;
    redact(&mut value);
    // JSON escapes control characters itself; the marks it keeps are
    // escaped here.
    out(&format!(
        "{}\n",
        gitgo_merge::visible_json(&serde_json::to_string_pretty(&value)?)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        LOG_HEADER, SnapshotRun, append_capped, append_log, replace_with_new_file, snapshot_cmd,
    };
    use super::{MergeArgs, MergeCommand, command_prefix, compose_check_commands, render_map};
    use gitgo_merge::map::{self, State};
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-log-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "git {args:?}: {err}");
        String::from_utf8(out.stdout).unwrap()
    }

    // A run that finds the snapshot lock held takes nothing, marks a pending
    // pass and returns at once. The next run takes the snapshot and clears
    // the mark; the lock file stays.
    #[test]
    fn a_snapshot_run_never_stacks_on_a_running_one() {
        let dir = scratch("snaplock");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "one\n").unwrap();
        git(&dir, &["add", "a.txt"]);
        git(&dir, &["commit", "-q", "-m", "one"]);
        std::fs::write(dir.join("a.txt"), "two\n").unwrap();
        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let state = repo.common_dir().join("gitgo-merge");
        std::fs::create_dir_all(&state).unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(state.join("snapshot.lock"))
            .unwrap();
        held.try_lock().unwrap();
        // Outside the worktree, or the snapshot would take the log too.
        let logs = scratch("snaplog");
        let log = logs.join("snap.log");
        let run = SnapshotRun {
            all_worktrees: false,
            quiet: true,
            tracked_only: false,
            log: Some(&log),
            json: false,
        };
        let refs = || {
            git(
                &dir,
                &["for-each-ref", "--format=%(refname)", "refs/gitgo/"],
            )
        };
        let started = Instant::now();
        assert_eq!(snapshot_cmd(&repo, &run).unwrap(), ExitCode::SUCCESS);
        // No pass was taken: a loaded machine still answers in well under this.
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(refs(), "");
        assert!(state.join("snapshot.pending").exists());
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.ends_with(": another snapshot is running; it will run again\n"),
            "{text}"
        );
        held.unlock().unwrap();
        assert_eq!(snapshot_cmd(&repo, &run).unwrap(), ExitCode::SUCCESS);
        assert_eq!(refs(), "refs/gitgo/snapshots/heads/main\n");
        assert!(!state.join("snapshot.pending").exists());
        assert!(state.join("snapshot.lock").exists());
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains(": saved 1 path(s) to refs/gitgo/snapshots/heads/main ("),
            "{text}"
        );
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&logs).unwrap();
    }

    // The lock and the pending mark were shared by every linked worktree:
    // a run in one worktree while another was saving marked the shared
    // mark and exited, and the holder's next pass saved its own tree again,
    // never this one. Each worktree has its own lock now.
    #[test]
    fn a_run_in_one_worktree_never_leaves_its_work_to_a_run_in_another() {
        let root = scratch("wtlock");
        let main = root.join("main");
        let other = root.join("other");
        std::fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "one\n").unwrap();
        git(&main, &["add", "a.txt"]);
        git(&main, &["commit", "-q", "-m", "one"]);
        git(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat",
                other.to_str().unwrap(),
            ],
        );
        std::fs::write(other.join("a.txt"), "two\n").unwrap();
        let main_repo = gitgo_merge::Repo::open(&main).unwrap();
        let other_repo = gitgo_merge::Repo::open(&other).unwrap();
        let hold = |repo: &gitgo_merge::Repo| {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(
                    gitgo_merge::snapshot::lock_dir(repo)
                        .unwrap()
                        .join("snapshot.lock"),
                )
                .unwrap();
            f.try_lock().unwrap();
            f
        };
        let tip = |name: &str| {
            git(
                &main,
                &[
                    "for-each-ref",
                    "--format=%(objectname)",
                    &format!("refs/gitgo/snapshots/heads/{name}"),
                ],
            )
            .trim()
            .to_owned()
        };
        let mut run = SnapshotRun {
            all_worktrees: false,
            quiet: true,
            tracked_only: false,
            log: None,
            json: false,
        };
        // The main worktree is mid-snapshot: the other one saves its own.
        let main_lock = hold(&main_repo);
        assert_eq!(snapshot_cmd(&other_repo, &run).unwrap(), ExitCode::SUCCESS);
        let first = tip("feat");
        assert!(!first.is_empty(), "the other worktree was not saved");
        let main_state = gitgo_merge::snapshot::lock_dir(&main_repo).unwrap();
        assert!(!main_state.join("snapshot.pending").exists());
        main_lock.unlock().unwrap();
        drop(main_lock);
        // A run over every worktree skips the one being saved, and marks
        // that one's own pending pass.
        std::fs::write(other.join("a.txt"), "three\n").unwrap();
        std::fs::write(main.join("a.txt"), "main\n").unwrap();
        let other_lock = hold(&other_repo);
        run.all_worktrees = true;
        assert_eq!(snapshot_cmd(&main_repo, &run).unwrap(), ExitCode::SUCCESS);
        assert!(!tip("main").is_empty(), "the main worktree was not saved");
        assert_eq!(tip("feat"), first);
        let other_state = gitgo_merge::snapshot::lock_dir(&other_repo).unwrap();
        assert!(other_state.join("snapshot.pending").exists());
        other_lock.unlock().unwrap();
        drop(other_lock);
        run.all_worktrees = false;
        assert_eq!(snapshot_cmd(&other_repo, &run).unwrap(), ExitCode::SUCCESS);
        assert_ne!(tip("feat"), first);
        assert!(!other_state.join("snapshot.pending").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    // A `--log` path that is not a log this tool started (a typo, a notes
    // file) is only appended to, however big it is.
    #[test]
    fn a_file_the_log_did_not_start_is_never_cut() {
        let dir = scratch("foreign");
        let path = dir.join("notes.md");
        let mut notes = String::new();
        for i in 0..12_000 {
            let _ = writeln!(notes, "note {i}: something to keep");
        }
        assert!(notes.len() > 256 << 10);
        std::fs::write(&path, &notes).unwrap();
        append_log(&path, "2026-12-04T00:00:00Z /repo: nothing new\n").unwrap();
        let now = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            now,
            format!("{notes}2026-12-04T00:00:00Z /repo: nothing new\n")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Our own log is trimmed by a new file renamed over it, header kept.
    #[test]
    fn the_logs_own_file_is_trimmed_by_replacing_it() {
        let dir = scratch("own");
        let path = dir.join("snap.log");
        for i in 0..400 {
            append_capped(&path, &format!("line {i} of the snapshot log\n"), 2048).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(LOG_HEADER), "{text}");
        assert!(text.len() < 4096, "{}", text.len());
        assert!(text.ends_with("line 399 of the snapshot log\n"), "{text}");
        // Whole lines only, and no temporary file left behind.
        for l in text.lines().skip(1) {
            assert!(l.starts_with("line ") && l.ends_with(" log"), "{l:?}");
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // R3-8: the temporary name was removed whenever the write failed, also
    // when it failed because a file of that name was already there: the
    // trim deleted a file it never made.
    #[test]
    fn a_file_already_at_the_temporary_name_is_never_removed() {
        let dir = scratch("tmpname");
        let path = dir.join("snap.log");
        std::fs::write(&path, "old log\n").unwrap();
        let tmp = dir.join(".snap.log.gitgo-1-2");
        std::fs::write(&tmp, "someone else's file\n").unwrap();
        let perms = std::fs::metadata(&path).unwrap().permissions();
        let err = replace_with_new_file(&path, &tmp, perms, &[b"new log\n"]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(
            std::fs::read_to_string(&tmp).unwrap(),
            "someone else's file\n"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old log\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Runs at the same time each add their lines whole.
    #[test]
    fn runs_at_the_same_time_never_interleave() {
        let dir = scratch("race");
        let path = dir.join("snap.log");
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..150 {
                        let line = format!("t{t} n{i} {}\n", "x".repeat(40));
                        append_capped(&path, &line, 4096).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(LOG_HEADER));
        for l in text.lines().skip(1) {
            assert!(l.starts_with('t') && l.ends_with(&"x".repeat(40)), "{l:?}");
        }
        assert!(text.len() < 3 * 4096, "{}", text.len());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn compose_check_commands_and_map_next_steps_handle_pairwise_conflicts_and_spaces() {
        assert_eq!(compose_check_commands(&[]), None);
        assert_eq!(
            compose_check_commands(&["cargo test --lib".into(), "npm test".into()]),
            Some("(\ncargo test --lib\n) && (\nnpm test\n)".into())
        );

        let args = MergeArgs {
            repo: PathBuf::from("/tmp/my repo with spaces"),
            target: None,
            json: false,
            format: None,
            command: MergeCommand::Hold {
                branch: "feat/a".into(),
                reason: Vec::new(),
            },
        };
        let cmd = command_prefix(&args, "main");
        assert_eq!(cmd, "gitgo merge --repo '/tmp/my repo with spaces'");

        let oid = gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap();
        let make_branch = |name: &str| map::BranchStatus {
            name: name.to_owned(),
            tip: oid.clone(),
            committed_at: 0,
            subject: "s".to_owned(),
            ahead: 1,
            behind: 0,
            state: State::Clean,
            conflicts: Vec::new(),
            files: vec!["src/a.ts".to_owned()],
            fork_age_days: None,
            behind_days: None,
            stale: false,
            draft: false,
            hold: None,
            worktree: None,
        };
        let branch_map = map::BranchMap {
            target: "main".to_owned(),
            target_tip: oid.clone(),
            branches: vec![make_branch("feat/a"), make_branch("feat/b")],
            overlaps: vec![map::Overlap {
                a: "feat/a".to_owned(),
                b: "feat/b".to_owned(),
                files: vec!["src/a.ts".to_owned()],
                conflicts: Some(vec!["src/a.ts".to_owned()]),
            }],
            partial: false,
            shallow: false,
            dirty_worktrees: Vec::new(),
            dirty_overlaps: Vec::new(),
            worktrees: Vec::new(),
            uninspected_worktrees: 0,
            worktrees_truncated: false,
            capabilities: gitgo_merge::RepoCapabilities::default(),
        };
        let rendered = render_map(&branch_map, &cmd);
        assert!(
            rendered.contains(
                "next: gitgo merge --repo '/tmp/my repo with spaces' train merges the clean branches (deferring mutually conflicting ones)"
            ),
            "{rendered}"
        );
    }

    // `( npm test # unit )` on one line comments out the `)`: every check
    // was a shell syntax error.
    #[test]
    fn a_check_command_ending_in_a_comment_still_composes() {
        let passes = |cmds: &[&str]| {
            let cmds: Vec<String> = cmds.iter().map(|c| (*c).to_owned()).collect();
            let joined = compose_check_commands(&cmds).unwrap();
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&joined)
                .status()
                .unwrap()
                .success()
        };
        assert!(passes(&["true # unit", "true # lint"]));
        assert!(!passes(&["true # unit", "false"]));
        assert!(!passes(&["false # unit", "true"]));
    }

    #[derive(clap::Parser)]
    struct TrainCli {
        #[command(flatten)]
        train: super::TrainArgs,
    }

    fn train_checks(repo: &gitgo_merge::Repo, args: &[&str]) -> super::TrainChecks {
        use clap::Parser as _;
        let cli =
            TrainCli::try_parse_from(std::iter::once("train").chain(args.iter().copied())).unwrap();
        super::build_train_check(
            repo,
            &gitgo_merge::Policy::default(),
            &cli.train,
            &[],
            true,
            &[],
        )
        .unwrap()
    }

    // The dependency check the train adds for a lockfile change went to
    // api.osv.dev by default: offline, or with the lookup down, it held the
    // branch.
    #[test]
    fn the_trains_dependency_check_is_offline_unless_asked() {
        use clap::Parser as _;
        let dir = scratch("deps-offline");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "x\n").unwrap();
        git(&dir, &["add", "README.md"]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        git(&dir, &["checkout", "-q", "-b", "feat/lock"]);
        std::fs::write(dir.join("Cargo.lock"), "version = 3\n").unwrap();
        git(&dir, &["add", "Cargo.lock"]);
        git(&dir, &["commit", "-q", "-m", "lock"]);
        git(&dir, &["checkout", "-q", "main"]);
        let repo = gitgo_merge::Repo::open(&dir).unwrap();

        let plain = train_checks(&repo, &["--check", "true # unit"]);
        let analysis = plain.analysis.clone().unwrap();
        assert!(
            analysis.contains(" --deps --fail-on block --offline ."),
            "{analysis}"
        );
        assert!(!analysis.contains("block .\n"), "{analysis}");
        assert_eq!(plain.build.as_deref(), Some("(\ntrue # unit\n)"));

        let online = train_checks(&repo, &["--deps-online"]).analysis.unwrap();
        assert!(online.contains(" --deps --fail-on block .\n"), "{online}");
        assert!(
            online.contains(" --deps --fail-on block --offline ."),
            "{online}"
        );
        assert!(
            TrainCli::try_parse_from(["train", "--offline", "--deps-online"]).is_err(),
            "--offline and --deps-online contradict each other"
        );

        // Run it with a stand-in for gitgo: a failed lookup (exit 2) falls
        // back to the offline check; findings (exit 1) still fail.
        let exe = super::shell_word(&std::env::current_exe().unwrap().to_string_lossy());
        let fake = dir.join("fake-gitgo");
        std::fs::write(
            &fake,
            "#!/bin/sh\ncase \"$*\" in *--offline*) exit \"$OFFLINE\";; *) exit \"$ONLINE\";; esac\n",
        )
        .unwrap();
        let stand_in = format!("/bin/sh {}", super::shell_word(&fake.to_string_lossy()));
        let script = online.replace(&exe, &stand_in);
        assert_eq!(script.matches(&stand_in).count(), 2, "{script}");
        for (on, off, passes) in [
            ("0", "1", true),
            ("1", "0", false),
            ("2", "0", true),
            ("2", "1", false),
        ] {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&script)
                .env("ONLINE", on)
                .env("OFFLINE", off)
                .output()
                .unwrap();
            assert_eq!(out.status.success(), passes, "online {on}, offline {off}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            if on == "2" {
                assert!(
                    stderr.contains("warning: OSV advisory lookup failed; fell back to offline dependency checks"),
                    "expected fallback stderr warning for online=2: {stderr}"
                );
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "covers candidate filtering, deps mode, build check, and dry-run config command skipping"
    )]
    fn build_train_check_tracks_build_check_deps_mode_and_candidate_filters() {
        use clap::Parser as _;
        let dir = scratch("train-built-check-scope");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "base\n").unwrap();
        git(&dir, &["add", "README.md"]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // 1) Already-merged branch touching Cargo.lock must be ignored.
        git(&dir, &["checkout", "-q", "-b", "feat/already-merged"]);
        std::fs::write(dir.join("Cargo.lock"), "version = 3\n").unwrap();
        git(&dir, &["add", "Cargo.lock"]);
        git(&dir, &["commit", "-q", "-m", "merged lock"]);
        git(&dir, &["checkout", "-q", "main"]);
        git(&dir, &["merge", "-q", "--ff-only", "feat/already-merged"]);

        // 2) Held branch touching pnpm-lock.yaml must be ignored.
        git(&dir, &["checkout", "-q", "-b", "feat/held-lock"]);
        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        git(&dir, &["add", "pnpm-lock.yaml"]);
        git(&dir, &["commit", "-q", "-m", "held lock"]);
        git(&dir, &["checkout", "-q", "main"]);

        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        super::Holds::hold(&repo, "feat/held-lock", "manual hold").unwrap();

        let cli = TrainCli::try_parse_from(["train"]).unwrap();
        let none_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &cli.train,
            &[],
            true,
            &[],
        )
        .unwrap();
        assert_eq!(none_built.build, None);
        assert_eq!(none_built.analysis, None);
        assert!(!none_built.has_build_check);
        assert_eq!(
            none_built.deps_check,
            gitgo_merge::sides::DepsCheckMode::Unchecked
        );

        // 3) Auto-resolve branch `resolve/<tip8>/feat/conflict` touching yarn.lock
        // is inspected when `--only feat/conflict` is passed.
        git(&dir, &["checkout", "-q", "-b", "feat/conflict"]);
        std::fs::write(dir.join("README.md"), "branch\n").unwrap();
        git(&dir, &["add", "README.md"]);
        git(&dir, &["commit", "-q", "-m", "branch edit"]);
        let conflict_tip =
            gitgo_merge::Oid::parse(git_stdout(&dir, &["rev-parse", "HEAD"]).trim()).unwrap();
        let res_branch = gitgo_merge::resolve::resolve_branch("feat/conflict", &conflict_tip);
        git(&dir, &["checkout", "-q", "-b", &res_branch]);
        std::fs::write(dir.join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        git(&dir, &["add", "yarn.lock"]);
        git(&dir, &["commit", "-q", "-m", "resolved with yarn lock"]);
        git(&dir, &["checkout", "-q", "main"]);

        let only_cli =
            TrainCli::try_parse_from(["train", "--only", "feat/conflict", "--deps-online"])
                .unwrap();
        let res_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &only_cli.train,
            &[],
            true,
            &[],
        )
        .unwrap();
        assert!(res_built.analysis.is_some());
        assert!(!res_built.has_build_check);
        assert_eq!(
            res_built.deps_check,
            gitgo_merge::sides::DepsCheckMode::Online
        );

        // Supplying a real check command flips `has_build_check` to true.
        let with_build = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &only_cli.train,
            &["true".to_owned()],
            true,
            &[],
        )
        .unwrap();
        assert!(with_build.has_build_check);
        assert_eq!(
            with_build.deps_check,
            gitgo_merge::sides::DepsCheckMode::Online
        );

        // Under `--dry-run`, `.gitgo/config.toml` `merge.check_commands` must NOT
        // auto-execute unless the user passes an explicit `--check` command.
        let dry_cli = TrainCli::try_parse_from(["train", "--dry-run"]).unwrap();
        let dry_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &dry_cli.train,
            &["echo untrusted-repo-cmd".to_owned()],
            true,
            &[],
        )
        .unwrap();
        assert!(!dry_built.has_build_check);
        assert!(
            !dry_built
                .build
                .as_deref()
                .unwrap_or("")
                .contains("untrusted-repo-cmd"),
            "dry-run must not auto-execute config check_commands: {:?}",
            dry_built.build
        );

        let dry_explicit_cli =
            TrainCli::try_parse_from(["train", "--dry-run", "--check", "cargo test"]).unwrap();
        let dry_explicit = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &dry_explicit_cli.train,
            &["echo untrusted-repo-cmd".to_owned()],
            true,
            &[],
        )
        .unwrap();
        assert!(dry_explicit.has_build_check);
        assert!(
            dry_explicit
                .build
                .as_deref()
                .unwrap_or("")
                .contains("cargo test"),
            "explicit --check must still run under --dry-run: {:?}",
            dry_explicit.build
        );
        assert!(
            !dry_explicit
                .build
                .as_deref()
                .unwrap_or("")
                .contains("untrusted-repo-cmd"),
            "{:?}",
            dry_explicit.build
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn build_train_check_wires_vendor_api_checks_and_render_train_is_honest_when_unchecked() {
        use clap::Parser as _;
        let dir = scratch("train-vendor-wiring");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/pay.ts"), "export const v = 1;\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        git(&dir, &["checkout", "-q", "-b", "feat/stripe-call"]);
        std::fs::write(dir.join("src/pay.ts"), "export const v = 2;\n").unwrap();
        git(&dir, &["add", "src/pay.ts"]);
        git(&dir, &["commit", "-q", "-m", "update stripe call"]);
        git(&dir, &["checkout", "-q", "main"]);
        let repo = gitgo_merge::Repo::open(&dir).unwrap();

        let cli = TrainCli::try_parse_from(["train"]).unwrap();
        let with_vendor_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &cli.train,
            &[],
            true,
            &["stripe".to_owned()],
        )
        .unwrap();
        assert!(!with_vendor_built.has_build_check);
        assert_eq!(
            with_vendor_built.deps_check,
            gitgo_merge::sides::DepsCheckMode::Unchecked
        );
        let with_vendor = with_vendor_built
            .analysis
            .expect("configured vendor should wire built-in API + bump checks");
        assert!(
            with_vendor.contains("check --base") && with_vendor.contains("--api --fail-on block"),
            "{with_vendor}"
        );
        assert!(
            with_vendor.contains("bump --base")
                && with_vendor.contains("--fail-on breaking --require-checked"),
            "{with_vendor}"
        );

        let no_api = TrainCli::try_parse_from(["train", "--no-api-check"]).unwrap();
        let no_api_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &no_api.train,
            &[],
            true,
            &["stripe".to_owned()],
        )
        .unwrap();
        assert_eq!(no_api_built.analysis, None);
        assert_eq!(no_api_built.build, None);
        assert!(!no_api_built.has_build_check);

        // Without any configured check or vendor/lockfile changes, render_train must
        // NEVER claim "verified, 0 regressions" when checks_run == 0.
        let oid = gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap();
        let to = gitgo_merge::Oid::parse(&"2".repeat(40)).unwrap();
        let unchecked_report = gitgo_merge::train::TrainReport {
            target: "main".to_owned(),
            from: oid,
            branches: vec![gitgo_merge::train::BranchResult {
                branch: "feat/copy".to_owned(),
                tip: to.clone(),
                outcome: gitgo_merge::train::Outcome::Merged {
                    commit: to.clone(),
                    fast_forward: false,
                },
                problems: Vec::new(),
                dropped: None,
            }],
            target_move: gitgo_merge::train::TargetMove::Moved { to, dry_run: false },
            checks_run: 0,
            build_checks_run: 0,
            analysis_runs: 0,
            build_verified: false,
            api_not_checked: None,
            detached_unmerged_worktrees: Vec::new(),
            capabilities: gitgo_merge::RepoCapabilities::default(),
            hydrated_objects: 0,
        };
        let rendered = super::render_train(&unchecked_report, false, "gitgo merge", &[]);
        assert!(
            !rendered.contains("verified, 0 regressions"),
            "unchecked train must never claim verified: {rendered}"
        );
        assert!(
            rendered.contains("unchecked — no check command ran") || !crate::badge::enabled(),
            "{rendered}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dry_run_records_and_renders_skipped_config_check_commands() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct TrainCli {
            #[command(flatten)]
            train: super::TrainArgs,
        }

        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-dry-run-checks-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgSign=false"])
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}");
        };
        git(&["init", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "# demo\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let dry_cli = TrainCli::try_parse_from(["train", "--dry-run"]).unwrap();
        let dry_built = super::build_train_check(
            &repo,
            &gitgo_merge::Policy::default(),
            &dry_cli.train,
            &[
                "cargo test --lib".to_owned(),
                "  ".to_owned(),
                "cargo clippy".to_owned(),
            ],
            true,
            &[],
        )
        .unwrap();
        assert!(!dry_built.has_build_check);
        assert_eq!(
            dry_built.skipped_config_checks,
            vec!["cargo test --lib".to_owned(), "cargo clippy".to_owned()]
        );

        let report = gitgo_merge::train::TrainReport {
            target: "main".to_owned(),
            from: gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap(),
            branches: Vec::new(),
            target_move: gitgo_merge::train::TargetMove::Unchanged,
            checks_run: 0,
            build_checks_run: 0,
            analysis_runs: 0,
            build_verified: false,
            api_not_checked: None,
            detached_unmerged_worktrees: Vec::new(),
            capabilities: gitgo_merge::RepoCapabilities::default(),
            hydrated_objects: 0,
        };
        let dry_text = super::render_train(
            &report,
            true,
            "gitgo merge",
            &dry_built.skipped_config_checks,
        );
        assert!(
            dry_text.contains("--dry-run skipped `.gitgo/config.toml` `merge.check_commands`")
                && dry_text.contains("cargo test --lib; cargo clippy"),
            "{dry_text}"
        );
        let dry_json = serde_json::to_value(super::TrainJsonReport {
            report: &report,
            skipped_config_checks: dry_built.skipped_config_checks,
        })
        .unwrap();
        assert_eq!(
            dry_json["skipped_config_checks"],
            serde_json::json!(["cargo test --lib", "cargo clippy"])
        );
        let normal_json = serde_json::to_value(super::TrainJsonReport {
            report: &report,
            skipped_config_checks: Vec::new(),
        })
        .unwrap();
        assert!(
            normal_json.get("skipped_config_checks").is_none(),
            "empty skipped_config_checks must be omitted from JSON: {normal_json}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn merge_check_opens_read_only_allowing_ci_and_lfs_config() {
        use clap::Parser as _;

        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-check-ro-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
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
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "# demo\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["config", "filter.lfs.clean", "git-lfs clean -- %f"]);
        git(&["config", "core.editor", "vim"]);

        // Read-only open succeeds for `merge check`, while strict open still rejects `filter.lfs.clean`.
        assert!(super::open_repo(&dir, false).is_err());
        assert!(super::open_repo(&dir, true).is_ok());

        let parsed = crate::Cli::try_parse_from([
            "gitgo",
            "merge",
            "--json",
            "--repo",
            dir.to_str().unwrap(),
            "check",
        ])
        .unwrap();
        match parsed.command {
            crate::Command::Merge(args) => {
                assert_eq!(super::dispatch(&args).unwrap(), ExitCode::SUCCESS);
            }
            other => panic!("expected Merge, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn canonical_co_author_constants_stay_in_sync_across_crates() {
        assert_eq!(
            gitgo_merge::policy::DEFAULT_CO_AUTHOR_TRAILER,
            gitgo_core::attribution::DEFAULT_CO_AUTHOR_TRAILER
        );
        assert_eq!(
            gitgo_inventory::config::DEFAULT_CO_AUTHOR_TRAILER,
            gitgo_core::attribution::DEFAULT_CO_AUTHOR_TRAILER
        );
    }

    fn run_merge_cli(args: &[&str]) -> ExitCode {
        use clap::Parser as _;
        let parsed = crate::Cli::try_parse_from(args).unwrap();
        let crate::Command::Merge(merge_args) = parsed.command else {
            panic!("expected Merge");
        };
        super::dispatch(&merge_args).unwrap()
    }

    #[test]
    fn cli_merge_train_respects_default_and_no_co_author_flag() {
        let dir = scratch("coauthor-cli");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        git(&dir, &["add", "base.txt"]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // Default merge train adds the verified gitgo-hq[bot] co-author trailer.
        git(&dir, &["checkout", "-q", "-b", "feat/one"]);
        std::fs::write(dir.join("one.txt"), "one\n").unwrap();
        git(&dir, &["add", "one.txt"]);
        git(&dir, &["commit", "-q", "-m", "add one"]);
        git(&dir, &["checkout", "-q", "main"]);
        std::fs::write(dir.join("m1.txt"), "m1\n").unwrap();
        git(&dir, &["add", "m1.txt"]);
        git(&dir, &["commit", "-q", "-m", "main 1"]);

        let repo_arg = dir.to_str().unwrap();
        assert_eq!(
            run_merge_cli(&[
                "gitgo",
                "merge",
                "--json",
                "--repo",
                repo_arg,
                "train",
                "--no-check",
                "--only",
                "feat/one",
            ]),
            ExitCode::SUCCESS
        );
        let msg = git_stdout(&dir, &["log", "-1", "--format=%B", "main"]);
        assert!(
            msg.contains(gitgo_core::attribution::DEFAULT_CO_AUTHOR_TRAILER),
            "expected default co-author in train merge commit:\n{msg}"
        );

        // `--no-co-author` omits the trailer on train.
        git(&dir, &["checkout", "-q", "-b", "feat/two"]);
        std::fs::write(dir.join("two.txt"), "two\n").unwrap();
        git(&dir, &["add", "two.txt"]);
        git(&dir, &["commit", "-q", "-m", "add two"]);
        git(&dir, &["checkout", "-q", "main"]);
        std::fs::write(dir.join("m2.txt"), "m2\n").unwrap();
        git(&dir, &["add", "m2.txt"]);
        git(&dir, &["commit", "-q", "-m", "main 2"]);

        assert_eq!(
            run_merge_cli(&[
                "gitgo",
                "merge",
                "--json",
                "--repo",
                repo_arg,
                "train",
                "--no-check",
                "--no-co-author",
                "--only",
                "feat/two",
            ]),
            ExitCode::SUCCESS
        );
        let msg2 = git_stdout(&dir, &["log", "-1", "--format=%B", "main"]);
        assert!(
            !msg2.contains("Co-authored-by:"),
            "expected --no-co-author to omit trailer:\n{msg2}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cli_merge_config_and_resolve_co_author_flags() {
        use clap::Parser as _;

        let dir = scratch("coauthor-cfg");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        git(&dir, &["add", "base.txt"]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // `.gitgo/config.toml` `[git] co_author = false` omits trailer.
        git(&dir, &["checkout", "-q", "-b", "feat/three"]);
        std::fs::write(dir.join("three.txt"), "three\n").unwrap();
        git(&dir, &["add", "three.txt"]);
        git(&dir, &["commit", "-q", "-m", "add three"]);
        git(&dir, &["checkout", "-q", "main"]);
        std::fs::create_dir_all(dir.join(".gitgo")).unwrap();
        std::fs::write(dir.join(".gitgo/config.toml"), "[git]\nco_author = false\n").unwrap();
        git(&dir, &["add", ".gitgo/config.toml"]);
        git(&dir, &["commit", "-q", "-m", "disable co_author"]);

        assert_eq!(
            run_merge_cli(&[
                "gitgo",
                "merge",
                "--json",
                "--repo",
                dir.to_str().unwrap(),
                "train",
                "--no-check",
                "--only",
                "feat/three",
            ]),
            ExitCode::SUCCESS
        );
        let msg = git_stdout(&dir, &["log", "-1", "--format=%B", "main"]);
        assert!(
            !msg.contains("Co-authored-by:"),
            "expected config co_author = false to omit trailer:\n{msg}"
        );

        // Both `resolve finish --no-co-author` and `resolve --no-co-author finish` parse cleanly.
        assert!(
            crate::Cli::try_parse_from([
                "gitgo",
                "merge",
                "resolve",
                "finish",
                "feat/conflict",
                "--no-co-author",
            ])
            .is_ok()
        );
        assert!(
            crate::Cli::try_parse_from([
                "gitgo",
                "merge",
                "resolve",
                "--no-co-author",
                "finish",
                "feat/conflict",
            ])
            .is_ok()
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn git_stdout(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn posix_shell_word_and_shell_word_never_emit_bash_ansi_c_quoting_and_reject_controls() {
        assert_eq!(super::shell_word("plain/path-1.rs"), "plain/path-1.rs");
        assert_eq!(super::shell_word("it's a path"), "'it'\\''s a path'");
        // Never emits bash-only `$'...'`, even when input contains newlines or controls.
        let with_nl = super::shell_word("bad\nline");
        assert!(!with_nl.starts_with("$'"), "{with_nl}");
        assert!(!with_nl.contains('\n'), "{with_nl}");

        // `posix_shell_word` strictly rejects control chars before building `/bin/sh -c` commands.
        assert!(super::posix_shell_word("/tmp/ok dir/specs", "--specs").is_ok());
        assert!(super::posix_shell_word("/tmp/bad\ndir", "--specs").is_err());
        assert!(super::posix_shell_word("/tmp/bad\0dir", "--specs").is_err());
        assert!(super::posix_shell_word("/tmp/bad\x1bdir", "--specs").is_err());

        // Verify quoted output round-trips cleanly through POSIX `/bin/sh -c`.
        let tricky = "a 'quoted' $HOME $(id) `uname` path";
        let q = super::posix_shell_word(tricky, "test").unwrap();
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s' {q}"))
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), tricky);
    }

    #[test]
    fn render_map_sanitizes_newlines_and_caps_pairwise_conflict_paths() {
        let oid = gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap();
        let many_conflicts: Vec<String> = (1..=12).map(|i| format!("src/c{i}.rs")).collect();
        let bm = map::BranchMap {
            target: "main".to_owned(),
            target_tip: oid.clone(),
            branches: Vec::new(),
            overlaps: vec![map::Overlap {
                a: "feat/a".to_owned(),
                b: "feat/b".to_owned(),
                files: vec!["src/c1.rs".to_owned()],
                conflicts: Some(many_conflicts),
            }],
            partial: false,
            shallow: false,
            dirty_worktrees: vec![map::DirtyWorktree {
                path: "/tmp/wt\nFORGED LINE".to_owned(),
                branch: Some("feat/evil".to_owned()),
                files: vec!["evil\nfile.rs".to_owned()],
                head: Some(oid.clone()),
                detached: false,
                counts: map::DirtyCounts {
                    staged: 0,
                    modified: 1,
                    untracked: 0,
                    unmerged: 0,
                },
                total_dirty_files: 1,
                dirty_files_truncated: false,
                ahead: Some(0),
                behind: Some(0),
                orphaned_commits: 0,
                merge_state: None,
                conflicts: Vec::new(),
                error: None,
            }],
            dirty_overlaps: vec![map::DirtyOverlap {
                file: "foo\nbar.rs".to_owned(),
                holders: vec!["worktree:a\nb".to_owned(), "branch:c".to_owned()],
                hunk_overlap: Some(true),
            }],
            worktrees: Vec::new(),
            uninspected_worktrees: 0,
            worktrees_truncated: false,
            capabilities: gitgo_merge::RepoCapabilities::default(),
        };
        let rendered = super::render_map(&bm, "gitgo merge");
        assert!(
            rendered.contains("... and 7 more (use --json for all)"),
            "expected pairwise conflict path cap: {rendered}"
        );
        assert!(
            !rendered
                .lines()
                .any(|l| l.trim_start().starts_with("FORGED LINE")),
            "newline injection must not forge a standalone line: {rendered}"
        );
        assert!(rendered.contains("(hunks overlap)"), "{rendered}");
    }

    const SERDE_MANIFEST: &str =
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n";

    fn cargo_lock(pkgs: &[(&str, &str)]) -> String {
        let mut s = String::from("version = 3\n");
        for (name, version) in pkgs {
            let _ = write!(
                s,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            );
        }
        s
    }

    fn branch_with(dir: &std::path::Path, name: &str, files: &[(&str, String)]) {
        git(dir, &["checkout", "-q", "-b", name, "main"]);
        for (path, text) in files {
            std::fs::write(dir.join(path), text).unwrap();
        }
        git(dir, &["commit", "-q", "-am", name]);
        git(dir, &["checkout", "-q", "main"]);
    }

    fn defers_of(dir: &std::path::Path) -> std::collections::BTreeMap<String, String> {
        let repo = gitgo_merge::Repo::open(dir).unwrap();
        super::unbuilt_dependency_defers(&repo, &gitgo_merge::Policy::default(), &[]).unwrap()
    }

    #[test]
    fn a_direct_minor_move_defers_when_nothing_builds_it() {
        let dir = scratch("deps-defer");
        git(&dir, &["init", "-q", "-b", "main"]);
        let manifest =
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n";
        let lock = |serde: &str, itoa: &str| cargo_lock(&[("serde", serde), ("itoa", itoa)]);
        std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(dir.join("Cargo.lock"), lock("1.0.100", "1.0.1")).unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        for (branch, serde, itoa) in [
            ("feat/minor", "1.1.0", "1.0.1"),
            ("feat/patch", "1.0.101", "1.0.1"),
            ("feat/transitive", "1.0.100", "1.1.0"),
        ] {
            git(&dir, &["checkout", "-q", "-b", branch, "main"]);
            std::fs::write(dir.join("Cargo.lock"), lock(serde, itoa)).unwrap();
            git(&dir, &["commit", "-q", "-am", branch]);
            git(&dir, &["checkout", "-q", "main"]);
        }
        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let defers =
            super::unbuilt_dependency_defers(&repo, &gitgo_merge::Policy::default(), &[]).unwrap();
        let reason = defers.get("feat/minor").expect("minor move defers");
        assert!(
            reason.starts_with(gitgo_merge::train::DEPS_UNBUILT) && reason.contains("serde"),
            "{reason}"
        );
        assert!(
            reason.contains("--allow-unbuilt-deps") && reason.contains("check_commands"),
            "{reason}"
        );
        assert!(!defers.contains_key("feat/patch"), "{defers:?}");
        assert!(!defers.contains_key("feat/transitive"), "{defers:?}");

        let with_build = train_checks(&repo, &["--check", "true"]);
        assert!(with_build.defer.is_empty(), "{:?}", with_build.defer);
        let allowed = train_checks(&repo, &["--allow-unbuilt-deps"]);
        assert!(allowed.defer.is_empty(), "{:?}", allowed.defer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_workspace_members_direct_minor_move_defers() {
        let dir = scratch("deps-workspace");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("crates/a")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/a\"]\n",
        )
        .unwrap();
        std::fs::write(dir.join("crates/a/Cargo.toml"), SERDE_MANIFEST).unwrap();
        std::fs::write(dir.join("Cargo.lock"), cargo_lock(&[("serde", "1.0.100")])).unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        branch_with(
            &dir,
            "feat/minor",
            &[("Cargo.lock", cargo_lock(&[("serde", "1.1.0")]))],
        );
        branch_with(
            &dir,
            "feat/patch",
            &[("Cargo.lock", cargo_lock(&[("serde", "1.0.101")]))],
        );
        let defers = defers_of(&dir);
        let reason = defers
            .get("feat/minor")
            .expect("a member's minor move defers");
        assert!(reason.contains("serde"), "{reason}");
        assert!(!defers.contains_key("feat/patch"), "{defers:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lockfile_that_cannot_be_read_defers_the_branch() {
        let dir = scratch("deps-unreadable");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(
            dir.join("pyproject.toml"),
            "[project]\nname = \"x\"\ndependencies = [\"requests==2.31.0\"]\n",
        )
        .unwrap();
        std::fs::write(dir.join("pdm.lock"), "requests 2.31.0\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        branch_with(
            &dir,
            "feat/pdm",
            &[("pdm.lock", "requests 3.0.0\n".to_owned())],
        );
        let defers = defers_of(&dir);
        let reason = defers
            .get("feat/pdm")
            .expect("an unreadable lockfile defers");
        assert!(
            reason.starts_with(gitgo_merge::train::DEPS_UNBUILT)
                && reason.contains("pdm.lock")
                && reason.contains("could not be read"),
            "{reason}"
        );
        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let with_build = train_checks(&repo, &["--check", "true"]);
        assert!(with_build.defer.is_empty(), "{:?}", with_build.defer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_transitive_copy_moving_alone_is_not_a_direct_move() {
        let dir = scratch("deps-copies");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("Cargo.toml"), SERDE_MANIFEST).unwrap();
        let both =
            |declared: &str, other: &str| cargo_lock(&[("serde", declared), ("serde", other)]);
        std::fs::write(dir.join("Cargo.lock"), both("1.0.100", "0.9.0")).unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        branch_with(
            &dir,
            "feat/copy",
            &[("Cargo.lock", both("1.0.100", "0.10.0"))],
        );
        branch_with(
            &dir,
            "feat/declared",
            &[("Cargo.lock", both("1.1.0", "0.9.0"))],
        );
        let defers = defers_of(&dir);
        assert!(!defers.contains_key("feat/copy"), "{defers:?}");
        assert!(defers.contains_key("feat/declared"), "{defers:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_bump_step_maps_bump_exit_codes_to_not_checked_never_pass() {
        let dir = scratch("bump-exit");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("package.json"), "{\"dependencies\":{}}\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        git(&dir, &["checkout", "-q", "-b", "feat/pkg", "main"]);
        std::fs::write(
            dir.join("package.json"),
            "{\"dependencies\":{\"stripe\":\"^23.2.0\"}}\n",
        )
        .unwrap();
        git(&dir, &["commit", "-q", "-am", "pkg"]);
        git(&dir, &["checkout", "-q", "main"]);
        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let checks = train_checks(&repo, &["--deps-online"]);
        let analysis = checks.analysis.expect("manifest change runs the analysis");
        assert!(analysis.contains(" bump --base "), "{analysis}");
        assert!(analysis.contains("--require-checked"), "{analysis}");

        let exe = super::shell_word(&std::env::current_exe().unwrap().to_string_lossy());
        let fake = dir.join("fake-gitgo");
        std::fs::write(
            &fake,
            "#!/bin/sh\ncase \"$1\" in check) exit 0;; bump) exit \"$BUMP\";; esac\n",
        )
        .unwrap();
        let stand_in = format!("/bin/sh {}", super::shell_word(&fake.to_string_lossy()));
        let script = analysis.replace(&exe, &stand_in);
        for (bump, expect) in [("0", 0), ("1", 1), ("2", 3), ("3", 3)] {
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&script)
                .env("BUMP", bump)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(expect), "bump exit {bump}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unbuilt_dependency_defers_resolves_only_to_resolution_branch() {
        let dir = scratch("deps-defer-resolve");
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("Cargo.toml"), SERDE_MANIFEST).unwrap();
        std::fs::write(dir.join("Cargo.lock"), cargo_lock(&[("serde", "1.0.100")])).unwrap();
        std::fs::write(dir.join("shared.txt"), "base\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init"]);

        // `feat/a` bumps serde 1.0 -> 1.1 and edits `shared.txt`.
        git(&dir, &["checkout", "-q", "-b", "feat/a", "main"]);
        std::fs::write(dir.join("Cargo.lock"), cargo_lock(&[("serde", "1.1.0")])).unwrap();
        std::fs::write(dir.join("shared.txt"), "feat a\n").unwrap();
        git(&dir, &["commit", "-q", "-am", "feat a"]);
        let a_tip =
            gitgo_merge::Oid::parse(git_stdout(&dir, &["rev-parse", "HEAD"]).trim()).unwrap();

        // Advance `main` on `shared.txt`, then create `resolve/<tip8>/feat/a` containing `feat/a`.
        git(&dir, &["checkout", "-q", "main"]);
        std::fs::write(dir.join("shared.txt"), "main\n").unwrap();
        git(&dir, &["commit", "-q", "-am", "main"]);

        let res_name = gitgo_merge::resolve::resolve_branch("feat/a", &a_tip);
        git(&dir, &["checkout", "-q", "-b", &res_name, "main"]);
        let _ = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "-c",
                "commit.gpgsign=false",
                "merge",
                "--no-commit",
                "--no-ff",
                "feat/a",
            ])
            .current_dir(&dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            dir.join(".git/MERGE_HEAD").exists(),
            "conflicting merge must record MERGE_HEAD"
        );
        std::fs::write(dir.join("shared.txt"), "resolved\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "resolved feat/a"]);
        git(&dir, &["checkout", "-q", "main"]);

        let repo = gitgo_merge::Repo::open(&dir).unwrap();
        let defers = super::unbuilt_dependency_defers(
            &repo,
            &gitgo_merge::Policy::default(),
            &["feat/a".to_owned()],
        )
        .unwrap();
        assert!(
            defers.contains_key(&res_name),
            "passing --only feat/a must defer its active resolution branch `{res_name}`: {defers:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn render_map_caps_pairwise_and_dirty_overlaps_and_prioritizes_conflicts() {
        let oid = gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap();
        let mut overlaps = Vec::new();
        for i in 0..20 {
            overlaps.push(map::Overlap {
                a: format!("feat/clean-{i:02}"),
                b: format!("feat/other-{i:02}"),
                files: vec!["shared.rs".to_owned()],
                conflicts: Some(Vec::new()),
            });
        }
        // Put a CONFLICT pair at the very end; it MUST be prioritized ahead of clean pairs.
        overlaps.push(map::Overlap {
            a: "feat/zzz-a".to_owned(),
            b: "feat/zzz-b".to_owned(),
            files: vec!["hot.rs".to_owned()],
            conflicts: Some(vec!["hot.rs".to_owned()]),
        });

        let dirty_overlaps: Vec<map::DirtyOverlap> = (0..30)
            .map(|i| map::DirtyOverlap {
                file: format!("src/f{i:02}.rs"),
                holders: vec!["worktree:a".to_owned(), "worktree:b".to_owned()],
                hunk_overlap: Some(true),
            })
            .collect();

        let bm = map::BranchMap {
            target: "main".to_owned(),
            target_tip: oid,
            branches: Vec::new(),
            overlaps,
            partial: false,
            shallow: false,
            dirty_worktrees: Vec::new(),
            dirty_overlaps,
            worktrees: Vec::new(),
            uninspected_worktrees: 0,
            worktrees_truncated: false,
            capabilities: gitgo_merge::RepoCapabilities::default(),
        };

        let rendered = super::render_map(&bm, "gitgo merge");
        assert!(
            rendered.contains("feat/zzz-a + feat/zzz-b: hot.rs (CONFLICT in hot.rs)"),
            "CONFLICT pair must be shown before clean pairs when capped: {rendered}"
        );
        assert!(
            rendered.contains("... and 6 more pairs (use --json for all)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("... and 5 more (use --json for all)"),
            "{rendered}"
        );
    }

    #[test]
    fn render_train_detached_note_is_truthful_when_commits_are_on_another_branch() {
        let oid = gitgo_merge::Oid::parse(&"1".repeat(40)).unwrap();
        let make_report = |orphaned_commits: usize| gitgo_merge::train::TrainReport {
            target: "main".to_owned(),
            from: oid.clone(),
            branches: Vec::new(),
            target_move: gitgo_merge::train::TargetMove::Unchanged,
            checks_run: 0,
            build_checks_run: 0,
            analysis_runs: 0,
            build_verified: false,
            api_not_checked: None,
            detached_unmerged_worktrees: vec![gitgo_merge::train::DetachedWorktreeNotice {
                path: "/tmp/wt-det".to_owned(),
                head: Some(oid.clone()),
                ahead: Some(2),
                behind: Some(0),
                orphaned_commits,
                total_dirty_files: 0,
                error: None,
            }],
            capabilities: gitgo_merge::RepoCapabilities::default(),
            hydrated_objects: 0,
        };

        let on_branch = super::render_train(&make_report(0), false, "gitgo merge", &[]);
        assert!(
            !on_branch.contains("not on any branch")
                && on_branch.contains("hold orphaned/unmerged or uncommitted work"),
            "{on_branch}"
        );

        let orphaned = super::render_train(&make_report(2), false, "gitgo merge", &[]);
        assert!(
            orphaned.contains("hold unmerged commits not on any branch"),
            "{orphaned}"
        );
    }

    #[test]
    fn repo_mentions_known_vendor_rejects_symlinks_and_fifos() {
        let base = scratch("vendor-symlink");
        let repo_dir = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("package.json"),
            r#"{"dependencies":{"stripe":"^14"}}"#,
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(outside.join("package.json"), repo_dir.join("package.json")).unwrap();
            assert!(
                !super::repo_mentions_known_vendor(&repo_dir),
                "symlinked manifest must not be read"
            );
            std::fs::remove_file(repo_dir.join("package.json")).unwrap();

            let fifo = repo_dir.join("Cargo.toml");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs");
            assert!(status.success());
            assert!(
                !super::repo_mentions_known_vendor(&repo_dir),
                "FIFO manifest must be ignored without blocking"
            );
            std::fs::remove_file(&fifo).unwrap();
        }

        std::fs::write(
            repo_dir.join("package.json"),
            r#"{"dependencies":{"stripe":"^14"}}"#,
        )
        .unwrap();
        assert!(super::repo_mentions_known_vendor(&repo_dir));

        let _ = std::fs::remove_dir_all(&base);
    }
}
