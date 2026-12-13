//! The merge train: ready branches merge onto the target one after another,
//! and the target moves once, by compare-and-swap.
//!
//! For each run:
//!
//! 1. Branches are picked oldest tip first, skipping those the policy
//!    excludes, those already merged, held, still settling, `fixup!`/WIP
//!    tips, stale forks and branches that carry a held branch's commits.
//! 2. Each one is merged onto the running result (`merge-tree` +
//!    `commit-tree`, the target as first parent; a fast-forward when the
//!    branch already contains the result). A conflict with a branch merged
//!    earlier in the same run defers the later one to the next run; a
//!    conflict with the target holds it at that tip.
//! 3. The [`gate`](crate::gate) and [`drop`](crate::drop) checks run on
//!    every step's changes.
//! 4. An optional check command (a build, the tests) runs on the final
//!    result in a scratch worktree. When it fails, bisection over the
//!    steps finds the first branch that breaks it; that branch is held and
//!    the run starts over without it. When the target itself fails the
//!    check, no branch is blamed.
//! 5. The target ref moves from the tip read in step 1 to the result, or
//!    not at all if anyone moved it meanwhile. A target checked out in a
//!    worktree with uncommitted changes is never moved under it: the
//!    result is left at `refs/gitgo/train/<target>`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::checked::Checked;
use crate::drop::{self, DropReport};
use crate::gate::{self, Problem, Severity};
use crate::git::{Opts, Repo, branch_ref, clip};
use crate::holds::{Hold, Holds};
use crate::policy::{Policy, draft_subject};
use crate::sides;
use crate::tree::{NoMerge, merge_tree};
use crate::worktree::{Lock, slug, state_dir};
use crate::{Error, Oid, RepoCapabilities, now};

/// Restarts after a failed check, at most.
const MAX_ROUNDS: usize = 12;

/// What the train should do besides merging.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-run train switches"
)]
pub struct TrainOptions {
    /// Compute everything, move nothing, record no holds.
    pub dry_run: bool,
    /// A shell command run in a checkout of the result; exit 0 passes.
    pub check: Option<String>,
    /// Whether `check` includes a real build/test command (as opposed to only
    /// built-in static gitgo guards). Defaults to `true`.
    pub check_is_build: bool,
    /// Whether an external dependency scanner (offline or online OSV lookup)
    /// runs as part of this train run.
    pub deps_check: crate::sides::DepsCheckMode,
    pub check_timeout: Duration,
    /// Time for the drop check per branch.
    pub drop_budget: Duration,
    /// Hold a branch whose merge drops lines (otherwise only report it).
    pub block_drops: bool,
    /// Only these branches (empty: every eligible one).
    pub only: Vec<String>,
    /// When `only` names a branch that has a fresh, valid
    /// `resolve/<tip8>/<branch>` resolution matching its current tip (and the
    /// caller did not explicitly pass a `resolve/` ref for that branch), pick
    /// up the resolution automatically instead of re-holding the branch.
    pub auto_resolve: bool,
    /// Move a target that is checked out in a clean worktree (by a
    /// fast-forward in that worktree).
    pub update_checkout: bool,
    /// Where the check runs (default: under the user's cache directory, never
    /// inside the repository, so tools that look in parent directories for
    /// config do not find the user's checkout).
    pub check_dir: Option<PathBuf>,
    /// Explicitly hydrate missing promisor objects in a partial clone before
    /// running branch checks (disabled by default so runs stay offline).
    pub hydrate_partial: bool,
    /// Speculatively pre-validate candidate branches in parallel against the
    /// initial target tip before the sequential integration loop (enabled by
    /// default; read-only object-DB operations, deterministic outcomes).
    pub parallel_gates: bool,
    /// Built-in analysis (API and dependency checks) as a shell command run
    /// like `check`. Exit 0 passes, exit 3 means an impact could not be
    /// compared (the branch waits, see [`API_NOT_CHECKED`]), any other
    /// non-zero exit fails. Never counted as a build or test.
    pub analysis: Option<String>,
    /// Merge a tree whose API impact the analysis could not compare (exit
    /// 3), and say so in the report, instead of deferring the branch.
    pub allow_unchecked_api: bool,
    /// Branches to defer without a check, by name, with the reason: decided
    /// before the run (for example a dependency change nothing built).
    pub defer: BTreeMap<String, String>,
    /// Merge branches that have uncommitted changes in a linked worktree
    /// (default `false`: dirty branches are deferred/skipped before gates run;
    /// when `true`, only the committed tip merges and a `dirty_source_worktree`
    /// warning is attached).
    pub allow_dirty_branches: bool,
}

impl Default for TrainOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            check: None,
            check_is_build: true,
            deps_check: crate::sides::DepsCheckMode::Unchecked,
            check_timeout: Duration::from_secs(1800),
            drop_budget: Duration::from_secs(30),
            block_drops: true,
            only: Vec::new(),
            auto_resolve: true,
            update_checkout: true,
            check_dir: None,
            hydrate_partial: false,
            parallel_gates: true,
            analysis: None,
            allow_unchecked_api: false,
            defer: BTreeMap::new(),
            allow_dirty_branches: false,
        }
    }
}

/// What happened to one branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// Merged into the result (`commit` is the merge commit, or the tip for
    /// a fast-forward).
    Merged { commit: Oid, fast_forward: bool },
    /// Merged into a result the target could not move to yet (it waits at
    /// the parked ref); the next run lands it.
    Ready { commit: Oid, fast_forward: bool },
    /// Every commit is already in the target.
    AlreadyMerged,
    /// Not eligible this run; nothing recorded.
    Skipped { reason: String },
    /// Tried next run.
    Deferred { reason: String },
    /// Held at this tip until it changes (or by hand).
    Held { reason: String },
}

/// Marks a path in a conflict reason that is a file on one side and a
/// directory on the other: no resolution job settles it.
pub const FILE_DIRECTORY: &str = "a file on one side, a directory on the other";

/// How a [`Outcome::Skipped`] reason starts when an earlier run's hold
/// still applies; a hold placed by hand starts with `on hold: `.
pub const STILL_HELD: &str = "held: ";

/// How a reason starts when files were binary or too big to read for
/// dropped lines.
pub const UNCHECKED: &str = "binary or too big to check for dropped lines: ";

/// Whether a hold is for what the held branch's commits bring in, so a
/// branch carrying those commits waits too. Only holds known to say nothing
/// about the commits (a conflict, a failed check, staleness) let a carrier
/// through; any other reason, today's or one added later, holds it. Used
/// both for holds from earlier runs and for holds made in this run.
fn held_for_content(reason: &str) -> bool {
    !(reason.starts_with("conflicts with")
        || reason.starts_with("check `")
        || reason.starts_with("stale:"))
}

/// How a [`Outcome::Deferred`] reason starts when the drop check ran out of
/// time: the next run, with the same budget, does too.
pub const DROP_CHECK_TIMED_OUT: &str = "the drop check ran out of time";

/// How a [`Outcome::Deferred`] reason starts when the drop check could not
/// run (git failed): a person looks.
pub const DROP_CHECK_FAILED: &str = "the drop check failed";

/// How a [`Outcome::Deferred`] reason starts when a check of what the merge
/// breaks ([`sides`]) that can hold the branch did not finish: git failed or
/// ran out of time. Tried again next run; a person looks if it keeps
/// happening.
pub const SIDES_UNCHECKED: &str = "not checked for what the merge breaks";

/// How a [`Outcome::Deferred`] reason starts when the check gave two
/// answers for one commit: no branch is blamed, a person fixes the check.
pub const FLAKY_CHECK: &str = "the check is flaky";

/// How a [`Outcome::Deferred`] reason starts when the built-in analysis
/// could not compare an API impact (the rest of the reason is the analysis's
/// one-line reason). Never verified; a person or `--allow-unchecked-api`.
pub const API_NOT_CHECKED: &str = "API impact not checked: ";

/// How a [`Outcome::Deferred`] reason starts when a dependency change that
/// moved a direct dependency by a minor or major version was not built or
/// tested (no check command ran).
pub const DEPS_UNBUILT: &str = "dependency change not built or tested: ";

/// How a [`Outcome::Skipped`] or [`Outcome::Deferred`] reason starts when a
/// branch is checked out in a worktree with uncommitted changes.
pub const DIRTY_WORKTREE: &str = "has uncommitted changes in ";

/// How a [`Outcome::Deferred`] reason starts when a branch's checked-out
/// worktree could not be safely inspected (fail-closed).
pub const WORKTREE_UNINSPECTED: &str = "worktree could not be inspected: ";

/// How a [`Outcome::Deferred`] reason starts when a tip is too new to
/// merge yet: the next run takes it, nobody needs to act.
pub const SETTLING: &str = "waiting for work to settle";

/// How a [`Outcome::Deferred`] reason starts when a shallow clone lacks the
/// history to merge: a person fetches more.
pub const SHALLOW: &str = "no common commit with ";

impl Outcome {
    /// Waiting on a person because of something the train found, this run
    /// or an earlier one. A hold placed by hand is deliberate and does not
    /// count.
    pub fn needs_attention(&self) -> bool {
        match self {
            Self::Held { .. } => true,
            Self::Skipped { reason } => {
                reason.starts_with(STILL_HELD)
                    || reason.starts_with(DIRTY_WORKTREE)
                    || reason.starts_with(WORKTREE_UNINSPECTED)
            }
            Self::Deferred { reason } => {
                reason.starts_with(DROP_CHECK_TIMED_OUT)
                    || reason.starts_with(DROP_CHECK_FAILED)
                    || reason.starts_with(SIDES_UNCHECKED)
                    || reason.starts_with(SHALLOW)
                    || reason.starts_with(FLAKY_CHECK)
                    || reason.starts_with(API_NOT_CHECKED)
                    || reason.starts_with(DEPS_UNBUILT)
                    || reason.starts_with(DIRTY_WORKTREE)
                    || reason.starts_with(WORKTREE_UNINSPECTED)
            }
            _ => false,
        }
    }

    /// Deferred only until the tip is old enough: the next run merges it.
    pub fn is_settling(&self) -> bool {
        matches!(self, Self::Deferred { reason } if reason.starts_with(SETTLING))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchResult {
    pub branch: String,
    pub tip: Oid,
    #[serde(flatten)]
    pub outcome: Outcome,
    pub problems: Vec<Problem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped: Option<DropReport>,
}

/// How the run ended for the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TargetMove {
    /// Nothing to merge.
    Unchanged,
    /// Moved (or would move, in a dry run).
    Moved { to: Oid, dry_run: bool },
    /// Someone moved the target during the run; nothing written.
    Raced { now: Option<Oid> },
    /// The target is checked out with uncommitted changes (or the
    /// fast-forward there failed): the result waits at `parked` (or would
    /// park in a dry run).
    Parked {
        parked: String,
        to: Oid,
        why: String,
        #[serde(default, skip_serializing_if = "is_false")]
        dry_run: bool,
    },
    /// The check command fails on the target itself: no branch was blamed.
    TargetFailsCheck { output: String },
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if signature"
)]
fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if signature"
)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// Summary notice for a detached-HEAD worktree with unmerged, orphaned,
/// uncommitted, or uninspectable work that the train cannot merge without a branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedWorktreeNotice {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<Oid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ahead: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub orphaned_commits: usize,
    pub total_dirty_files: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainReport {
    pub target: String,
    pub from: Oid,
    pub branches: Vec<BranchResult>,
    pub target_move: TargetMove,
    /// Command runs for the gate: `build_checks_run` plus `analysis_runs`
    /// (bisection included). Not evidence of a build: see `build_checks_run`.
    pub checks_run: usize,
    /// Runs of the user's build or test command (`--check`, or
    /// `merge.check_commands`), including bisection. Only these verify.
    #[serde(default)]
    pub build_checks_run: usize,
    /// Runs of the built-in analysis (API and dependency checks), including
    /// bisection. Never counted as a build or test.
    #[serde(default)]
    pub analysis_runs: usize,
    /// Whether a real build/test check command verified the merged result
    /// (`build_checks_run > 0` and target did not fail check).
    #[serde(default)]
    pub build_verified: bool,
    /// Set when `allow_unchecked_api` merged a tree whose API impact was not
    /// checked: the reason, one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_not_checked: Option<String>,
    /// Detached-HEAD worktrees holding ahead, orphaned, uncommitted, or
    /// uninspectable work that the train cannot merge until given a branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detached_unmerged_worktrees: Vec<DetachedWorktreeNotice>,
    /// Non-standard repository capabilities (partial clone, shallow clone, or
    /// colocated Jujutsu). Omitted from JSON for standard full Git clones.
    #[serde(default, skip_serializing_if = "RepoCapabilities::is_standard")]
    pub capabilities: RepoCapabilities,
    /// Missing promisor objects explicitly hydrated before running checks
    /// (`--hydrate-partial`). Omitted from JSON when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hydrated_objects: usize,
}

/// A candidate that survived selection.
#[derive(Debug, Clone)]
struct Candidate {
    name: String,
    tip: Oid,
    /// Present when `--allow-dirty-branches` permitted merging a branch whose
    /// checked-out worktree still has uncommitted changes.
    dirty_note: Option<String>,
}

/// One accepted merge step.
#[derive(Debug, Clone)]
struct Step {
    index: usize,
    commit: Oid,
}

/// Runs the train once.
#[allow(
    clippy::too_many_lines,
    reason = "one round loop: merge, check, bisect, move the target"
)]
pub fn run(repo: &Repo, policy: &Policy, opts: &TrainOptions) -> Result<TrainReport, Error> {
    let mut report = run_train(repo, policy, opts)?;
    // A path or subject with a newline in a reason must not print as a line
    // of its own (a forged `merged feat` under a HELD line).
    for b in &mut report.branches {
        if let Outcome::Skipped { reason }
        | Outcome::Deferred { reason }
        | Outcome::Held { reason } = &mut b.outcome
        {
            *reason = crate::one_line(reason).into_owned();
        }
        for p in &mut b.problems {
            if let Some(path) = &p.path {
                p.path = Some(crate::one_line(path).into_owned());
            }
            p.detail = crate::one_line(&p.detail).into_owned();
        }
        if let Some(d) = &mut b.dropped {
            for f in &mut d.files {
                f.path = crate::one_line(&f.path).into_owned();
            }
            for u in &mut d.unchecked {
                *u = crate::one_line(u).into_owned();
            }
        }
    }
    if let TargetMove::Parked { why, .. } = &mut report.target_move {
        *why = crate::one_line(why).into_owned();
    }
    if let Some(note) = &mut report.api_not_checked {
        *note = crate::one_line(note).into_owned();
    }
    for notice in &mut report.detached_unmerged_worktrees {
        notice.path = crate::one_line(&notice.path).into_owned();
        if let Some(err) = &mut notice.error {
            *err = crate::one_line(err).into_owned();
        }
    }
    Ok(report)
}

fn detached_notices(worktrees: &[crate::map::WorktreeStatus]) -> Vec<DetachedWorktreeNotice> {
    worktrees
        .iter()
        .filter(|w| {
            w.detached
                && (w.orphaned_commits > 0
                    || w.ahead.is_some_and(|a| a > 0)
                    || w.total_dirty_files > 0
                    || w.error.is_some())
        })
        .map(|w| DetachedWorktreeNotice {
            path: w.path.clone(),
            head: w.head.clone(),
            ahead: w.ahead,
            behind: w.behind,
            orphaned_commits: w.orphaned_commits,
            total_dirty_files: w.total_dirty_files,
            error: w.error.clone(),
        })
        .collect()
}

#[allow(clippy::too_many_lines, reason = "one pass per branch in the train")]
fn run_train(repo: &Repo, policy: &Policy, opts: &TrainOptions) -> Result<TrainReport, Error> {
    let dir = state_dir(repo)?;
    let _lock = Lock::acquire(&dir.join("train.lock"), Duration::from_secs(5))?;
    let target_ref = branch_ref(&policy.target)?;
    let from = repo
        .ref_target(&target_ref)?
        .ok_or_else(|| Error::NotFound(format!("no branch `{}`", policy.target)))?;
    let holds = Holds::load(repo)?;
    let has_any_check = opts.check.is_some() || opts.analysis.is_some();

    let check_dir = match &opts.check_dir {
        // Relative to where the train was started, never to the repository
        // (git runs there): a relative path would put a worktree inside it.
        // `..` after a directory that does not exist yet is resolved here:
        // made later, `a/new/../repo` would be the repository itself.
        Some(d) => resolved(&std::path::absolute(d)?),
        None if has_any_check
            && cache_home(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
                .is_none() =>
        {
            return Err(Error::Invalid(
                "neither XDG_CACHE_HOME nor HOME is set, so there is no private place for the check; pass --check-dir".into(),
            ));
        }
        None => default_check_dir(repo),
    };
    if has_any_check && !repo.is_bare() && same_or_inside(&check_dir, repo.dir()) {
        return Err(Error::Invalid(format!(
            "the check directory {} is inside the repository at {}; choose one outside it",
            check_dir.display(),
            repo.dir().display()
        )));
    }
    let wt_statuses = crate::map::inspect_worktrees_for_train(repo, &from)?;
    let detached_unmerged_worktrees = detached_notices(&wt_statuses);
    let (mut results, mut candidates) = select(repo, policy, &holds, &from, opts, &wt_statuses)?;
    let capabilities = repo.capabilities();
    let hydrated_objects = if opts.hydrate_partial && !candidates.is_empty() {
        let heads: Vec<Oid> = candidates.iter().map(|c| c.tip.clone()).collect();
        repo.hydrate_partial_for_commits(&from, &heads)?
    } else {
        0
    };
    let mut runs = Runs::default();
    let mut target_ok: Option<bool> = None;
    let mut steps = Vec::new();
    // Set when `allow_unchecked_api` let the merged tree through with an API
    // impact the built-in analysis could not compare.
    let mut api_note: Option<String> = None;
    // Accepted lines count only for the commit they were accepted for.
    let accepted: crate::holds::AcceptedDrops = holds
        .accepted_drops
        .iter()
        .filter(|(name, _)| {
            candidates
                .iter()
                .any(|c| &c.name == *name && holds.accepted_at.get(*name) == Some(&c.tip))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut pre_cache: HashMap<PreEvalKey, EvalResult> = HashMap::new();
    // Memoize gate results by `(tree_oid, merged_branch_tips)` across rounds
    // and bisection probes so already-verified prefix states are not re-checked
    // needlessly while a candidate whose merged tree equals `from`'s tree can
    // never alias `from` (`Vec::new()`) and falsely trigger `TargetFailsCheck`.
    // Confirmation probes before blaming a culprit intentionally bypass this
    // cache so flaky checks are still detected.
    let mut gate_memo: HashMap<(Oid, Vec<Oid>), Gate> = HashMap::new();
    let gated = |attempt: &[Step]| has_any_check && !attempt.is_empty();
    for round in 1..=MAX_ROUNDS {
        let (attempt, round_results) = merge_all(
            repo,
            policy,
            opts,
            &from,
            &candidates,
            &accepted,
            &mut pre_cache,
        )?;
        if !gated(&attempt) {
            steps = attempt;
            results.extend(round_results);
            break;
        }
        let head = attempt
            .last()
            .map_or_else(|| from.clone(), |s| s.commit.clone());
        let head_tips: Vec<Oid> = attempt
            .iter()
            .map(|s| candidates[s.index].tip.clone())
            .collect();
        let head_gate = gate_cached(
            repo,
            &head,
            head_tips,
            opts,
            &check_dir,
            &mut gate_memo,
            &mut runs,
        )?;
        if head_gate.passes(opts.allow_unchecked_api) {
            api_note = head_gate.not_checked().map(str::to_owned);
            steps = attempt;
            results.extend(round_results);
            break;
        }
        if target_ok.is_none() {
            let from_gate = gate_cached(
                repo,
                &from,
                Vec::new(),
                opts,
                &check_dir,
                &mut gate_memo,
                &mut runs,
            )?;
            // An API impact the target cannot compare is not a failed check
            // when the user let such branches through.
            let ok = from_gate.passes(opts.allow_unchecked_api);
            target_ok = Some(ok);
            if !ok {
                results.extend(round_results.into_iter().map(|mut r| {
                    if matches!(r.outcome, Outcome::Merged { .. }) {
                        r.outcome = Outcome::Deferred {
                            reason: "the check fails on the target itself".into(),
                        };
                    }
                    r
                }));
                // Conflicts, unsafe merges and drops found this run hold
                // whatever the target's own check says.
                if !opts.dry_run {
                    record_holds(repo, &results, &from)?;
                }
                let build_checks_run = runs.build_checks(opts);
                return Ok(TrainReport {
                    target: policy.target.clone(),
                    from,
                    branches: results,
                    target_move: TargetMove::TargetFailsCheck {
                        output: last_lines(&from_gate.output(), 40),
                    },
                    checks_run: runs.total(),
                    build_checks_run,
                    analysis_runs: runs.analysis,
                    build_verified: false,
                    api_not_checked: None,
                    detached_unmerged_worktrees,
                    capabilities,
                    hydrated_objects,
                });
            }
        }
        // Bisect: step k's commit holds steps 0..=k; the last one fails and
        // the target passes, so find the first step that fails.
        let (mut lo, mut hi) = (0usize, attempt.len() - 1);
        let mut bad = head_gate;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_tips: Vec<Oid> = attempt[..=mid]
                .iter()
                .map(|s| candidates[s.index].tip.clone())
                .collect();
            let g = gate_cached(
                repo,
                &attempt[mid].commit,
                mid_tips,
                opts,
                &check_dir,
                &mut gate_memo,
                &mut runs,
            )?;
            if g.passes(opts.allow_unchecked_api) {
                lo = mid + 1;
            } else {
                hi = mid;
                bad = g;
            }
        }
        // Confirm before blaming: a check that fails at random would
        // otherwise hold whichever branch bisection happened to land on.
        let before = if hi == 0 {
            from.clone()
        } else {
            attempt[hi - 1].commit.clone()
        };
        let bad_again = run_gate(repo, &attempt[hi].commit, opts, &check_dir, &mut runs)?;
        let before_gate = run_gate(repo, &before, opts, &check_dir, &mut runs)?;
        if bad_again.passes(opts.allow_unchecked_api)
            || !before_gate.passes(opts.allow_unchecked_api)
        {
            results.extend(round_results.into_iter().map(|mut r| {
                if matches!(r.outcome, Outcome::Merged { .. }) {
                    r.outcome = Outcome::Deferred {
                        reason: format!(
                            "{FLAKY_CHECK}: the same commit passed once and failed once; nothing merged, fix the check"
                        ),
                    };
                }
                r
            }));
            if !opts.dry_run {
                record_holds(repo, &results, &from)?;
            }
            let build_checks_run = runs.build_checks(opts);
            return Ok(TrainReport {
                target: policy.target.clone(),
                from,
                branches: results,
                target_move: TargetMove::Unchanged,
                checks_run: runs.total(),
                build_checks_run,
                analysis_runs: runs.analysis,
                build_verified: build_checks_run > 0,
                api_not_checked: None,
                detached_unmerged_worktrees,
                capabilities,
                hydrated_objects,
            });
        }
        let culprit = candidates.remove(attempt[hi].index);
        let outcome = match &bad {
            // An API the analysis could not compare: nothing is shown to
            // break, so the branch waits (never verified), it is not held.
            Gate::NotChecked(note) => Outcome::Deferred {
                reason: format!("{API_NOT_CHECKED}{note}"),
            },
            Gate::Fail {
                build: true,
                output,
            } => Outcome::Held {
                reason: format!(
                    "check `{}` fails once it is merged: {}",
                    clip(opts.check.as_deref().unwrap_or_default(), 80),
                    last_lines(&without_badges(output), 8)
                ),
            },
            Gate::Fail {
                build: false,
                output,
            } => Outcome::Held {
                reason: format!(
                    "built-in checks fail once it is merged: {}",
                    last_lines(&without_badges(output), 8)
                ),
            },
            Gate::Pass => Outcome::Held {
                reason: "the check fails once it is merged".into(),
            },
        };
        results.push(BranchResult {
            branch: culprit.name,
            tip: culprit.tip,
            outcome,
            problems: Vec::new(),
            dropped: None,
        });
        if round == MAX_ROUNDS {
            // Out of rounds: nothing merges, the rest is tried next run.
            let rest: Vec<BranchResult> = round_results
                .into_iter()
                .filter(|r| !results_has(&results, &r.branch))
                .map(|mut r| {
                    if matches!(r.outcome, Outcome::Merged { .. }) {
                        r.outcome = Outcome::Deferred {
                            reason: format!("{MAX_ROUNDS} check rounds used up"),
                        };
                    }
                    r
                })
                .collect();
            results.extend(rest);
        }
        // Next round merges the remaining candidates again from the target.
    }

    if !opts.dry_run {
        record_holds(repo, &results, &from)?;
    }
    let Some(last) = steps.last() else {
        if !opts.dry_run {
            clear_holds(repo, &results, false, &from)?;
        }
        let build_checks_run = runs.build_checks(opts);
        return Ok(TrainReport {
            target: policy.target.clone(),
            from,
            branches: results,
            target_move: TargetMove::Unchanged,
            checks_run: runs.total(),
            build_checks_run,
            analysis_runs: runs.analysis,
            build_verified: build_checks_run > 0,
            api_not_checked: None,
            detached_unmerged_worktrees,
            capabilities,
            hydrated_objects,
        });
    };
    let to = last.commit.clone();
    let target_move = if opts.dry_run {
        if let Some(why) =
            preflight_target_advance(repo, &policy.target, &target_ref, &from, &to, opts)?
        {
            TargetMove::Parked {
                parked: format!("refs/gitgo/train/{}", policy.target),
                to,
                why,
                dry_run: true,
            }
        } else {
            TargetMove::Moved { to, dry_run: true }
        }
    } else {
        // The merges may have taken a long check to prove. A branch held,
        // moved or deleted meanwhile must not land as it was judged: under
        // the holds lock (so no hold slips in between), look again.
        let guard = Lock::acquire(&dir.join("holds.lock"), Duration::from_secs(30))?;
        if let Some(why) = changed_meanwhile(repo, &holds, &results)? {
            drop(guard);
            for r in &mut results {
                if matches!(r.outcome, Outcome::Merged { .. }) {
                    r.outcome = Outcome::Deferred {
                        reason: why.clone(),
                    };
                }
            }
            let build_checks_run = runs.build_checks(opts);
            return Ok(TrainReport {
                target: policy.target.clone(),
                from,
                branches: results,
                target_move: TargetMove::Unchanged,
                checks_run: runs.total(),
                build_checks_run,
                analysis_runs: runs.analysis,
                build_verified: build_checks_run > 0,
                api_not_checked: None,
                detached_unmerged_worktrees,
                capabilities,
                hydrated_objects,
            });
        }
        let moved = advance(repo, policy, &target_ref, &from, &to, opts)?;
        drop(guard);
        let now_at = match &moved {
            TargetMove::Moved { to, .. } => to.clone(),
            _ => from.clone(),
        };
        clear_holds(
            repo,
            &results,
            matches!(moved, TargetMove::Moved { .. }),
            &now_at,
        )?;
        // Merged into a result that did not land: say so, not "merged".
        for r in &mut results {
            if let Outcome::Merged {
                commit,
                fast_forward,
            } = &r.outcome
            {
                match &moved {
                    TargetMove::Parked { .. } => {
                        r.outcome = Outcome::Ready {
                            commit: commit.clone(),
                            fast_forward: *fast_forward,
                        };
                    }
                    TargetMove::Raced { .. } => {
                        r.outcome = Outcome::Deferred {
                            reason: format!(
                                "{} moved during the run; the next run starts over",
                                policy.target
                            ),
                        };
                    }
                    _ => {}
                }
            }
        }
        if matches!(moved, TargetMove::Moved { .. }) {
            // A branch this run skipped or held whose tip landed anyway
            // (through its resolution, say) waits on nobody — except a branch
            // with uncommitted or uninspectable worktree changes, which still
            // needs attention.
            for r in &mut results {
                let is_dirty_guard = match &r.outcome {
                    Outcome::Skipped { reason } | Outcome::Deferred { reason } => {
                        reason.starts_with(DIRTY_WORKTREE)
                            || reason.starts_with(WORKTREE_UNINSPECTED)
                    }
                    _ => false,
                };
                if !is_dirty_guard
                    && matches!(
                        r.outcome,
                        Outcome::Skipped { .. } | Outcome::Held { .. } | Outcome::Deferred { .. }
                    )
                    && repo.is_ancestor(&r.tip, &now_at)?
                {
                    r.outcome = Outcome::AlreadyMerged;
                }
            }
        }
        moved
    };
    let build_checks_run = runs.build_checks(opts);
    let build_verified =
        build_checks_run > 0 && !matches!(target_move, TargetMove::TargetFailsCheck { .. });
    Ok(TrainReport {
        target: policy.target.clone(),
        from,
        branches: results,
        target_move,
        checks_run: runs.total(),
        build_checks_run,
        analysis_runs: runs.analysis,
        build_verified,
        api_not_checked: api_note,
        detached_unmerged_worktrees,
        capabilities,
        hydrated_objects,
    })
}

/// Why this run's merges must not land now: a merged branch was held,
/// moved or deleted after it was selected (`before`: the holds then).
fn changed_meanwhile(
    repo: &Repo,
    before: &Holds,
    results: &[BranchResult],
) -> Result<Option<String>, Error> {
    if !results
        .iter()
        .any(|r| matches!(r.outcome, Outcome::Merged { .. }))
    {
        return Ok(None);
    }
    let holds = Holds::load(repo)?;
    let tips: HashMap<String, Oid> = repo
        .branches()?
        .into_iter()
        .map(|b| (b.name, b.tip))
        .collect();
    for r in results {
        if !matches!(r.outcome, Outcome::Merged { .. }) {
            continue;
        }
        if tips.get(&r.branch) != Some(&r.tip) {
            return Ok(Some(format!(
                "`{}` moved or was deleted while this run checked it; the next run starts over",
                r.branch
            )));
        }
        if let Some(h) = holds.get(&r.branch, &r.tip)
            && before.branches.get(&r.branch) != Some(h)
        {
            return Ok(Some(format!(
                "`{}` was held while this run checked it ({}); the next run starts over",
                r.branch, h.reason
            )));
        }
    }
    Ok(None)
}

fn results_has(results: &[BranchResult], branch: &str) -> bool {
    results.iter().any(|r| r.branch == branch)
}

/// Resolves `opts.only` into the effective set of branch names to consider.
///
/// When `opts.auto_resolve` is enabled and the caller names `<branch>` without
/// explicitly passing a `resolve/...` ref for it, a fresh, valid
/// `resolve/<tip8>/<branch>` matching `<branch>`'s current tip (containing
/// `<branch>`'s tip, not excluded, while `<branch>` itself is not excluded,
/// manually/content held, busy, or already merged) is substituted automatically.
fn effective_only(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target: &Oid,
    branches: &[crate::BranchRef],
    opts: &TrainOptions,
    wt_by_branch: &HashMap<&str, Vec<&crate::map::WorktreeStatus>>,
) -> Result<Option<HashSet<String>>, Error> {
    if opts.only.is_empty() {
        return Ok(None);
    }
    if !opts.auto_resolve {
        return Ok(Some(opts.only.iter().cloned().collect()));
    }
    let by_name: HashMap<&str, &crate::BranchRef> =
        branches.iter().map(|b| (b.name.as_str(), b)).collect();
    let explicit_resolve_for: HashSet<&str> = opts
        .only
        .iter()
        .filter_map(|name| crate::resolve::resolution_of(name))
        .collect();
    let mut picked = HashSet::with_capacity(opts.only.len());
    for name in &opts.only {
        let source_dirty_or_err = wt_by_branch.get(name.as_str()).is_some_and(|wts| {
            wts.iter().any(|w| {
                w.error.is_some() || (!opts.allow_dirty_branches && w.total_dirty_files > 0)
            })
        });
        if name != &policy.target
            && crate::resolve::resolution_of(name).is_none()
            && !explicit_resolve_for.contains(name.as_str())
            && !source_dirty_or_err
            && let Some(b) = by_name.get(name.as_str())
            && policy.excluded(&b.name).is_none()
            && !holds
                .get(&b.name, &b.tip)
                .is_some_and(|h| h.manual || held_for_content(&h.reason))
            && busy(repo, &b.name).is_none()
            && !repo.is_ancestor(&b.tip, target)?
        {
            let res_name = crate::resolve::resolve_branch(&b.name, &b.tip);
            if let Some(res) = by_name.get(res_name.as_str())
                && policy.excluded(&res.name).is_none()
                && repo.is_ancestor(&b.tip, &res.tip)?
            {
                picked.insert(res_name);
                continue;
            }
        }
        picked.insert(name.clone());
    }
    Ok(Some(picked))
}

/// Picks the branches to try, oldest tip first.
#[allow(clippy::too_many_lines, reason = "one skip rule after another")]
fn select(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target: &Oid,
    opts: &TrainOptions,
    wt_statuses: &[crate::map::WorktreeStatus],
) -> Result<(Vec<BranchResult>, Vec<Candidate>), Error> {
    let mut results = Vec::new();
    let mut ready = Vec::new();
    let mut branches = repo.branches()?;
    branches.sort_by(|a, b| {
        a.committer_time
            .cmp(&b.committer_time)
            .then(a.name.cmp(&b.name))
    });
    let mut wt_by_branch: HashMap<&str, Vec<&crate::map::WorktreeStatus>> = HashMap::new();
    for w in wt_statuses {
        if let Some(ref br) = w.branch {
            wt_by_branch.entry(br.as_str()).or_default().push(w);
        }
    }
    let only = effective_only(repo, policy, holds, target, &branches, opts, &wt_by_branch)?;
    let skip = |b: &crate::BranchRef, outcome: Outcome| BranchResult {
        branch: b.name.clone(),
        tip: b.tip.clone(),
        outcome,
        problems: Vec::new(),
        dropped: None,
    };
    // Held branches whose commits must not reach the target through another
    // branch: holds a person set, and holds for what a merge would bring in
    // (gates, drops). A conflict or a failed check says nothing about the
    // commits themselves; the carrier gets its own merge and check.
    // A branch the held one contains (it merged it, or grew from it) carries
    // none of the held branch's own commits: its gates read its commits,
    // unless a person set the hold, whose reason may lie in them.
    let blocking: Vec<(&str, Oid, bool)> = branches
        .iter()
        .filter_map(|b| {
            holds.get(&b.name, &b.tip).and_then(|h| {
                let content = h.manual || held_for_content(&h.reason);
                content.then(|| (b.name.as_str(), b.tip.clone(), h.manual))
            })
        })
        .collect();
    let tip_oids: Vec<&Oid> = branches
        .iter()
        .filter(|b| b.name != policy.target && only.as_ref().is_none_or(|o| o.contains(&b.name)))
        .map(|b| &b.tip)
        .collect();
    let summaries = repo.commit_summaries(&tip_oids)?;
    for b in &branches {
        if b.name == policy.target || only.as_ref().is_some_and(|o| !o.contains(&b.name)) {
            continue;
        }
        if let Some(reason) = policy.excluded(&b.name) {
            results.push(skip(b, Outcome::Skipped { reason }));
            continue;
        }
        // Fail closed if any worktree holding this branch (or the source branch of
        // a `resolve/<tip8>/<branch>` resolution) could not be safely inspected.
        let origin = crate::resolve::resolution_of(&b.name);
        let branch_wts = |name: &str| {
            wt_by_branch
                .get(name)
                .into_iter()
                .flat_map(|wts| wts.iter().copied())
        };
        if let Some(bad_wt) = branch_wts(b.name.as_str())
            .chain(origin.into_iter().flat_map(branch_wts))
            .find(|w| w.error.is_some())
        {
            let err = bad_wt.error.as_deref().unwrap_or("inspection failed");
            results.push(skip(
                b,
                Outcome::Deferred {
                    reason: format!("{WORKTREE_UNINSPECTED}{} ({err})", bad_wt.path),
                },
            ));
            continue;
        }
        let dirty_wt = branch_wts(b.name.as_str())
            .chain(origin.into_iter().flat_map(branch_wts))
            .find(|w| w.total_dirty_files > 0);
        if repo.is_ancestor(&b.tip, target)? {
            if let Some(wt) = dirty_wt {
                results.push(skip(
                    b,
                    Outcome::Skipped {
                        reason: format!(
                            "{DIRTY_WORKTREE}{} ({} staged, {} modified, {} untracked) and 0 commits ahead; commit or stash first",
                            wt.path, wt.counts.staged, wt.counts.modified, wt.counts.untracked
                        ),
                    },
                ));
            } else {
                results.push(skip(b, Outcome::AlreadyMerged));
            }
            continue;
        }
        let dirty_note = if let Some(wt) = dirty_wt {
            if !opts.allow_dirty_branches {
                results.push(skip(
                    b,
                    Outcome::Deferred {
                        reason: format!(
                            "{DIRTY_WORKTREE}{} ({} staged, {} modified, {} untracked); commit or stash first, or pass --allow-dirty-branches to merge only committed tip {}",
                            wt.path,
                            wt.counts.staged,
                            wt.counts.modified,
                            wt.counts.untracked,
                            b.tip.short()
                        ),
                    },
                ));
                continue;
            }
            Some(format!(
                "merged committed tip {} while {} still has {} uncommitted file(s) ({} staged, {} modified, {} untracked)",
                b.tip.short(),
                wt.path,
                wt.total_dirty_files,
                wt.counts.staged,
                wt.counts.modified,
                wt.counts.untracked
            ))
        } else {
            None
        };
        if let Some(reason) = opts
            .defer
            .get(&b.name)
            .or_else(|| origin.and_then(|o| opts.defer.get(o)))
        {
            results.push(skip(
                b,
                Outcome::Deferred {
                    reason: reason.clone(),
                },
            ));
            continue;
        }
        if let Some(h) = holds.get(&b.name, &b.tip) {
            // A conflict is between the branch and the target it was judged
            // against; once the target moves, try again.
            // A staleness hold is judged again each run: the limit may have
            // changed (`--stale-days 0`), or the target moved.
            // A hold that names a flag this run sets (`--allow-ci`,
            // `--allow-breaking`) is judged again: every gate runs again.
            let flag_set = policy.allow_ci && h.reason.contains("--allow-ci")
                || policy.allow_breaking && h.reason.contains("--allow-breaking");
            let judge_again = !h.manual
                && (h.reason.starts_with("conflicts with") && h.target.as_ref() != Some(target)
                    || h.reason.starts_with("stale:")
                    || flag_set);
            if !judge_again {
                results.push(skip(
                    b,
                    Outcome::Skipped {
                        reason: if h.manual {
                            format!("on hold: {}", h.reason)
                        } else {
                            format!("{STILL_HELD}{}", h.reason)
                        },
                    },
                ));
                continue;
            }
        }
        // Mid-rebase, the ref still names the old commits; the rebase will
        // replace them. Merging them now brings both copies in.
        if let Some(why) = busy(repo, &b.name) {
            results.push(skip(b, Outcome::Skipped { reason: why }));
            continue;
        }
        let (committer_time, subject) = if let Some((ct, subj)) = summaries.get(&b.tip) {
            (*ct, subj.as_str())
        } else {
            let info = repo.commit_info(&b.tip)?;
            if draft_subject(&info.subject) {
                results.push(skip(
                    b,
                    Outcome::Skipped {
                        reason: format!("tip is a draft commit (`{}`)", clip(&info.subject, 60)),
                    },
                ));
                continue;
            }
            (info.committer_time, "")
        };
        if !subject.is_empty() && draft_subject(subject) {
            results.push(skip(
                b,
                Outcome::Skipped {
                    reason: format!("tip is a draft commit (`{}`)", clip(subject, 60)),
                },
            ));
            continue;
        }
        // A tip dated in the future (a clock ahead of ours) has no age to
        // wait out: waiting for the clock to catch up could take weeks.
        let age = now() - committer_time;
        if policy.settle_secs > 0
            && (0..i64::try_from(policy.settle_secs).unwrap_or(i64::MAX)).contains(&age)
        {
            results.push(skip(
                b,
                Outcome::Deferred {
                    reason: format!(
                        "{SETTLING}: committed {age}s ago, merged once {}s old",
                        policy.settle_secs
                    ),
                },
            ));
            continue;
        }
        if let Some(limit) = policy.stale_days
            && let Some(days) = crate::map::behind_since_days(repo, target, &b.tip)?
            && days > i64::from(limit)
        {
            results.push(skip(
                b,
                Outcome::Held {
                    reason: format!(
                        "stale: missing {} work from {days} days ago (limit {limit}); merge {} into it, or run the train with --stale-days 0",
                        policy.target, policy.target
                    ),
                },
            ));
            continue;
        }
        let mut carried = None;
        for (held, held_tip, manual) in &blocking {
            if *held == b.name || (!manual && repo.is_ancestor(&b.tip, held_tip)?) {
                continue;
            }
            for x in repo.merge_bases(held_tip, &b.tip)? {
                if !repo.is_ancestor(&x, target)? {
                    carried = Some((*held).to_owned());
                    break;
                }
            }
            if carried.is_some() {
                break;
            }
        }
        if let Some(held) = carried {
            results.push(skip(
                b,
                Outcome::Skipped {
                    reason: format!("carries commits of held branch `{held}`"),
                },
            ));
            continue;
        }
        ready.push(Candidate {
            name: b.name.clone(),
            tip: b.tip.clone(),
            dirty_note,
        });
    }
    Ok((results, ready))
}

/// Cache key for speculative parallel pre-validation: `(target_tip, branch_tip, branch_name)`.
type PreEvalKey = (Oid, Oid, String);

/// Result of evaluating one candidate against a specific target commit.
#[derive(Debug, Clone)]
enum EvalResult {
    /// Merged cleanly and passed all deterministic gates and drop checks.
    Accepted {
        commit: Oid,
        fast_forward: bool,
        problems: Vec<Problem>,
        dropped: Option<DropReport>,
    },
    /// Rejected (conflicted, held, or deferred) with its exact outcome.
    Rejected {
        outcome: Outcome,
        problems: Vec<Problem>,
        dropped: Option<DropReport>,
        /// Whether `merge_tree(repo, target, &c.tip)` succeeded cleanly.
        clean_merge: bool,
    },
}

impl EvalResult {
    const fn clean_merge(&self) -> bool {
        match self {
            Self::Accepted { .. } => true,
            Self::Rejected { clean_merge, .. } => *clean_merge,
        }
    }
}

/// Speculatively pre-validates candidate branches against `from` in parallel
/// using bounded worker threads (`std::thread::scope`, pure object-DB reads,
/// zero ref or working-tree mutations). Results are stored in `cache` keyed by
/// `(from, branch_tip, branch_name)`.
fn prevalidate_candidates(
    repo: &Repo,
    policy: &Policy,
    opts: &TrainOptions,
    from: &Oid,
    candidates: &[Candidate],
    accepted_drops: &crate::holds::AcceptedDrops,
    cache: &mut HashMap<PreEvalKey, EvalResult>,
) {
    if !opts.parallel_gates || candidates.len() < 2 {
        return;
    }
    let cap = policy.batch.max(1).saturating_mul(2).max(16);
    let to_check: Vec<&Candidate> = candidates
        .iter()
        .take(cap)
        .filter(|c| !cache.contains_key(&(from.clone(), c.tip.clone(), c.name.clone())))
        .collect();
    if to_check.len() < 2 {
        return;
    }
    let workers = to_check.len().min(
        std::thread::available_parallelism()
            .map_or(2, usize::from)
            .min(4),
    );
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<(PreEvalKey, EvalResult)>>> =
        (0..to_check.len()).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(c) = to_check.get(i) else {
                        break;
                    };
                    if let Ok(eval) = evaluate_against_target(
                        repo,
                        policy,
                        opts,
                        from,
                        from,
                        c,
                        accepted_drops,
                        None,
                    ) {
                        *slots[i].lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(((from.clone(), c.tip.clone(), c.name.clone()), eval));
                    }
                }
            });
        }
    });
    for slot in slots {
        if let Some((key, eval)) = slot.into_inner().unwrap_or_else(PoisonError::into_inner) {
            cache.insert(key, eval);
        }
    }
}

/// Evaluates one candidate `c` against `acc` (`merge_tree`, `gate::check`,
/// `sides::check`, `drop::check`), using `from_clean_hint` when `acc != from`
/// to avoid redundant `merge_tree(from, c.tip)` calls on conflict classification.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one merge, its gates, sides check, and drop check for a single candidate"
)]
fn evaluate_against_target(
    repo: &Repo,
    policy: &Policy,
    opts: &TrainOptions,
    from: &Oid,
    acc: &Oid,
    c: &Candidate,
    accepted_drops: &crate::holds::AcceptedDrops,
    from_clean_hint: Option<bool>,
) -> Result<EvalResult, Error> {
    let fast_forward = repo.is_ancestor(acc, &c.tip)?;
    let next = if fast_forward {
        c.tip.clone()
    } else {
        match merge_tree(repo, acc, &c.tip)? {
            Err(NoMerge::Unrelated) if repo.is_shallow() => {
                return Ok(EvalResult::Rejected {
                    outcome: Outcome::Deferred {
                        reason: format!(
                            "{SHALLOW}{} in this shallow clone; fetch more history (`git fetch --unshallow`)",
                            policy.target
                        ),
                    },
                    problems: Vec::new(),
                    dropped: None,
                    clean_merge: false,
                });
            }
            Err(NoMerge::Unrelated) => {
                return Ok(EvalResult::Rejected {
                    outcome: Outcome::Held {
                        reason: format!("shares no history with {}", policy.target),
                    },
                    problems: Vec::new(),
                    dropped: None,
                    clean_merge: false,
                });
            }
            Ok(m) if !m.clean => {
                let files = m
                    .conflicts
                    .iter()
                    .map(|cf| {
                        if cf.kinds.contains(&crate::tree::ConflictKind::FileDirectory) {
                            format!("{} ({FILE_DIRECTORY})", cf.shown_path())
                        } else if let Some(note) = cf.driver_note() {
                            format!("{} ({note})", cf.shown_path())
                        } else {
                            cf.shown_path().to_owned()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let outcome = if acc == from {
                    Outcome::Held {
                        reason: format!("conflicts with {}: {}", policy.target, clip(&files, 300)),
                    }
                } else {
                    let clean_against_from = match from_clean_hint {
                        Some(clean) => clean,
                        None => merge_tree(repo, from, &c.tip)?.is_ok_and(|m| m.clean),
                    };
                    if clean_against_from {
                        Outcome::Deferred {
                            reason: format!(
                                "conflicts only with branches merged earlier in this run: {}",
                                clip(&files, 300)
                            ),
                        }
                    } else {
                        Outcome::Held {
                            reason: format!(
                                "conflicts with {}: {}",
                                policy.target,
                                clip(&files, 300)
                            ),
                        }
                    }
                };
                return Ok(EvalResult::Rejected {
                    outcome,
                    problems: Vec::new(),
                    dropped: None,
                    clean_merge: false,
                });
            }
            Ok(m) => {
                let message = merge_message(repo, policy, c, acc)?;
                repo.commit_tree(&m.tree, &[acc, &c.tip], &message)?
            }
        }
    };
    // A gate that cannot finish (a git call past its timeout or output
    // limit) leaves this branch unchecked, not the whole run stopped.
    let mut problems = match gate::check(repo, policy, acc, &next) {
        Ok(p) => p,
        Err(e) => {
            return Ok(EvalResult::Rejected {
                outcome: Outcome::Deferred {
                    reason: format!("could not be checked: {}", clip(&e.to_string(), 200)),
                },
                problems: Vec::new(),
                dropped: None,
                clean_merge: true,
            });
        }
    };
    if let Some(note) = &c.dirty_note {
        problems.push(Problem::warn("dirty_source_worktree", None, note.clone()));
    }
    if opts.check.is_none() && opts.analysis.is_some() {
        problems.push(Problem::warn(
            "not_built",
            None,
            "no build/test check command ran (only built-in analysis ran)".into(),
        ));
    } else if opts.check.is_none() {
        problems.push(Problem::warn(
            "not_built",
            None,
            "no check command ran: nothing built or tested this merge".into(),
        ));
    } else if !opts.check_is_build {
        problems.push(Problem::warn(
            "not_built",
            None,
            "no build/test check command ran (only built-in gitgo guards ran)".into(),
        ));
    }
    // What a clean merge can still break. These checks can hold the
    // branch (a breaking change, a file that no longer parses, a name
    // nothing defines), so one that cannot finish (git failed or ran out
    // of time) defers it to the next run: never merged unchecked. A
    // block the gate found holds it anyway.
    match sides::check_with_deps_mode(repo, policy, acc, &c.tip, &next, opts.deps_check) {
        Ok(more) => {
            let dup_keys: Vec<Option<String>> = problems
                .iter()
                .filter(|p| p.code == "duplicate_key")
                .map(|p| p.path.clone())
                .collect();
            problems.extend(
                more.into_iter()
                    .filter(|p| !(p.code == "malformed" && dup_keys.contains(&p.path))),
            );
        }
        Err(e) => {
            let detail = clip(&e.to_string(), 200);
            let held_anyway = problems
                .iter()
                .any(|p| p.severity == Severity::Block && p.code != "not_scanned");
            if !held_anyway {
                return Ok(EvalResult::Rejected {
                    outcome: Outcome::Deferred {
                        reason: format!("{SIDES_UNCHECKED}: {detail}; tried again next run"),
                    },
                    problems,
                    dropped: None,
                    clean_merge: true,
                });
            }
            problems.push(Problem {
                severity: Severity::Warn,
                code: "sides_unchecked".into(),
                path: None,
                detail: format!("could not check what the merge breaks: {detail}"),
            });
        }
    }
    problems.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    if gate::blocks(&problems) {
        let first: Vec<String> = problems
            .iter()
            .filter(|p| p.severity == Severity::Block)
            .take(5)
            .map(|p| match &p.path {
                Some(path) => format!("{} ({path}): {}", p.code, p.detail),
                None => format!("{}: {}", p.code, p.detail),
            })
            .collect();
        // Files this clone does not have, or more than one run reads,
        // say nothing about the branch: checked again next run, not held.
        let unread = problems
            .iter()
            .filter(|p| p.severity == Severity::Block)
            .all(|p| p.code == "not_scanned");
        let outcome = if unread {
            Outcome::Deferred {
                reason: format!("not checked: {}", first.join("; ")),
            }
        } else {
            Outcome::Held {
                reason: format!("unsafe merge: {}", first.join("; ")),
            }
        };
        return Ok(EvalResult::Rejected {
            outcome,
            problems,
            dropped: None,
            clean_merge: true,
        });
    }
    // A git call that outran its timeout or failed, or a budget that ran
    // out before every file was read, leaves this branch unchecked for
    // drops: never "nothing dropped". Blocking, it waits for the next
    // run; reporting, the report says so.
    let (mut dropped, read_all) = match drop::check(repo, acc, &c.tip, &next, opts.drop_budget) {
        Err(Error::Timeout(what)) => (
            drop::DropReport {
                partial: true,
                ..drop::DropReport::default()
            },
            Checked::not_checked(format!(
                "{DROP_CHECK_TIMED_OUT}: {what} ran past its timeout"
            )),
        ),
        // Any other git failure (a path list too long, a fork refused
        // under load) leaves this branch unchecked too.
        Err(e) => (
            drop::DropReport {
                partial: true,
                ..drop::DropReport::default()
            },
            Checked::not_checked(format!(
                "{DROP_CHECK_FAILED}: {}",
                clip(&e.to_string(), 300)
            )),
        ),
        Ok(r) if r.partial => (
            r,
            Checked::not_checked(format!(
                "{DROP_CHECK_TIMED_OUT} ({}s) before reading every file",
                opts.drop_budget.as_secs()
            )),
        ),
        Ok(r) => (r, Checked::Checked(())),
    };
    if let Checked::NotChecked(why) = &read_all {
        if opts.block_drops {
            // Unread files may hold the very lines that are lost.
            return Ok(EvalResult::Rejected {
                outcome: Outcome::Deferred {
                    reason: why.clone(),
                },
                problems,
                dropped: dropped
                    .partial
                    .then_some(dropped)
                    .filter(|d| !d.files.is_empty()),
                clean_merge: true,
            });
        }
        problems.push(Problem::warn(
            "drop_unchecked",
            None,
            format!("{why}: lines this merge drops may not all be listed"),
        ));
    }
    if let Some(ok) = accepted_drops.get(&c.name) {
        dropped = dropped.without(ok);
    }
    if !dropped.unchecked.is_empty() && opts.block_drops {
        // Nothing is known about them: a person looks.
        return Ok(EvalResult::Rejected {
            outcome: Outcome::Held {
                reason: format!("{UNCHECKED}{}", clip(&dropped.unchecked.join(", "), 300)),
            },
            problems,
            dropped: Some(dropped),
            clean_merge: true,
        });
    }
    if !dropped.is_empty() && opts.block_drops {
        let files: Vec<String> = dropped
            .files
            .iter()
            .map(|f| format!("{} ({})", f.path, f.count))
            .collect();
        return Ok(EvalResult::Rejected {
            outcome: Outcome::Held {
                reason: format!(
                    "drops {} line(s) {} has and the branch never removed itself: {}",
                    dropped.total(),
                    policy.target,
                    clip(&files.join(", "), 300)
                ),
            },
            problems,
            dropped: Some(dropped),
            clean_merge: true,
        });
    }
    if !dropped.unchecked.is_empty() {
        problems.push(Problem::warn(
            "drop_unchecked",
            None,
            format!("{UNCHECKED}{}", clip(&dropped.unchecked.join(", "), 300)),
        ));
    }
    // A report that read only part of the files, or left some unread,
    // is kept: an empty one would say nothing was dropped.
    let keep = !dropped.is_empty() || dropped.partial || !dropped.unchecked.is_empty();
    Ok(EvalResult::Accepted {
        commit: next,
        fast_forward,
        problems,
        dropped: keep.then_some(dropped),
    })
}

/// Returns the name of an earlier branch held for content in this run whose
/// unmerged commits `tip` carries, if any.
fn carried_held_branch(
    repo: &Repo,
    acc: &Oid,
    tip: &Oid,
    results: &[BranchResult],
) -> Result<Option<String>, Error> {
    for r in results {
        let Outcome::Held { reason } = &r.outcome else {
            continue;
        };
        if !held_for_content(reason) || repo.is_ancestor(tip, &r.tip)? {
            // Contained in the held branch: checked on its own commits.
            continue;
        }
        for x in repo.merge_bases(&r.tip, tip)? {
            if !repo.is_ancestor(&x, acc)? {
                return Ok(Some(r.branch.clone()));
            }
        }
    }
    Ok(None)
}

/// Merges candidates onto `from` one after another, up to the batch size.
#[allow(clippy::too_many_lines, reason = "one pass per candidate, in order")]
fn merge_all(
    repo: &Repo,
    policy: &Policy,
    opts: &TrainOptions,
    from: &Oid,
    candidates: &[Candidate],
    accepted_drops: &crate::holds::AcceptedDrops,
    pre_cache: &mut HashMap<PreEvalKey, EvalResult>,
) -> Result<(Vec<Step>, Vec<BranchResult>), Error> {
    prevalidate_candidates(
        repo,
        policy,
        opts,
        from,
        candidates,
        accepted_drops,
        pre_cache,
    );
    let mut acc = from.clone();
    let mut steps = Vec::new();
    let mut results = Vec::new();
    for (index, c) in candidates.iter().enumerate() {
        let result = |outcome, problems, dropped| BranchResult {
            branch: c.name.clone(),
            tip: c.tip.clone(),
            outcome,
            problems,
            dropped,
        };
        if steps.len() >= policy.batch.max(1) {
            results.push(result(
                Outcome::Deferred {
                    reason: format!("batch full ({} branches per run)", policy.batch.max(1)),
                },
                Vec::new(),
                None,
            ));
            continue;
        }
        // A branch held earlier in this run for what it brings in: a later
        // branch with its commits would bring them in anyway, and the next
        // run would then find the held branch merged.
        if let Some(held) = carried_held_branch(repo, &acc, &c.tip, &results)? {
            results.push(result(
                Outcome::Skipped {
                    reason: format!("carries commits of held branch `{held}`"),
                },
                Vec::new(),
                None,
            ));
            continue;
        }
        // Another branch merged this run may already contain this tip.
        if repo.is_ancestor(&c.tip, &acc)? {
            results.push(result(
                Outcome::Merged {
                    commit: acc.clone(),
                    fast_forward: true,
                },
                Vec::new(),
                None,
            ));
            continue;
        }
        let cached = pre_cache
            .get(&(acc.clone(), c.tip.clone(), c.name.clone()))
            .cloned();
        let from_clean_hint = pre_cache
            .get(&(from.clone(), c.tip.clone(), c.name.clone()))
            .map(EvalResult::clean_merge);
        let eval = match cached {
            Some(e) => e,
            None => evaluate_against_target(
                repo,
                policy,
                opts,
                from,
                &acc,
                c,
                accepted_drops,
                from_clean_hint,
            )?,
        };
        match eval {
            EvalResult::Rejected {
                outcome,
                problems,
                dropped,
                ..
            } => {
                results.push(result(outcome, problems, dropped));
            }
            EvalResult::Accepted {
                commit,
                fast_forward,
                problems,
                dropped,
            } => {
                acc = commit.clone();
                steps.push(Step {
                    index,
                    commit: commit.clone(),
                });
                results.push(result(
                    Outcome::Merged {
                        commit,
                        fast_forward,
                    },
                    problems,
                    dropped,
                ));
            }
        }
    }
    Ok((steps, results))
}

fn merge_message(repo: &Repo, policy: &Policy, c: &Candidate, acc: &Oid) -> Result<String, Error> {
    let subjects = repo.commit_subjects_between(&c.tip, acc, 21)?;
    let mut msg = format!("Merge branch '{}' into {}\n\n", c.name, policy.target);
    for subject in subjects.iter().take(20) {
        let _ = writeln!(msg, "* {}", clip(subject, 100));
    }
    if subjects.len() > 20 {
        msg.push_str("* ...\n");
    }
    let _ = write!(msg, "\nGitgo-Branch: {}\nGitgo-Tip: {}\n", c.name, c.tip);
    if let Some(trailer) = policy.co_author.as_deref() {
        msg = crate::policy::append_co_author_trailer(&msg, trailer);
    }
    Ok(msg)
}

/// Leaves the result at `refs/gitgo/train/<target>` for the next run, with
/// why the target did not move.
fn park(repo: &Repo, target: &str, to: &Oid, why: String) -> Result<TargetMove, Error> {
    let parked = format!("refs/gitgo/train/{target}");
    // Another train may park at the same moment: read and swap again.
    for _ in 0..3 {
        let old = repo.ref_target(&parked)?;
        if repo.update_ref_cas(
            &parked,
            to,
            old.as_ref(),
            "gitgo-merge: parked train result",
        )? {
            return Ok(TargetMove::Parked {
                parked,
                to: to.clone(),
                why,
                dry_run: false,
            });
        }
        if repo.ref_target(&parked)? == old {
            return Err(stuck_ref(repo, &parked));
        }
    }
    Err(Error::Conflict(format!(
        "{parked} keeps changing; the train result {} was not saved",
        to.short()
    )))
}

/// Read-only preflight check mirroring [`advance`] and [`advance_checkout`] so
/// `dry_run` truthfully predicts when the target would park instead of move.
/// Performs zero ref writes, zero `read-tree`, and takes no `index.lock`.
fn preflight_target_advance(
    repo: &Repo,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    opts: &TrainOptions,
) -> Result<Option<String>, Error> {
    if let Some(why) = busy(repo, target) {
        return Ok(Some(why));
    }
    let holding = holders(repo, target_ref)?;
    if holding.len() > 1 {
        let places: Vec<String> = holding
            .iter()
            .map(|w| w.path.display().to_string())
            .collect();
        return Ok(Some(format!(
            "{target} is checked out in {} worktrees: {}",
            holding.len(),
            places.join(", ")
        )));
    }
    let Some(wt) = holding.into_iter().next().map(|w| w.path) else {
        return Ok(None);
    };
    let Ok(meta) = std::fs::symlink_metadata(&wt) else {
        return Ok(Some(format!(
            "{target} is checked out at {}, which is not there now (an unmounted volume?)",
            wt.display()
        )));
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Ok(Some(format!(
            "{target} is checked out at {}, which is not a regular directory",
            wt.display()
        )));
    }
    if !opts.update_checkout {
        return Ok(Some(format!("{target} is checked out at {}", wt.display())));
    }
    let wt_repo = match repo.worktree(&wt) {
        Ok(r) => r,
        Err(why) => {
            return Ok(Some(format!(
                "{target} is checked out at {}, but {why}; the train does not run git there, so fast-forward it there yourself",
                wt.display()
            )));
        }
    };
    match wt_repo.config_check(&Opts::default()) {
        Checked::Checked(None) => {}
        Checked::Checked(Some(why)) | Checked::NotChecked(why) => {
            return Ok(Some(format!(
                "{target} is checked out at {}: {why}",
                wt.display()
            )));
        }
    }
    preflight_checkout_state(repo, &wt_repo, &wt, target, target_ref, from, to)
}

fn preflight_checkout_state(
    repo: &Repo,
    wt_repo: &Repo,
    wt: &Path,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
) -> Result<Option<String>, Error> {
    let as_user_ro = Opts {
        user_config: true,
        env: vec![("GIT_OPTIONAL_LOCKS", "0".to_owned())],
        timeout: Some(Duration::from_secs(30)),
        ..Opts::default()
    };
    if let Some(why) = filter_not_run_reason(repo, wt_repo, target, wt, &as_user_ro)? {
        return Ok(Some(why));
    }
    let dirty = wt_repo.ok_with(
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
        &as_user_ro,
    )?;
    if !dirty.is_empty() {
        return Ok(Some(format!(
            "{target} is checked out at {} with uncommitted changes",
            wt.display()
        )));
    }
    let head = head_ref(wt_repo);
    if head.as_deref() != Some(target_ref) {
        return Ok(Some(format!(
            "the checkout at {} switched to {} while {target} was checked",
            wt.display(),
            shown_head(head.as_deref())
        )));
    }
    if let Some(files) = in_the_way(repo, from, to, wt)? {
        return Ok(Some(format!(
            "{target} is checked out at {} with untracked or ignored {files} in the way of the merge",
            wt.display()
        )));
    }
    match sparse_mismatch(repo, wt_repo, from, to, &as_user_ro) {
        Checked::Checked(None) => Ok(None),
        Checked::Checked(Some(path)) => Ok(Some(format!(
            "{target} is checked out at {} with sparse checkout on, and its patterns do not match `{}`, which the fast-forward would change or remove; run `git sparse-checkout reapply` there, or fast-forward it yourself",
            wt.display(),
            crate::one_line(&path)
        ))),
        Checked::NotChecked(e) => Ok(Some(format!(
            "{target} is checked out at {} and whether sparse checkout leaves files out could not be told: {e}",
            wt.display()
        ))),
    }
}

/// Moves the target ref from `from` to `to`.
fn advance(
    repo: &Repo,
    policy: &Policy,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    opts: &TrainOptions,
) -> Result<TargetMove, Error> {
    let target = policy.target.as_str();
    // A rebase or bisect keeps the branch detached and moves its ref when
    // done: moving it first makes the rebase fail, or throws our merges
    // away when the user forces it.
    if let Some(why) = busy(repo, target) {
        return park(repo, target, to, why);
    }
    let holding = holders(repo, target_ref)?;
    if holding.len() > 1 {
        let places: Vec<String> = holding
            .iter()
            .map(|w| w.path.display().to_string())
            .collect();
        return park(
            repo,
            target,
            to,
            format!(
                "{target} is checked out in {} worktrees: {}",
                holding.len(),
                places.join(", ")
            ),
        );
    }
    if let Some(wt) = holding.into_iter().next().map(|w| w.path) {
        return advance_checkout(repo, target, target_ref, from, to, &wt, opts);
    }
    // Again, right before the ref moves.
    if let Some(why) = busy(repo, target) {
        return park(repo, target, to, why);
    }
    if repo.update_ref_cas(target_ref, to, Some(from), "gitgo-merge: train")? {
        // Checked out since the look above: a checkout made before the move
        // has its index at `from` and would show the merged work as
        // reverted. The move is undone, by compare-and-swap.
        if let Some(w) = holders(repo, target_ref)?
            .into_iter()
            .find(|w| w.path.exists())
        {
            // A checkout whose git directory cannot be proven may be at
            // `from` too: put back.
            let at_from = repo.worktree(&w.path).map_or(true, |wt| {
                wt.run(&["diff-index", "--cached", "--quiet", from.as_str(), "--"])
                    .is_ok_and(|o| o.success())
            });
            if at_from
                && repo.update_ref_cas(
                    target_ref,
                    from,
                    Some(to),
                    "gitgo-merge: put back, checked out during the move",
                )?
            {
                return park(
                    repo,
                    target,
                    to,
                    format!(
                        "{target} was checked out at {} while it moved; it is put back",
                        w.path.display()
                    ),
                );
            }
        }
        Ok(TargetMove::Moved {
            to: to.clone(),
            dry_run: false,
        })
    } else {
        let now = repo.ref_target(target_ref)?;
        if now.as_ref() == Some(from) {
            // Not moved, yet not updated: say why, or "run again" loops.
            return Err(stuck_ref(repo, target_ref));
        }
        Ok(TargetMove::Raced { now })
    }
}

/// Verifies that the checkout at `wt` is present, enabled for updating,
/// genuinely backed by this repository's git directory, and passes the config
/// allow-list before any git command runs there. Returns `Ok(Ok(wt_repo))`
/// when ready, or `Ok(Err(parked))` when parked.
fn open_checkout_for_ff(
    repo: &Repo,
    target: &str,
    to: &Oid,
    wt: &Path,
    opts: &TrainOptions,
) -> Result<Result<Repo, TargetMove>, Error> {
    if !wt.exists() {
        return park(
            repo,
            target,
            to,
            format!(
                "{target} is checked out at {}, which is not there now (an unmounted volume?)",
                wt.display()
            ),
        )
        .map(Err);
    }
    // Moving a checked-out branch's ref leaves its index and files at the
    // old commit: `git status` then shows the merged work as reverted, and
    // the next `commit -a` there really reverts it.
    if !opts.update_checkout {
        return park(
            repo,
            target,
            to,
            format!("{target} is checked out at {}", wt.display()),
        )
        .map(Err);
    }
    // Git told which git directory and which folder: `core.worktree` or a
    // `.git` that points elsewhere would send the status and the writes to
    // another folder than the one every look below reads.
    let wt_repo = match repo.worktree(wt) {
        Ok(r) => r,
        Err(why) => {
            return park(
                repo,
                target,
                to,
                format!(
                    "{target} is checked out at {}, but {why}; the train does not run git there, so fast-forward it there yourself",
                    wt.display()
                ),
            )
            .map(Err);
        }
    };
    // That checkout's own config (its `config.worktree` may differ from the
    // repository's): only settings known to start no program.
    match wt_repo.config_check(&Opts::default()) {
        Checked::Checked(None) => Ok(Ok(wt_repo)),
        Checked::Checked(Some(why)) | Checked::NotChecked(why) => park(
            repo,
            target,
            to,
            format!("{target} is checked out at {}: {why}", wt.display()),
        )
        .map(Err),
    }
}

/// Moves a target checked out at `wt` by a fast-forward there, so its index
/// and files move with it; or parks the result.
fn advance_checkout(
    repo: &Repo,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    wt: &Path,
    opts: &TrainOptions,
) -> Result<TargetMove, Error> {
    let wt_repo = match open_checkout_for_ff(repo, target, to, wt, opts)? {
        Ok(r) => r,
        Err(parked) => return Ok(parked),
    };
    // The user's own config in the user's checkout: clean/smudge filters,
    // LFS and line endings decide what "unchanged" means and what the
    // fast-forward writes.
    let as_user = Opts {
        user_config: true,
        // Filters (LFS) may download; a killed checkout is worse than a
        // slow one.
        timeout: Some(Duration::from_secs(1800)),
        ..Opts::default()
    };
    if let Some(end) = filter_not_run(repo, &wt_repo, target, to, wt, &as_user)? {
        return Ok(end);
    }
    let dirty = wt_repo.ok_with(
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
        &as_user,
    )?;
    if !dirty.is_empty() {
        return park(
            repo,
            target,
            to,
            format!(
                "{target} is checked out at {} with uncommitted changes",
                wt.display()
            ),
        );
    }
    if let Some(end) = off_target(repo, &wt_repo, target, target_ref, from, to, wt)? {
        return Ok(end);
    }
    if let Some(end) = local_file_in_the_way(repo, target, from, to, wt)? {
        return Ok(end);
    }
    if let Some(end) = outside_sparse(repo, &wt_repo, target, from, to, wt, &as_user)? {
        return Ok(end);
    }
    // What the move would create: all an undo may remove.
    let created = not_on_disk(repo, from, to, wt)?;
    // The files move while HEAD names the target at `from`: read again
    // right before (the status above can take minutes).
    if let Some(end) = off_target(repo, &wt_repo, target, target_ref, from, to, wt)? {
        return Ok(end);
    }
    // The move, in plumbing that reads no merge, signature or branch
    // settings (`git merge` ran the `gpg.program` a repository named, and
    // `branch.<name>.mergeOptions` turned it into a squash): index and files
    // from `from` to `to` by a two-tree `read-tree -m -u`, which refuses if
    // anything there differs from `from`; then the ref, by compare-and-swap.
    // One that ran out of time (a filter that hangs) was killed part way:
    // undone like one that failed.
    let failed = match wt_repo.run_with(
        &[
            "read-tree",
            "-m",
            "-u",
            "--end-of-options",
            from.as_str(),
            to.as_str(),
        ],
        &as_user,
    ) {
        Ok(o) if o.success() => None,
        Ok(o) => Some(o.stderr.trim().to_owned()),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = failed {
        let now = repo.ref_target(target_ref)?;
        if now.as_ref() != Some(from) {
            return Ok(TargetMove::Raced { now });
        }
        let left = if undo_partial_checkout(repo, &wt_repo, from, to, &created, &as_user) {
            ""
        } else {
            "; it may have left files there: see `git status`"
        };
        return park(
            repo,
            target,
            to,
            format!(
                "fast-forward in {} failed: {}{left}",
                wt.display(),
                clip(&why, 200)
            ),
        );
    }
    landed(repo, &wt_repo, target, target_ref, from, to, &as_user)
}

/// After `read-tree` put `to`'s index and files in the checkout `wt`: the
/// target follows by compare-and-swap, or the files go back.
fn landed(
    repo: &Repo,
    wt: &Repo,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    as_user: &Opts<'_>,
) -> Result<TargetMove, Error> {
    let place = wt.dir().display();
    // A switch there between the last look and the files moving: they are
    // another branch's checkout now.
    let head = head_ref(wt);
    if head.as_deref() != Some(target_ref) {
        let back = files_back(wt, from, to, as_user);
        return park(
            repo,
            target,
            to,
            format!(
                "the checkout at {place} switched to {} while {target} was fast-forwarded there; {target} did not move{back}",
                shown_head(head.as_deref())
            ),
        );
    }
    if wt.update_ref_cas(
        target_ref,
        to,
        Some(from),
        "gitgo-merge: train (fast-forward)",
    )? {
        return Ok(TargetMove::Moved {
            to: to.clone(),
            dry_run: false,
        });
    }
    let now = repo.ref_target(target_ref)?;
    if now.as_ref() == Some(from) {
        // Not moved, yet not updated (a lock file left behind): the files
        // go back to what the ref says.
        let back = files_back(wt, from, to, as_user);
        return park(
            repo,
            target,
            to,
            format!("{}{back}", stuck_ref(repo, target_ref)),
        );
    }
    // Moved meanwhile: by a commit there, which then holds these files, or
    // by something else, which leaves them as they are for a person.
    let same_files = match &now {
        Some(n) => repo.tree_of(n)? == repo.tree_of(to)?,
        None => false,
    };
    if same_files {
        return Ok(TargetMove::Raced { now });
    }
    park(
        repo,
        target,
        to,
        format!(
            "{target} moved to {} while its checkout at {place} was fast-forwarded to {}; the files there are {}'s: see `git status` there",
            now.as_ref().map_or("nothing (deleted)", Oid::short),
            to.short(),
            to.short()
        ),
    )
}

/// Puts the checkout `wt`'s index and files back from `to` to `from`, only
/// if nothing there changed since (`read-tree -m -u` refuses otherwise).
/// What happened, as a clause for the report.
fn files_back(wt: &Repo, from: &Oid, to: &Oid, as_user: &Opts<'_>) -> String {
    match wt.run_with(
        &[
            "read-tree",
            "-m",
            "-u",
            "--end-of-options",
            to.as_str(),
            from.as_str(),
        ],
        as_user,
    ) {
        Ok(o) if o.success() => "; its files are put back".to_owned(),
        Ok(o) => format!(
            "; its files are left at {} ({}): `git reset --keep {}` there puts them back",
            to.short(),
            clip(o.stderr.trim(), 150),
            from.short()
        ),
        Err(e) => format!(
            "; its files are left at {} ({}): `git reset --keep {}` there puts them back",
            to.short(),
            clip(&e.to_string(), 150),
            from.short()
        ),
    }
}

/// Parks the move when sparse checkout is on in `wt` and its patterns
/// leave out a path the move touches, or no longer match what is checked
/// out (`read-tree -m -u` applies them to every file, and removes clean
/// files they leave out), or when that cannot be told. `None` when sparse
/// checkout is off, or every path agrees.
#[allow(
    clippy::too_many_arguments,
    reason = "the checkout, both commits and the report"
)]
fn outside_sparse(
    repo: &Repo,
    wt_repo: &Repo,
    target: &str,
    from: &Oid,
    to: &Oid,
    wt: &Path,
    as_user: &Opts<'_>,
) -> Result<Option<TargetMove>, Error> {
    let why = match sparse_mismatch(repo, wt_repo, from, to, as_user) {
        Checked::Checked(None) => return Ok(None),
        Checked::Checked(Some(path)) => format!(
            "{target} is checked out at {} with sparse checkout on, and its patterns do not match `{}`, which the fast-forward would change or remove; run `git sparse-checkout reapply` there, or fast-forward it yourself",
            wt.display(),
            crate::one_line(&path)
        ),
        Checked::NotChecked(e) => format!(
            "{target} is checked out at {} and whether sparse checkout leaves files out could not be told: {e}",
            wt.display()
        ),
    };
    park(repo, target, to, why).map(Some)
}

/// The first path in `wt` whose place in the sparse-checkout patterns
/// differs from the checkout: a path the move touches that they leave out,
/// or a file whose skip-worktree bit says otherwise than they do.
/// `Checked(None)` when sparse checkout is off or all agree.
fn sparse_mismatch(
    repo: &Repo,
    wt: &Repo,
    from: &Oid,
    to: &Oid,
    as_user: &Opts<'_>,
) -> Checked<Option<String>> {
    let not = |what: &str, e: String| Checked::not_checked(format!("{what}: {}", clip(&e, 200)));
    let on = match wt.run_with(&["config", "--bool", "core.sparseCheckout"], as_user) {
        Ok(o) if o.code == Some(1) => false,
        Ok(o) if o.success() => o.text() == "true",
        Ok(o) => return not("git config core.sparseCheckout", o.stderr),
        Err(e) => return not("git config core.sparseCheckout", e.to_string()),
    };
    if !on {
        return Checked::Checked(None);
    }
    let changes = match repo.diff_tree(from, to) {
        Ok(c) => c,
        Err(e) => return not("git diff-tree", e.to_string()),
    };
    let entries = match wt.ok_with(&["ls-files", "-t", "-z"], as_user) {
        Ok(o) => o,
        Err(e) => return not("git ls-files", e.to_string()),
    };
    // Tag `S`: skip-worktree, left out of the checkout.
    let mut skipped: HashMap<String, bool> = HashMap::new();
    for rec in entries.split(|b| *b == 0).filter(|r| r.len() > 2) {
        let path = String::from_utf8_lossy(&rec[2..]).into_owned();
        skipped.insert(path, rec[0] == b'S');
    }
    let touched: Vec<String> = changes
        .iter()
        .flat_map(|c| [c.old_path.clone(), c.new_path.clone()])
        .flatten()
        .collect();
    let mut list = Vec::new();
    for p in skipped.keys().chain(&touched) {
        list.extend_from_slice(p.as_bytes());
        list.push(0);
    }
    let inside = match wt.ok_with(
        &["sparse-checkout", "check-rules", "-z"],
        &Opts {
            stdin: Some(&list),
            ..as_user.clone()
        },
    ) {
        Ok(o) => o,
        Err(e) => return not("git sparse-checkout check-rules", e.to_string()),
    };
    let inside: HashSet<String> = inside
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    if let Some(p) = touched.iter().find(|p| !inside.contains(*p)) {
        return Checked::Checked(Some(p.clone()));
    }
    let mut stale: Vec<&String> = skipped
        .iter()
        .filter(|(p, skip)| **skip == inside.contains(*p))
        .map(|(p, _)| p)
        .collect();
    stale.sort();
    Checked::Checked(stale.first().map(|p| (*p).clone()))
}

/// Parks the move when git config in `wt` makes the status or the
/// fast-forward run a program the train does not trust, or when that cannot
/// be read. `None` when it sets none. A filter's program runs on the merge's
/// files, and the branch's own `.gitattributes` picks the filter.
fn filter_not_run_reason(
    repo: &Repo,
    wt_repo: &Repo,
    target: &str,
    wt: &Path,
    as_user: &Opts<'_>,
) -> Result<Option<String>, Error> {
    let out = wt_repo.run_with(
        &[
            "config",
            "-z",
            "--show-scope",
            "--show-origin",
            "--get-regexp",
            r"^(filter\.|lfs\.|credential\.|core\.(askpass|sshcommand|attributesfile)$)",
        ],
        as_user,
    )?;
    let places = [
        wt_repo.git_dir().to_path_buf(),
        wt_repo.common_dir().to_path_buf(),
        wt.to_path_buf(),
    ];
    let problem = match out.code {
        // None set.
        Some(1) => return Ok(None),
        Some(0) => match filter_config_problem(&out.stdout, &test_filter(repo), wt, &places) {
            None => return Ok(None),
            Some(p) => p,
        },
        _ => format!(
            "could not read which filters it sets: {}",
            clip(out.stderr.trim(), 200)
        ),
    };
    Ok(Some(format!(
        "{target} is checked out at {} and git config there: {problem}; the train does not run it, so fast-forward it there yourself",
        wt.display()
    )))
}

fn filter_not_run(
    repo: &Repo,
    wt_repo: &Repo,
    target: &str,
    to: &Oid,
    wt: &Path,
    as_user: &Opts<'_>,
) -> Result<Option<TargetMove>, Error> {
    match filter_not_run_reason(repo, wt_repo, target, wt, as_user)? {
        None => Ok(None),
        Some(why) => park(repo, target, to, why).map(Some),
    }
}

/// The LFS filter exactly as `git lfs install` writes it: the one filter the
/// train runs, and only from the user's own (global) or the system config.
const LFS_FILTER: &[(&str, &str)] = &[
    ("filter.lfs.clean", "git-lfs clean -- %f"),
    ("filter.lfs.smudge", "git-lfs smudge -- %f"),
    ("filter.lfs.process", "git-lfs filter-process"),
    ("filter.lfs.required", "true"),
];

/// Names, in the common git directory, a filter from the repository's
/// config that a debug build runs anyway. Tests need a slow filter to race a
/// checkout; release builds never read it.
pub const FILTER_TEST_HOOK: &str = "gitgo-merge-test-filter";

#[cfg(debug_assertions)]
fn test_filter(repo: &Repo) -> String {
    std::fs::read_to_string(repo.common_dir().join(FILTER_TEST_HOOK))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(not(debug_assertions))]
fn test_filter(_: &Repo) -> String {
    String::new()
}

/// What in `git config -z --show-scope --show-origin --get-regexp
/// '^(filter|lfs)\.'` output (scope, origin, `key\nvalue`, each NUL-ended)
/// makes a checkout run a program the train does not trust, or `None`: a
/// filter set by the repository (its local or worktree config, or a file
/// inside its git directory or checkout, see [`crate::git::users_own`]) or
/// on the command line; LFS set anywhere but the user's own config, or set
/// to anything but what `git lfs install` writes; or a program git-lfs (or
/// git, for credentials) runs, set by the repository. Other filters from
/// the user's own config run, as in any checkout of theirs: that includes
/// a system config git reports as scope `unknown` (Xcode's git on macOS
/// names `credential.helper = osxkeychain` there). `allowed` names a filter
/// let through (tests only); `dir` resolves a relative origin; `places` are
/// the repository's git directories and checkout.
fn filter_config_problem(
    out: &[u8],
    allowed: &str,
    dir: &Path,
    places: &[PathBuf],
) -> Option<String> {
    let text = String::from_utf8_lossy(out);
    let fields: Vec<&str> = text
        .strip_suffix('\0')
        .unwrap_or(&text)
        .split('\0')
        .collect();
    let mut lfs_required = None;
    for rec in fields.chunks(3) {
        let [scope, origin, entry] = rec else {
            return Some("its filter settings could not be read".into());
        };
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        let users_own = crate::git::users_own(scope, origin, dir, places);
        if let Some((name, var)) = key.strip_prefix("filter.").and_then(|r| r.rsplit_once('.')) {
            if name == "lfs" {
                if !users_own {
                    return Some(format!("sets filter `lfs` in its {scope} config"));
                }
                if !LFS_FILTER.contains(&(key, value)) {
                    return Some(format!(
                        "sets filter `lfs` {var} to `{}`, not what `git lfs install` writes",
                        clip(value, 80)
                    ));
                }
                lfs_required = lfs_required.or(Some(false));
                if var == "required" {
                    lfs_required = Some(true);
                }
            } else if !users_own
                && matches!(var, "clean" | "smudge" | "process")
                && !value.trim().is_empty()
                && (allowed.is_empty() || name != allowed)
            {
                return Some(format!("sets filter `{name}` in its {scope} config"));
            }
        } else if !users_own
            && (key.starts_with("lfs.customtransfer.")
                || key.starts_with("lfs.extension.")
                || key == "lfs.standalonetransferagent")
        {
            return Some(format!(
                "sets `{key}`, a program git-lfs runs, in its {scope} config"
            ));
        } else if !users_own
            && ((key.starts_with("credential.")
                && (key.ends_with(".helper") || key.ends_with(".askpass")))
                || matches!(
                    key,
                    "core.askpass" | "core.sshcommand" | "core.attributesfile"
                ))
        {
            return Some(format!(
                "sets `{key}`, a program or attribute file git runs, in its {scope} config"
            ));
        }
    }
    (lfs_required == Some(false)).then(|| "sets filter `lfs` without `required = true`".to_owned())
}

/// Parks the move when the merge would overwrite a local file in `wt`, or
/// when that cannot be told. `None` when nothing is in the way.
fn local_file_in_the_way(
    repo: &Repo,
    target: &str,
    from: &Oid,
    to: &Oid,
    wt: &Path,
) -> Result<Option<TargetMove>, Error> {
    // Git overwrites ignored files to check out new tracked ones, and
    // snapshots leave ignored files out: a local settings file the merge
    // adds a tracked copy of would be gone for good.
    let why = match in_the_way(repo, from, to, wt) {
        Ok(None) => return Ok(None),
        Ok(Some(in_way)) => format!(
            "the merge adds {in_way}, which is a local file in {}; move it aside first",
            wt.display()
        ),
        Err(e) => format!(
            "could not tell what the merge would overwrite in {}: {}",
            wt.display(),
            clip(&e.to_string(), 200)
        ),
    };
    park(repo, target, to, why).map(Some)
}

/// How the move ends when the target is no longer what `wt` has checked out
/// at `from`: someone moved the target (raced), or the checkout switched to
/// something else (parked). `None` while it still is.
fn off_target(
    repo: &Repo,
    wt_repo: &Repo,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    wt: &Path,
) -> Result<Option<TargetMove>, Error> {
    let now = repo.ref_target(target_ref)?;
    if now.as_ref() != Some(from) {
        return Ok(Some(TargetMove::Raced { now }));
    }
    if let Some(why) = busy(repo, target) {
        return Ok(Some(park(repo, target, to, why)?));
    }
    let head = head_ref(wt_repo);
    if head.as_deref() == Some(target_ref) {
        return Ok(None);
    }
    Ok(Some(park(
        repo,
        target,
        to,
        format!(
            "the checkout at {} switched from {target} to {} during the run; nothing moved",
            wt.display(),
            shown_head(head.as_deref())
        ),
    )?))
}

/// The branch HEAD names in `wt`, or `None` when it is detached (or git
/// cannot say).
fn head_ref(wt: &Repo) -> Option<String> {
    let out = wt.run(&["symbolic-ref", "-q", "HEAD"]).ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.success() && !name.is_empty()).then_some(name)
}

/// A HEAD as a person reads it: `feat/x`, or a detached HEAD.
fn shown_head(head: Option<&str>) -> String {
    head.map_or_else(
        || "a detached HEAD".to_owned(),
        |r| r.strip_prefix("refs/heads/").unwrap_or(r).to_owned(),
    )
}

/// Puts back a clean checkout of `from` that a failed fast-forward to `to`
/// (a smudge filter, a full disk) changed part way. Only what the merge
/// itself wrote is touched: a file whose content is `to`'s version of it
/// (hashed as git stores it) is removed if the merge adds it and checked
/// out from `from` if the merge changes it; a file the merge deletes or
/// renames away is checked out again if it is gone. A file that is neither
/// (edited meanwhile, or the merge refused before writing anything) is left
/// as it is. Whether every file is back.
fn undo_partial_checkout(
    repo: &Repo,
    wt: &Repo,
    from: &Oid,
    to: &Oid,
    created: &HashSet<String>,
    as_user: &Opts<'_>,
) -> bool {
    let Ok(changes) = repo.diff_tree(from, to) else {
        return false;
    };
    let on_disk = |p: &str| std::fs::symlink_metadata(wt.dir().join(p)).ok();
    // A name `hash-object --stdin-paths` reads as another (a leading quote
    // is C quoting, a trailing CR is dropped), one printed lossily, or one
    // under a symlinked folder (it leads out of the checkout): never hashed,
    // removed or checked out, and said.
    let plain = |p: &str| {
        !p.contains(['\n', '\r', '\u{fffd}'])
            && !p.starts_with('"')
            && Path::new(p)
                .ancestors()
                .skip(1)
                .filter(|a| !a.as_os_str().is_empty())
                .all(|a| match std::fs::symlink_metadata(wt.dir().join(a)) {
                    Ok(m) => m.is_dir(),
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                })
    };
    // The new versions on disk as regular files, hashed with the user's
    // filters so a checked-out file compares equal to its blob.
    let written: Vec<&str> = changes
        .iter()
        .filter(|c| c.status != 'D' && c.new_mode.starts_with("100"))
        .filter_map(|c| c.new_path.as_deref())
        .filter(|p| plain(p) && on_disk(p).is_some_and(|m| m.file_type().is_file()))
        .collect();
    let Some(hashes) = hash_on_disk(wt, &written, as_user) else {
        return false;
    };
    let is_new = |p: &str, oid: &Oid| hashes.get(p).is_some_and(|h| h == oid.as_str());
    // Neither version (edited meanwhile, a symlink, a file the merge's own
    // attributes would hash differently): left alone, and said.
    let mut ok = true;
    let mut restore = Vec::new();
    for c in &changes {
        let (old, new) = (c.old_path.as_deref(), c.new_path.as_deref());
        if old.into_iter().chain(new).any(|p| !plain(p)) {
            ok = false;
            continue;
        }
        match (c.status, old, new) {
            ('A', _, Some(p)) => {
                if is_new(p, &c.new_oid) {
                    ok &= remove_with_empty_dirs(wt.dir(), p, created);
                } else {
                    ok &= on_disk(p).is_none();
                }
            }
            ('R', Some(o), Some(p)) => {
                // `Foo` renamed to `foo` is one file on a case-blind disk.
                if o.eq_ignore_ascii_case(p) {
                    ok = false;
                    continue;
                }
                if is_new(p, &c.new_oid) {
                    ok &= remove_with_empty_dirs(wt.dir(), p, created);
                }
                if on_disk(o).is_none() {
                    restore.push(o.to_owned());
                }
            }
            ('D', Some(o), _) => {
                if on_disk(o).is_none() {
                    restore.push(o.to_owned());
                }
            }
            (_, _, Some(p)) => {
                if is_new(p, &c.new_oid) || (c.new_mode.starts_with("100") && on_disk(p).is_none())
                {
                    restore.push(p.to_owned());
                } else if !is_new(p, &c.old_oid) {
                    ok = false;
                }
            }
            _ => {}
        }
    }
    if !restore.is_empty() {
        let list = restore.join("\0");
        // Each path names that one file: read as a pattern, `app/[id]/x`
        // would also check out `app/i/x` and `app/d/x` over what is there.
        let mut env = as_user.env.clone();
        env.push(("GIT_LITERAL_PATHSPECS", "1".into()));
        ok &= wt
            .ok_with(
                &[
                    "checkout",
                    from.as_str(),
                    "--pathspec-from-file=-",
                    "--pathspec-file-nul",
                ],
                &Opts {
                    stdin: Some(list.as_bytes()),
                    env,
                    ..as_user.clone()
                },
            )
            .is_ok();
    }
    ok
}

/// Each of `paths` in `wt` hashed as git would store it, with the user's
/// filters. `None` if git could not hash them.
fn hash_on_disk<'a>(
    wt: &Repo,
    paths: &[&'a str],
    as_user: &Opts<'_>,
) -> Option<HashMap<&'a str, String>> {
    let mut hashes = HashMap::new();
    if paths.is_empty() {
        return Some(hashes);
    }
    let list = paths.join("\n") + "\n";
    let out = wt
        .ok_with(
            &["hash-object", "--stdin-paths"],
            &Opts {
                stdin: Some(list.as_bytes()),
                ..as_user.clone()
            },
        )
        .ok()?;
    let out = String::from_utf8_lossy(&out);
    hashes.extend(paths.iter().copied().zip(out.lines().map(str::to_owned)));
    Some(hashes)
}

/// Removes `rel` under `root` and the folders left empty above it, if
/// `created` (what was not there before the merge) holds them: a file or
/// folder that was there before is someone's.
fn remove_with_empty_dirs(root: &Path, rel: &str, created: &HashSet<String>) -> bool {
    if !created.contains(rel) || std::fs::remove_file(root.join(rel)).is_err() {
        return false;
    }
    let mut dir = Path::new(rel).parent();
    while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
        if !created.contains(d.to_string_lossy().as_ref())
            || std::fs::remove_dir(root.join(d)).is_err()
        {
            break;
        }
        dir = d.parent();
    }
    true
}

/// The paths the move from `from` to `to` adds that are not on disk in `wt`
/// now, with the folders above them that are not there either: what a
/// fast-forward creates there.
fn not_on_disk(repo: &Repo, from: &Oid, to: &Oid, wt: &Path) -> Result<HashSet<String>, Error> {
    let mut absent = HashSet::new();
    for c in repo.diff_tree(from, to)? {
        let Some(p) = c.new_path.as_deref().filter(|_| c.status != 'D') else {
            continue;
        };
        for a in Path::new(p)
            .ancestors()
            .filter(|a| !a.as_os_str().is_empty())
        {
            if wt.join(a).symlink_metadata().is_err() {
                absent.insert(a.to_string_lossy().into_owned());
            }
        }
    }
    Ok(absent)
}

/// Why `refname` could not be updated though nobody moved it: usually a
/// `.lock` file a crashed git command left behind.
pub(crate) fn stuck_ref(repo: &Repo, refname: &str) -> Error {
    let lock = repo.common_dir().join(format!("{refname}.lock"));
    Error::Conflict(if lock.exists() {
        format!(
            "cannot update {refname}: {} exists. A git command is running, or one crashed and left it; if none is running, delete that file and run again",
            lock.display()
        )
    } else {
        format!(
            "cannot update {refname} although nobody moved it; run again, and check that .git is writable"
        )
    })
}

/// The first path the move from `from` to `to` adds that is already on
/// disk in `wt` (or under a file there that would have to become a
/// directory), with how many more there are.
pub fn in_the_way(repo: &Repo, from: &Oid, to: &Oid, wt: &Path) -> Result<Option<String>, Error> {
    // Byte for byte: a name that is not UTF-8, read lossily, names no file
    // and would never be found in the way.
    let names = |filter: &str| -> Result<Vec<PathBuf>, Error> {
        Ok(repo
            .ok(&[
                "diff-tree",
                "-r",
                "-z",
                "--name-only",
                "--no-renames",
                filter,
                from.as_str(),
                to.as_str(),
            ])?
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(path_from_bytes)
            .collect())
    };
    // On disk because `from` tracks it and the move takes it away (a file
    // becoming a directory, a case-only rename on a case-insensitive disk):
    // git replaces its own files, and the checkout is clean. A setting
    // that cannot be read is an error: guessed, a file could be missed.
    let out = repo.run_with(&["config", "--bool", "core.ignorecase"], &Opts::default())?;
    let fold = match out.code {
        Some(0) => String::from_utf8_lossy(&out.stdout).trim() == "true",
        // Not set.
        Some(1) => false,
        _ => {
            return Err(Error::Git(format!(
                "git config core.ignorecase failed: {}",
                clip(out.stderr.trim(), 200)
            )));
        }
    };
    let key = |p: &Path| {
        if fold {
            p.to_string_lossy().to_lowercase().into_bytes()
        } else {
            p.as_os_str().as_encoded_bytes().to_vec()
        }
    };
    let leaving: HashSet<Vec<u8>> = names("--diff-filter=DT")?.iter().map(|p| key(p)).collect();
    let local = |p: &Path, want_file: bool| {
        !leaving.contains(&key(p))
            && wt
                .join(p)
                .symlink_metadata()
                .is_ok_and(|m| !want_file || !m.is_dir())
    };
    let mut hits = Vec::new();
    for path in names("--diff-filter=A")? {
        let on_disk = local(&path, false)
            || path
                .ancestors()
                .skip(1)
                .filter(|a| !a.as_os_str().is_empty())
                .any(|a| local(a, true));
        if on_disk {
            hits.push(path.to_string_lossy().into_owned());
        }
    }
    Ok(match hits.split_first() {
        None => None,
        Some((first, [])) => Some(format!("`{first}`")),
        Some((first, rest)) => Some(format!("`{first}` (and {} more)", rest.len())),
    })
}

/// One `git worktree list --porcelain` record.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    /// `HEAD` commit OID reported by `git worktree list --porcelain`, if not unborn.
    pub head: Option<Oid>,
    pub branch: Option<String>,
    /// True when `git worktree list --porcelain` reported `detached`.
    pub detached: bool,
    pub bare: bool,
    /// Registered, but its directory is gone (`prunable`).
    pub prunable: bool,
    /// Why it is locked, when it is (`""` for no reason given).
    pub locked: Option<String>,
}

/// The lock reason that marks the train's own check worktrees.
pub(crate) const CHECK_LOCK: &str = "gitgo-merge check worktree";

impl WorktreeEntry {
    /// One of the train's check worktrees, not someone's work.
    pub(crate) fn is_check(&self) -> bool {
        self.locked.as_deref() == Some(CHECK_LOCK)
    }
}

/// Every registered worktree.
pub fn worktrees(repo: &Repo) -> Result<Vec<WorktreeEntry>, Error> {
    Ok(parse_worktrees(&repo.ok(&[
        "worktree",
        "list",
        "--porcelain",
        "-z",
    ])?))
}

/// A path as git printed it, byte for byte: a name that is not UTF-8 still
/// names its folder (read lossily, it names none, and a target checked out
/// there would look checked out nowhere).
fn path_from_bytes(b: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        PathBuf::from(std::ffi::OsStr::from_bytes(b))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(b).into_owned())
    }
}

/// `git worktree list --porcelain -z` output, one entry per worktree.
fn parse_worktrees(out: &[u8]) -> Vec<WorktreeEntry> {
    let mut v = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;
    for field in out.split(|b| *b == 0) {
        let f = String::from_utf8_lossy(field);
        if f.is_empty() {
            v.extend(cur.take());
        } else if let Some(p) = field.strip_prefix(b"worktree ") {
            v.extend(cur.take());
            cur = Some(WorktreeEntry {
                path: path_from_bytes(p),
                ..WorktreeEntry::default()
            });
        } else if let Some(e) = cur.as_mut() {
            if f == "bare" {
                e.bare = true;
            } else if f == "detached" {
                e.detached = true;
            } else if let Some(h) = f.strip_prefix("HEAD ") {
                let trimmed = h.trim();
                if !trimmed.bytes().all(|b| b == b'0')
                    && let Ok(oid) = Oid::parse(trimmed)
                {
                    e.head = Some(oid);
                }
            } else if f == "prunable" || f.starts_with("prunable ") {
                e.prunable = true;
            } else if f == "locked" {
                e.locked = Some(String::new());
            } else if let Some(why) = f.strip_prefix("locked ") {
                e.locked = Some(why.to_owned());
            } else if let Some(r) = f.strip_prefix("branch ") {
                e.branch = Some(r.to_owned());
            }
        }
    }
    v.extend(cur);
    v
}

/// Every worktree that has `refname` checked out. A locked worktree whose
/// directory is missing (an unmounted volume) still counts: its files come
/// back with it. An unlocked missing one is only waiting to be pruned.
pub fn holders(repo: &Repo, refname: &str) -> Result<Vec<WorktreeEntry>, Error> {
    Ok(worktrees(repo)?
        .into_iter()
        .filter(|w| {
            // A path that could not be read as it is (lossy, off Unix) may
            // name a checkout all the same: it counts.
            !w.bare
                && w.branch.as_deref() == Some(refname)
                && (w.path.exists()
                    || w.locked.is_some()
                    || w.path.to_string_lossy().contains('\u{fffd}'))
        })
        .collect())
}

/// The worktree that has `refname` checked out and on disk, if any.
pub fn checked_out(repo: &Repo, refname: &str) -> Result<Option<PathBuf>, Error> {
    Ok(holders(repo, refname)?
        .into_iter()
        .find(|w| w.path.exists())
        .map(|w| w.path))
}

/// Why `branch` must not be touched now: a worktree is in the middle of a
/// rebase or bisect of it. Git keeps such a branch detached until it is done,
/// so `worktree list` does not show it as checked out.
pub fn busy(repo: &Repo, branch: &str) -> Option<String> {
    let common = repo.common_dir();
    // A file that is there but cannot be read may say it is: not free.
    let unknown = |p: &Path, e: &std::io::Error| {
        Some(format!(
            "cannot read {} ({e}), so whether {branch} is being rebased or bisected is not known",
            p.display()
        ))
    };
    let mut dirs = vec![common.to_path_buf()];
    let list = common.join("worktrees");
    match std::fs::read_dir(&list) {
        Ok(rd) => {
            for e in rd {
                match e {
                    Ok(e) => dirs.push(e.path()),
                    Err(e) => return unknown(&list, &e),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return unknown(&list, &e),
    }
    let refname = format!("refs/heads/{branch}");
    let read = |p: &Path| match std::fs::read_to_string(p) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    };
    for d in dirs {
        let place = worktree_of(common, &d);
        for f in ["rebase-merge/head-name", "rebase-apply/head-name"] {
            let p = d.join(f);
            match read(&p) {
                Ok(Some(s)) if s == refname => {
                    return Some(format!("{branch} is being rebased in {}", place.display()));
                }
                Ok(_) => {}
                Err(e) => return unknown(&p, &e),
            }
        }
        let p = d.join("BISECT_START");
        match read(&p) {
            Ok(Some(s)) if s == branch || s == refname => {
                return Some(format!("{branch} is being bisected in {}", place.display()));
            }
            Ok(_) => {}
            Err(e) => return unknown(&p, &e),
        }
    }
    None
}

/// The working tree a per-worktree git dir belongs to.
fn worktree_of(common: &Path, git_dir: &Path) -> PathBuf {
    if git_dir == common {
        return common
            .parent()
            .map_or_else(|| common.to_path_buf(), Path::to_path_buf);
    }
    std::fs::read_to_string(git_dir.join("gitdir"))
        .ok()
        .and_then(|s| Path::new(s.trim()).parent().map(Path::to_path_buf))
        .unwrap_or_else(|| git_dir.to_path_buf())
}

fn record_holds(repo: &Repo, results: &[BranchResult], target: &Oid) -> Result<(), Error> {
    let held: Vec<(&str, &Oid, &str)> = results
        .iter()
        .filter_map(|r| match &r.outcome {
            Outcome::Held { reason } => Some((r.branch.as_str(), &r.tip, reason.as_str())),
            _ => None,
        })
        .collect();
    if held.is_empty() {
        return Ok(());
    }
    let at = now();
    Holds::update(repo, |h| {
        for (branch, tip, reason) in &held {
            // A hold set by a person stays as it is.
            if h.branches.get(*branch).is_some_and(|x| x.manual) {
                continue;
            }
            h.branches.insert(
                (*branch).to_owned(),
                Hold {
                    reason: (*reason).to_owned(),
                    manual: false,
                    tip: Some((*tip).clone()),
                    target: Some(target.clone()),
                    at,
                },
            );
        }
    })
}

/// Automatic holds of branches now in the target are spent (`merged`: this
/// run's merges landed too).
/// A branch whose tip the target now contains (through a resolution, say)
/// has landed too, whatever this run did with it.
fn clear_holds(
    repo: &Repo,
    results: &[BranchResult],
    merged: bool,
    target_now: &Oid,
) -> Result<(), Error> {
    let held = Holds::load(repo)?;
    let mut contained = std::collections::BTreeSet::new();
    for r in results {
        if held.branches.get(&r.branch).is_some_and(|x| !x.manual)
            && !matches!(r.outcome, Outcome::AlreadyMerged | Outcome::Merged { .. })
            && repo.is_ancestor(&r.tip, target_now)?
        {
            contained.insert(r.branch.clone());
        }
        // When `resolve/<tip8>/<orig>` lands via `--only` (or auto-pickup),
        // `<orig>` itself is not in `results`, so also clear its automatic hold
        // once its held tip is in the target.
        if merged
            && matches!(r.outcome, Outcome::Merged { .. })
            && let Some(orig) = crate::resolve::resolution_of(&r.branch)
            && let Some(h) = held.branches.get(orig)
            && !h.manual
            && let Some(held_tip) = &h.tip
            && repo.is_ancestor(held_tip, target_now)?
        {
            contained.insert(orig.to_owned());
        }
    }
    Holds::update(repo, |h| {
        for r in results {
            let landed = matches!(r.outcome, Outcome::AlreadyMerged)
                || merged && matches!(r.outcome, Outcome::Merged { .. })
                || contained.contains(&r.branch);
            if landed && h.branches.get(&r.branch).is_some_and(|x| !x.manual) {
                h.branches.remove(&r.branch);
            }
            if landed {
                h.accepted_drops.remove(&r.branch);
                h.accepted_at.remove(&r.branch);
            }
        }
        for branch in &contained {
            if h.branches.get(branch).is_some_and(|x| !x.manual) {
                h.branches.remove(branch);
            }
            h.accepted_drops.remove(branch);
            h.accepted_at.remove(branch);
        }
    })
}

/// Where checks run by default: `$XDG_CACHE_HOME` or `~/.cache`, then
/// `gitgo-merge/check/<repository>`. Kept between runs so build caches in
/// ignored directories survive; outside the repository so nothing in the
/// user's checkout (`.cargo/config.toml`, `node_modules`, a workspace
/// `package.json`) is found by tools that search parent directories.
pub fn default_check_dir(repo: &Repo) -> PathBuf {
    let cache = cache_home(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
        .unwrap_or_else(std::env::temp_dir);
    let common = repo
        .common_dir()
        .canonicalize()
        .unwrap_or_else(|_| repo.common_dir().to_path_buf());
    cache
        .join("gitgo-merge")
        .join("check")
        .join(slug(&common.to_string_lossy()))
}

/// The user's cache folder: `$XDG_CACHE_HOME`, or `$HOME/.cache`. `None`
/// with neither set (absolute): the train then refuses a default check
/// directory, since the shared temporary folder lets another user plant a
/// check clone with a forged marker.
fn cache_home(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    xdg.map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            home.map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cache"))
        })
}

/// Output kept from a check: the end is what says why it failed.
const CHECK_OUTPUT: usize = 1 << 20;

/// Command runs of one train, by kind.
#[derive(Debug, Default)]
struct Runs {
    build: usize,
    analysis: usize,
}

impl Runs {
    const fn total(&self) -> usize {
        self.build + self.analysis
    }

    const fn build_checks(&self, opts: &TrainOptions) -> usize {
        if opts.check_is_build { self.build } else { 0 }
    }
}

/// What the gate found for one tree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Gate {
    Pass,
    /// A command failed; `build` tells the user's check from the analysis.
    Fail {
        build: bool,
        output: String,
    },
    /// The analysis could not compare an API impact; the reason, one line.
    NotChecked(String),
}

impl Gate {
    const fn passes(&self, allow_unchecked_api: bool) -> bool {
        match self {
            Self::Pass => true,
            Self::NotChecked(_) => allow_unchecked_api,
            Self::Fail { .. } => false,
        }
    }

    fn not_checked(&self) -> Option<&str> {
        match self {
            Self::NotChecked(reason) => Some(reason),
            _ => None,
        }
    }

    fn output(&self) -> String {
        match self {
            Self::Fail { output, .. } => output.clone(),
            Self::NotChecked(reason) => reason.clone(),
            Self::Pass => String::new(),
        }
    }
}

/// The reason a command could not check the API impact: prefers a dedicated
/// `API impact not checked:` summary line (stripping that prefix so callers
/// that prepend [`API_NOT_CHECKED`] do not double-prefix), falling back to the
/// last non-empty line without the `(exit code N)` line [`run_check_status`]
/// adds.
fn reason_line(output: &str) -> String {
    if let Some(note) = output
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("API impact not checked:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return clip(note, 200);
    }
    output
        .lines()
        .map(str::trim)
        .rev()
        .find(|l| {
            !l.is_empty()
                && !l.starts_with("(exit code")
                && !l.starts_with("(killed")
                && !l.starts_with("(timed out")
        })
        .map_or_else(|| "no reason given".to_owned(), |l| clip(l, 200))
}

/// Runs the analysis (exit 3 means not checked) and then the build, on the
/// tree at `commit`. A build is not run when the analysis failed, or could
/// not check and nothing lets that through.
fn run_gate(
    repo: &Repo,
    commit: &Oid,
    opts: &TrainOptions,
    dir: &Path,
    runs: &mut Runs,
) -> Result<Gate, Error> {
    let mut not_checked = None;
    if let Some(analysis) = opts.analysis.as_deref() {
        runs.analysis += 1;
        let (code, output) = run_check_status(repo, commit, analysis, opts.check_timeout, dir)?;
        match code {
            Some(0) => {}
            Some(3) => not_checked = Some(reason_line(&output)),
            _ => {
                return Ok(Gate::Fail {
                    build: false,
                    output,
                });
            }
        }
    }
    if let Some(reason) = not_checked.clone()
        && !opts.allow_unchecked_api
    {
        return Ok(Gate::NotChecked(reason));
    }
    if let Some(check) = opts.check.as_deref() {
        runs.build += 1;
        let (code, output) = run_check_status(repo, commit, check, opts.check_timeout, dir)?;
        if code != Some(0) {
            return Ok(Gate::Fail {
                build: true,
                output,
            });
        }
    }
    Ok(not_checked.map_or(Gate::Pass, Gate::NotChecked))
}

/// [`run_gate`] for a tree, memoized by `(tree_oid, merged_branch_tips)`.
fn gate_cached(
    repo: &Repo,
    commit: &Oid,
    merged_tips: Vec<Oid>,
    opts: &TrainOptions,
    dir: &Path,
    memo: &mut HashMap<(Oid, Vec<Oid>), Gate>,
    runs: &mut Runs,
) -> Result<Gate, Error> {
    let tree = repo.tree_of(commit).unwrap_or_else(|_| commit.clone());
    let key = (tree, merged_tips);
    if let Some(cached) = memo.get(&key) {
        return Ok(cached.clone());
    }
    let gate = run_gate(repo, commit, opts, dir, runs)?;
    memo.insert(key, gate.clone());
    Ok(gate)
}

/// Runs `check` (with `sh -c`) in a worktree at `commit` in `dir`. Standard
/// output and error share one pipe, so neither can fill up and stall the
/// check. The check runs in its own process group; when it ends or times
/// out the whole group is killed, so nothing it started keeps running in the
/// worktree while the next commit is checked out.
pub fn run_check(
    repo: &Repo,
    commit: &Oid,
    check: &str,
    timeout: Duration,
    dir: &Path,
) -> Result<(bool, String), Error> {
    let (code, output) = run_check_status(repo, commit, check, timeout, dir)?;
    Ok((code == Some(0), output))
}

/// [`run_check`] with the exit code: `None` when it was killed by a signal
/// or timed out. A failure's output ends with the code it exited with.
pub fn run_check_status(
    repo: &Repo,
    commit: &Oid,
    check: &str,
    timeout: Duration,
    dir: &Path,
) -> Result<(Option<i32>, String), Error> {
    prepare_worktree(repo, dir, commit)?;
    let (reader, writer) = std::io::pipe()?;
    // By its absolute path, and with PATH's empty and relative entries
    // left out: they resolve against the current directory, which may hold
    // a branch's own `sh` or `sleep`.
    let mut cmd = Command::new("/bin/sh");
    match std::env::var_os("PATH")
        .as_deref()
        .and_then(crate::git::absolute_path_var)
    {
        Some(p) => cmd.env("PATH", p),
        None => cmd.env_remove("PATH"),
    };
    // The check runs in its own process group, so Ctrl-C, SIGTERM or
    // kill -9 of the train would leave it running, reading the next run's
    // checkout. A watcher in that group kills the group once the train is
    // gone; `exec` keeps the check the group's leader and its exit status
    // ours. `--` and a name for `$0`: a check that starts with `-` is still
    // the command, never read as options to `sh`.
    let watched = format!(
        "( while kill -0 {} 2>/dev/null; do sleep 1; done; kill -KILL 0 ) </dev/null & exec sh -c -- \"$1\" gitgo-check",
        std::process::id()
    );
    cmd.arg("-c")
        .arg(watched)
        .arg("gitgo-merge-check")
        .arg(check)
        .current_dir(dir)
        .env("GITGO_MERGE_COMMIT", commit.as_str())
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer);
    // Keep Cargo build artifacts in a sibling directory next to the isolated
    // check worktree (under the persistent check cache, never inside `repo.dir()`)
    // so Rust checks reuse incremental builds without mutating or poisoning
    // the user's checkout.
    if std::env::var_os("CARGO_TARGET_DIR").is_none()
        && dir.join("Cargo.toml").is_file()
        && let Some(parent) = dir.parent()
    {
        cmd.env("CARGO_TARGET_DIR", parent.join("cargo-target"));
    }
    // Run from a git hook, the train inherits `GIT_DIR`, `GIT_INDEX_FILE`
    // and the like: a check's own git commands would act on the user's
    // repository instead of the check worktree.
    for key in crate::git::REPO_ENV {
        cmd.env_remove(key);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    // Our copies of the write end close here; only the check's stay open.
    drop(cmd);
    let buf = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    {
        let buf = Arc::clone(&buf);
        std::thread::spawn(move || {
            use std::io::Read as _;
            let mut reader = reader;
            let mut chunk = vec![0u8; 64 << 10];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut b = buf.lock().unwrap_or_else(PoisonError::into_inner);
                        b.extend_from_slice(&chunk[..n]);
                        if b.len() > CHECK_OUTPUT {
                            let cut = b.len() - CHECK_OUTPUT / 2;
                            b.drain(..cut);
                        }
                    }
                }
            }
            let _ = done_tx.send(());
        });
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    kill_group(child.id());
    if status.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    // A process that left the group may still hold the pipe: stop waiting.
    let _ = done_rx.recv_timeout(Duration::from_secs(5));
    let output =
        String::from_utf8_lossy(&buf.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    Ok(match status {
        Some(s) if s.success() => (Some(0), output),
        // A check that fails without a word still says how it failed.
        Some(s) => match s.code() {
            Some(c) => (Some(c), format!("{output}\n(exit code {c})")),
            None => (None, format!("{output}\n(killed by a signal)")),
        },
        None => (
            None,
            format!("{output}\n(timed out after {}s)", timeout.as_secs()),
        ),
    })
}

/// Kills process group `pgid` (the check and everything it started), if
/// it still has members. Its leader may be reaped by now, but no new
/// process gets that id while the group lives (the watcher stays in it
/// until this kills it): a group still there is ours, one gone is left.
fn kill_group(pgid: u32) {
    let Some(kill) = crate::git::kill_program() else {
        return;
    };
    let group = format!("-{pgid}");
    let alive = Command::new(kill)
        .args(["-0", "--", &group])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if alive {
        crate::git::signal("-KILL", &group);
    }
}

/// A private clone at `dir` checked out at `commit`, tracked files reset
/// and untracked ones removed (ignored ones, such as build output, kept).
/// It reads the repository's objects where they are (alternates) and holds
/// a copy of its branches and tags, refreshed each run, so a check sees
/// what it would in the repository; whatever the check writes (commits,
/// tags, branches, config, hooks) stays in the clone. Checked out with the
/// user's config, so filters and LFS give the files a build sees in a
/// normal checkout.
fn prepare_worktree(repo: &Repo, dir: &Path, commit: &Oid) -> Result<(), Error> {
    let as_user = Opts {
        user_config: true,
        timeout: Some(Duration::from_secs(1800)),
        ..Opts::default()
    };
    let path = dir.to_string_lossy().into_owned();
    let common = std::path::absolute(repo.common_dir())?;
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Error::Invalid(format!(
            "{} is a symlink; refusing to use it as a check directory",
            dir.display()
        )));
    }
    // Only a clone this crate made for this repository (its marker names
    // the repository) is ever reset, cleaned or removed: a check directory
    // pointed at someone's checkout must not wipe it. Never follow a symlink
    // on `dir/.git` or the marker file itself.
    let git = dir.join(".git");
    let marker = git.join(CHECK_MARKER);
    let read_marker = || -> Option<String> {
        if !std::fs::symlink_metadata(&git).is_ok_and(|m| m.file_type().is_dir()) {
            return None;
        }
        if !std::fs::symlink_metadata(&marker).is_ok_and(|m| m.file_type().is_file()) {
            return None;
        }
        std::fs::read_to_string(&marker).ok()
    };
    // A worktree record locked with the check reason names this directory:
    // the lock is a file in the repository anyone can write, so it proves
    // nothing. Removed only when the marker proves the directory ours, and
    // only once git removed the record.
    let made_for = read_marker();
    let ours = made_for
        .as_deref()
        .and_then(|m| m.lines().next())
        .is_some_and(|m| same_path(Path::new(m), &common));
    if ours
        && worktrees(repo)?
            .into_iter()
            .any(|w| w.is_check() && same_path(&w.path, dir))
        && repo
            .run(&["worktree", "remove", "--force", "--force", "--", &path])
            .is_ok_and(|o| o.success())
        && dir.exists()
    {
        std::fs::remove_dir_all(dir)?;
    }
    // The marker: the repository's path, then `ready` once the clone is
    // finished. A clone cut short (a crash, a full disk) is made again.
    let made_for = read_marker();
    let first = made_for.as_deref().and_then(|m| m.lines().next());
    let ours = first.is_some_and(|m| same_path(Path::new(m), &common));
    let ready = made_for
        .as_deref()
        .is_some_and(|m| m.lines().any(|l| l == "ready"));
    let wt = repo.check_clone(dir);
    if ours && !ready {
        std::fs::remove_dir_all(dir)?;
    } else if ours && !finds_own_git(&wt, dir) {
        // A `.git` broken part way: git would look further up and find a
        // repository around it, which a reset and a clean must never touch.
        std::fs::remove_dir_all(dir)?;
    } else if ours {
        // Rebuilding the check clone's git config, worktree config, and alternates
        // on every reuse prevents a previously checked branch from leaving poisoned
        // filters, hooks, or attributes in `dir/.git/config` for later checkouts.
        let reused = reset_check_clone_config(repo, &wt, &common, &git)
            .and_then(|()| copy_repo_files(&common, &git))
            .and_then(|()| mirror_refs(repo, &wt))
            .and_then(|()| {
                wt.ok_with(
                    &[
                        "checkout",
                        "--detach",
                        "--force",
                        "--quiet",
                        commit.as_str(),
                        "--",
                    ],
                    &as_user,
                )
            })
            .and_then(|_| wt.ok_with(&["clean", "-ffdq"], &as_user));
        if reused.is_ok() {
            return Ok(());
        }
        // Broken: make it again.
        std::fs::remove_dir_all(dir)?;
    } else if first.is_some_and(|m| !Path::new(m).exists()) {
        // A check clone of a repository that is gone (deleted, or cloned
        // again at the same path): our marker says so.
        std::fs::remove_dir_all(dir)?;
    } else if dir.join(".git").symlink_metadata().is_ok() {
        // A linked worktree whose repository moved, or whose record was
        // pruned while its volume was away, looks just like an old check
        // worktree: it may hold someone's uncommitted work.
        return Err(Error::Invalid(format!(
            "{} holds a git checkout that is not a gitgo-merge check of this repository, so it is never removed; choose another check directory, or delete it yourself if nothing there is needed",
            dir.display()
        )));
    } else if dir.exists() && std::fs::read_dir(dir)?.next().is_some() {
        return Err(Error::Invalid(format!(
            "{} is not empty and is not a gitgo-merge check of this repository; choose another check directory",
            dir.display()
        )));
    }
    init_check_clone(repo, &wt, dir, &common, &marker, commit, &as_user)
}

/// Initializes a fresh check clone at `dir`, records its marker, wires up
/// alternates/refs/config, checks out `commit`, and marks it ready.
fn init_check_clone(
    repo: &Repo,
    wt: &Repo,
    dir: &Path,
    common: &Path,
    marker: &Path,
    commit: &Oid,
    as_user: &Opts<'_>,
) -> Result<(), Error> {
    std::fs::create_dir_all(dir)?;
    let format = if repo.hex_len() == 64 {
        "sha256"
    } else {
        "sha1"
    };
    wt.ok(&["init", "--quiet", &format!("--object-format={format}")])?;
    let git = dir.join(".git");
    if !finds_own_git(wt, dir) {
        return Err(Error::Invalid(format!(
            "cannot make a check clone at {}: git there finds another repository",
            dir.display()
        )));
    }
    ensure_real_git_dirs(&git)?;
    write_replacing(marker, format!("{}\n", common.display()))?;
    write_replacing(
        &git.join("objects/info/alternates"),
        format!("{}\n", common.join("objects").display()),
    )?;
    copy_repo_files(common, &git)?;
    copy_checkout_config(repo, wt, common)?;
    mirror_refs(repo, wt)?;
    wt.ok_with(
        &[
            "checkout",
            "--detach",
            "--force",
            "--quiet",
            commit.as_str(),
            "--",
        ],
        as_user,
    )?;
    write_replacing(marker, format!("{}\nready\n", common.display()))?;
    Ok(())
}

/// Whether `dir/.git` is a real directory (not a symlink or gitfile) and git
/// run in `dir` without a pinned `GIT_DIR` discovers that `.git` rather than a
/// repository around it.
fn finds_own_git(wt: &Repo, dir: &Path) -> bool {
    let git = dir.join(".git");
    if !std::fs::symlink_metadata(&git).is_ok_and(|m| m.file_type().is_dir()) {
        return false;
    }
    let Ok(out) = wt.discovering().ok(&["rev-parse", "--absolute-git-dir"]) else {
        return false;
    };
    let found = PathBuf::from(String::from_utf8_lossy(&out).trim());
    match (found.canonicalize(), git.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Verify check-clone `.git` directories are real directories and that NO
/// symlinks exist anywhere under `.git/` (e.g. `.git/refs`, `.git/hooks`,
/// `.git/logs`, `HEAD`, `packed-refs`) planted by a branch check script before
/// reusing the clone.
fn ensure_real_git_dirs(git: &Path) -> Result<(), Error> {
    for rel in [
        "",
        "objects",
        "objects/info",
        "info",
        "refs",
        "logs",
        "hooks",
    ] {
        let p = if rel.is_empty() {
            git.to_path_buf()
        } else {
            git.join(rel)
        };
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "refusing to reuse check clone with non-directory {}",
                    p.display()
                ))
                .into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut stack = vec![git.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            seen += 1;
            if seen > 100_000 {
                return Err(std::io::Error::other("check clone .git entry cap exceeded").into());
            }
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                return Err(std::io::Error::other(format!(
                    "refusing to reuse check clone containing symlink {}",
                    entry.path().display()
                ))
                .into());
            }
            if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Write `bytes` to `path` after removing any pre-existing symlink or file so
/// check-clone reuse never follows a symlink outside the check directory.
/// Uses `create_new(true)` (`O_CREAT | O_EXCL`) so a racing symlink cannot be
/// followed either.
fn write_replacing(path: &Path, bytes: impl AsRef<[u8]>) -> Result<(), Error> {
    use std::io::Write as _;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_dir() {
            return Err(std::io::Error::other(format!(
                "refusing to overwrite directory {}",
                path.display()
            ))
            .into());
        }
        std::fs::remove_file(path)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes.as_ref())?;
    Ok(())
}

/// The repository's files that decide which commits have parents
/// (`shallow`: a fetch may have deepened it since) and how files check out,
/// as they are now: copied, or removed when the repository has none.
fn copy_repo_files(common: &Path, git: &Path) -> Result<(), Error> {
    ensure_real_git_dirs(git)?;
    for f in ["shallow", "info/attributes", "info/exclude"] {
        match std::fs::read(common.join(f)) {
            Ok(bytes) => {
                if let Some(parent) = git.join(f).parent() {
                    std::fs::create_dir_all(parent)?;
                }
                write_replacing(&git.join(f), bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = std::fs::remove_file(git.join(f))
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Reset the check clone's `.git/config`, remove any `.git/config.worktree`,
/// restore `objects/info/alternates`, and re-copy safe checkout settings from
/// the source repository so a branch's check script can never persist poisoned
/// git config across train rounds.
fn reset_check_clone_config(
    repo: &Repo,
    wt: &Repo,
    common: &Path,
    git: &Path,
) -> Result<(), Error> {
    ensure_real_git_dirs(git)?;
    let format = if repo.hex_len() == 64 {
        "sha256"
    } else {
        "sha1"
    };
    let base_cfg = if format == "sha256" {
        "[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[extensions]\n\tobjectformat = sha256\n"
    } else {
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
    };
    if let Err(e) = std::fs::remove_file(git.join("config.worktree"))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    // Remove any hooks planted by a previous branch check script so they cannot
    // persist across train rounds when `run_check` executes user commands.
    let hooks_dir = git.join("hooks");
    if hooks_dir.symlink_metadata().is_ok() {
        std::fs::remove_dir_all(&hooks_dir)?;
    }
    std::fs::create_dir(&hooks_dir)?;
    write_replacing(&git.join("config"), base_cfg)?;
    if let Some(parent) = git.join("objects/info/alternates").parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_replacing(
        &git.join("objects/info/alternates"),
        format!("{}\n", common.join("objects").display()),
    )?;
    copy_checkout_config(repo, wt, common)
}

/// Names, in a check clone's git directory, the repository it was made for.
const CHECK_MARKER: &str = "gitgo-merge-check";

/// The repository's local config that changes what a checkout writes
/// (LFS settings, line endings, file-system quirks) and who commits, copied
/// into the check clone. LFS reads the repository's own object store.
fn copy_checkout_config(repo: &Repo, wt: &Repo, common: &Path) -> Result<(), Error> {
    const KEEP: &[&str] = &[
        // No `filter.` or `credential.`: the repository's own filters and
        // credential helpers never run (see [`filter_config_problem`]); LFS
        // and credentials from the user's global config reach the clone, which
        // runs with the user's config.
        "lfs.",
        "core.autocrlf",
        "core.eol",
        "core.safecrlf",
        "core.symlinks",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.longpaths",
        "core.checkroundtripencoding",
        "user.name",
        "user.email",
        "extensions.partialclone",
    ];
    // A partial clone fetches missing objects from its promisor remote;
    // the check clone needs that remote to read them.
    let promisor = |key: &str| {
        key.strip_prefix("remote.").is_some_and(|rest| {
            [".url", ".promisor", ".partialclonefilter"]
                .iter()
                .any(|s| rest.ends_with(s))
        })
    };
    // A config that cannot be read would leave line endings and LFS
    // settings out: the check would build files no checkout has.
    let out = repo.ok(&["config", "--local", "--list", "-z"])?;
    // Appended to the clone's config file as it is: one git call per
    // entry was seconds on a loaded machine.
    let mut text = String::new();
    let mut lfs_storage = false;
    let mut extensions = false;
    for entry in String::from_utf8_lossy(&out).split('\0') {
        let Some((key, value)) = entry.split_once('\n') else {
            continue;
        };
        // Programs git-lfs runs, named in the repository's config: never.
        let runs = key.starts_with("lfs.customtransfer.")
            || key.starts_with("lfs.extension.")
            || key == "lfs.standalonetransferagent";
        if !runs && (KEEP.iter().any(|k| key.starts_with(k)) || promisor(key)) {
            lfs_storage |= key == "lfs.storage";
            extensions |= key.starts_with("extensions.");
            // A remote at a relative path is relative to the repository,
            // not to the clone.
            let value = if key.ends_with(".url") && is_relative_path(value) {
                repo.dir().join(value).to_string_lossy().into_owned()
            } else {
                value.to_owned()
            };
            text.push_str(&config_entry(key, &value));
        }
    }
    if extensions {
        // Extensions are read only from format version 1 on.
        text.push_str(&config_entry("core.repositoryformatversion", "1"));
    }
    let lfs = common.join("lfs");
    if !lfs_storage && lfs.is_dir() {
        text.push_str(&config_entry("lfs.storage", &lfs.to_string_lossy()));
    }
    if !text.is_empty() {
        use std::io::Write as _;
        let cfg = wt.dir().join(".git/config");
        if !std::fs::symlink_metadata(&cfg).is_ok_and(|m| m.file_type().is_file()) {
            return Err(std::io::Error::other(format!(
                "refusing to append to non-regular {}",
                cfg.display()
            ))
            .into());
        }
        std::fs::OpenOptions::new()
            .append(true)
            .open(&cfg)?
            .write_all(text.as_bytes())?;
    }
    Ok(())
}

/// Whether a remote URL is a relative local path (`../upstream.git`), not
/// a URL (`https://…`), an scp-like address (`host:path`) or an absolute
/// path.
fn is_relative_path(url: &str) -> bool {
    !url.is_empty()
        && !Path::new(url).is_absolute()
        && !url.contains("://")
        && (url.starts_with('.') || !url.split('/').next().unwrap_or("").contains(':'))
}

/// `key = value` as a section of its own in git's config file syntax:
/// `filter.lfs.smudge` is `[filter "lfs"] smudge`.
fn config_entry(key: &str, value: &str) -> String {
    let quote = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\t', "\\t")
    };
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    let header = match rest.rsplit_once('.') {
        Some((sub, _)) => format!("[{section} \"{}\"]", quote(sub)),
        None => format!("[{section}]"),
    };
    let name = rest.rsplit('.').next().unwrap_or(rest);
    format!("{header}\n\t{name} = \"{}\"\n", quote(value))
}

/// Makes the check clone's refs the repository's (`refs/gitgo/` aside):
/// branches, tags and remote-tracking refs as they are now, and none of
/// what an earlier check made.
fn mirror_refs(repo: &Repo, wt: &Repo) -> Result<(), Error> {
    // Names and ids split by NUL, and given to `update-ref` the same way:
    // no name is ever read as quoted or split.
    let list = |r: &Repo| -> Result<std::collections::BTreeMap<String, String>, Error> {
        Ok(
            r.text(&["for-each-ref", "--format=%(objectname)%00%(refname)"])?
                .lines()
                .filter_map(|l| l.split_once('\0'))
                .filter(|(_, name)| {
                    !name.starts_with("refs/gitgo/") && !name.starts_with("refs/jj/")
                })
                .map(|(oid, name)| (name.to_owned(), oid.to_owned()))
                .collect(),
        )
    };
    let (want, have) = (list(repo)?, list(wt)?);
    // Deletions first, on their own: `a` going and `a/b` coming in one
    // transaction clash.
    let mut gone = String::new();
    for r in have.keys().filter(|r| !want.contains_key(*r)) {
        let _ = write!(gone, "delete {r}\0\0");
    }
    let mut set = String::new();
    let mut count = 0;
    for (r, oid) in want.iter().filter(|(r, oid)| have.get(*r) != Some(*oid)) {
        let _ = write!(set, "update {r}\0{oid}\0\0");
        count += 1;
    }
    // Thousands of loose ref files slow every later git call: packed.
    let many = count > 200;
    for cmds in [gone, set] {
        if !cmds.is_empty() {
            wt.ok_with(
                &["update-ref", "--stdin", "-z"],
                &Opts {
                    stdin: Some(cmds.as_bytes()),
                    ..Opts::default()
                },
            )?;
        }
    }
    if many {
        wt.ok(&["pack-refs", "--all"])?;
    }
    Ok(())
}

/// Whether `a` is `b` or inside it.
fn same_or_inside(a: &Path, b: &Path) -> bool {
    let (a, b) = (resolved(a), resolved(b));
    a.ancestors().any(|x| x == b)
}

/// `p` with its nearest existing ancestor resolved (`/var` is
/// `/private/var` on macOS) and the rest, which does not exist yet, read
/// as the file system will once it is made: `new/..` is where it started.
fn resolved(p: &Path) -> PathBuf {
    for anc in p.ancestors() {
        if let Ok(mut c) = anc.canonicalize() {
            for part in p.components().skip(anc.components().count()) {
                match part {
                    std::path::Component::ParentDir => {
                        c.pop();
                    }
                    std::path::Component::Normal(x) => c.push(x),
                    _ => {}
                }
            }
            return c;
        }
    }
    p.to_path_buf()
}

/// Whether two paths name the same place (either may not exist yet).
fn same_path(a: &Path, b: &Path) -> bool {
    fn canon(p: &Path) -> Option<PathBuf> {
        p.canonicalize().ok().or_else(|| {
            let parent = p.parent()?.canonicalize().ok()?;
            Some(parent.join(p.file_name()?))
        })
    }
    a == b || matches!((canon(a), canon(b)), (Some(x), Some(y)) if x == y)
}

fn last_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    clip(&lines[lines.len().saturating_sub(n)..].join(" | "), 600)
}

/// `s` without the `Checked by gitgo` verdict lines. A check command can run
/// several checks; a passing one's verdict would otherwise sit in a hold
/// reason next to the finding that failed.
fn without_badges(s: &str) -> String {
    s.lines()
        .filter(|l| !l.trim_start().starts_with("Checked by gitgo"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod without_badges_tests {
    use super::*;

    #[test]
    fn hold_reason_never_carries_a_pass_verdict_from_a_sibling_check() {
        // Real shape: a passing deps check's verdict, then the API check's block.
        let out = "note: No dependency file changes\nChecked by gitgo \u{2014} all checks passed\ngitgo check: repo\n  apis: stripe (1 blocking, 0 warning)\n  [block] line 10 (api:removed_operation): removed\nChecked by gitgo \u{2014} 1 blocking finding\n";
        let reason = last_lines(&without_badges(out), 8);
        assert!(!reason.contains("Checked by gitgo"), "{reason}");
        assert!(!reason.contains("all checks passed"), "{reason}");
        assert!(reason.contains("[block] line 10"), "{reason}");
        // Output with no verdict line is kept as it was.
        assert_eq!(without_badges("a\nb"), "a\nb");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs git in `dir` with no global config; panics on failure.
    fn git(dir: &Path, args: &[&str]) -> String {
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
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    // A fast-forward that stopped part way wrote `to`'s `app/[id]/page.tsx`;
    // `app/i/page.tsx` and `app/d/page.tsx` were edited meanwhile. Read as a
    // pattern, the path put back would match those two as well and check
    // them out over the edits.
    #[test]
    fn putting_files_back_reads_each_path_as_it_is() {
        let dir =
            std::env::temp_dir().join(format!("gitgo-merge-undo-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |p: &str, s: &str| {
            let p = dir.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        write("app/[id]/page.tsx", "id one\n");
        write("app/i/page.tsx", "i one\n");
        write("app/d/page.tsx", "d one\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "from"]);
        let from = Oid::parse(&git(&dir, &["rev-parse", "HEAD"])).unwrap();
        write("app/[id]/page.tsx", "id two\n");
        git(&dir, &["commit", "-q", "-am", "to"]);
        let to = Oid::parse(&git(&dir, &["rev-parse", "HEAD"])).unwrap();
        git(&dir, &["checkout", "-q", from.as_str()]);
        write("app/[id]/page.tsx", "id two\n");
        write("app/i/page.tsx", "i edited\n");
        write("app/d/page.tsx", "d edited\n");
        let repo = Repo::open(&dir).unwrap();
        let as_user = Opts {
            user_config: true,
            env: vec![("GIT_CONFIG_GLOBAL", "/dev/null".into())],
            ..Opts::default()
        };
        assert!(undo_partial_checkout(
            &repo,
            &repo,
            &from,
            &to,
            &HashSet::new(),
            &as_user
        ));
        let read = |p: &str| std::fs::read_to_string(dir.join(p)).unwrap();
        assert_eq!(read("app/[id]/page.tsx"), "id one\n");
        assert_eq!(read("app/i/page.tsx"), "i edited\n");
        assert_eq!(read("app/d/page.tsx"), "d edited\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A worktree at a path that is not UTF-8: read lossily, it names no
    // folder, and the target checked out there looked checked out nowhere.
    // Only `git lfs install`'s filter, from the user's or the system config,
    // passes; any other program a checkout would run is named.
    #[test]
    fn only_the_installed_lfs_filter_from_the_users_config_is_trusted() {
        let lfs = |scope: &str, required: &str| {
            format!(
                "{scope}\0filter.lfs.clean\ngit-lfs clean -- %f\0{scope}\0filter.lfs.smudge\ngit-lfs smudge -- %f\0{scope}\0filter.lfs.process\ngit-lfs filter-process\0{required}"
            )
        };
        let req = |scope: &str| format!("{scope}\0filter.lfs.required\ntrue\0");
        let places = [PathBuf::from("/r/.git"), PathBuf::from("/r")];
        // `scope NUL entry NUL` pairs as `scope NUL origin NUL entry NUL`:
        // the repository's scopes from its `.git/config`, the user's from
        // their home, the command line's from it.
        let with_origins = |s: &str| {
            let fields: Vec<&str> = s.strip_suffix('\0').unwrap_or(s).split('\0').collect();
            let mut out = String::new();
            for pair in fields.chunks(2) {
                let origin = match pair[0] {
                    "local" | "worktree" => "file:/r/.git/config",
                    "command" => "command line:",
                    _ => "file:/home/u/.gitconfig",
                };
                let _ = write!(out, "{}\0{origin}\0{}\0", pair[0], pair[1]);
            }
            out
        };
        let check_with = |s: &str, allowed: &str| {
            filter_config_problem(
                with_origins(s).as_bytes(),
                allowed,
                Path::new("/r"),
                &places,
            )
        };
        let check = |s: &str| check_with(s, "");
        assert_eq!(check(&lfs("global", &req("global"))), None);
        assert_eq!(check(&lfs("system", &req("system"))), None);
        assert_eq!(
            check("global\0lfs.url\nhttps://x\0local\0lfs.url\nhttps://y\0"),
            None
        );
        for (bad, says) in [
            (lfs("local", &req("local")), "in its local config"),
            (lfs("worktree", &req("global")), "in its worktree config"),
            (lfs("command", &req("global")), "in its command config"),
            (lfs("global", ""), "without `required = true`"),
            (lfs("global", &req("local")), "in its local config"),
            (
                "global\0filter.lfs.smudge\ntouch ran\0".to_owned(),
                "not what `git lfs install` writes",
            ),
            (
                "local\0filter.x.clean\ncat\0".to_owned(),
                "filter `x` in its local config",
            ),
            (
                "local\0lfs.extension.e.smudge\ntouch ran\0".to_owned(),
                "a program git-lfs runs",
            ),
            (
                "local\0credential.helper\n!touch ran\0".to_owned(),
                "a program or attribute file git runs",
            ),
            (
                "local\0core.attributesfile\n/tmp/attrs\0".to_owned(),
                "a program or attribute file git runs",
            ),
        ] {
            let got = check(&bad);
            assert!(
                got.as_deref().is_some_and(|g| g.contains(says)),
                "{bad:?}: {got:?}"
            );
        }
        // The user's own filters run; an empty program is no filter; the
        // test hook lets one name through.
        assert_eq!(check("global\0filter.x.clean\ncat\0"), None);
        assert_eq!(check("local\0filter.x.smudge\n\0"), None);
        assert_eq!(check_with("local\0filter.sw.smudge\nslow\0", "sw"), None);
        // Xcode's git reports its own system config as scope `unknown`: a
        // file outside the repository is the user's, so its credential
        // helper runs. The same key from a file inside the repository, in
        // any scope, is the repository's.
        let raw = |s: &str| filter_config_problem(s.as_bytes(), "", Path::new("/r"), &places);
        let xcode = "unknown\0file:/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig\0credential.helper\nosxkeychain\0";
        assert_eq!(raw(xcode), None);
        let planted = "unknown\0file:/r/.git/config\0credential.helper\nosxkeychain\0";
        assert!(
            raw(planted).is_some_and(|p| p.contains("credential.helper")),
            "{:?}",
            raw(planted)
        );
        let included = "global\0file:/r/.git/evil.inc\0filter.x.smudge\ntouch ran\0";
        assert!(raw(included).is_some(), "{:?}", raw(included));
    }

    #[test]
    fn worktree_paths_are_read_byte_for_byte() {
        use std::os::unix::ffi::OsStrExt as _;
        let out =
            b"worktree /r\0branch refs/heads/x\0\0worktree /w/a\xffb\0branch refs/heads/main\0\0";
        let w = parse_worktrees(out);
        assert_eq!(w.len(), 2);
        assert_eq!(w[1].path.as_os_str().as_bytes(), b"/w/a\xffb");
        assert_eq!(w[1].branch.as_deref(), Some("refs/heads/main"));
    }

    #[test]
    fn no_cache_home_means_no_default_check_dir() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        assert_eq!(cache_home(None, None), None);
        assert_eq!(cache_home(os("rel"), os("also-rel")), None);
        assert_eq!(cache_home(None, os("/h")), Some(PathBuf::from("/h/.cache")));
        assert_eq!(cache_home(os("/c"), os("/h")), Some(PathBuf::from("/c")));
    }

    // What the undo may remove: a file the merge adds, still as the merge
    // wrote it, and the folders the merge made for it. Not a name that
    // `hash-object --stdin-paths` reads as another (`x\r` hashed as `x`),
    // not a file reached through a symlinked folder, and not a folder that
    // was there before.
    #[test]
    fn putting_files_back_removes_only_what_the_merge_made() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-undo-made-{}-{}",
            std::process::id(),
            now()
        ));
        let outside = dir.with_extension("outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let write = |p: &str, s: &str| {
            let p = dir.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        write("base.txt", "base\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "from"]);
        let from = Oid::parse(&git(&dir, &["rev-parse", "HEAD"])).unwrap();
        write("x\r", "merged\n");
        write("d/f.txt", "f\n");
        write("new/dir/n.txt", "n\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "to"]);
        let to = Oid::parse(&git(&dir, &["rev-parse", "HEAD"])).unwrap();
        git(&dir, &["checkout", "-q", from.as_str()]);
        // Before the merge: an empty folder `new/` of the user's.
        std::fs::create_dir_all(dir.join("new")).unwrap();
        let repo = Repo::open(&dir).unwrap();
        let created = not_on_disk(&repo, &from, &to, &dir).unwrap();
        assert!(!created.contains("new"), "{created:?}");
        // Part way: the merge wrote `new/dir/n.txt`; meanwhile the user wrote
        // `x\r` and has `x` holding what the merge's `x\r` holds, and `d` is
        // a symlink to a folder outside holding what the merge's `d/f.txt`
        // holds.
        write("new/dir/n.txt", "n\n");
        write("x\r", "user\n");
        write("x", "merged\n");
        std::fs::write(outside.join("f.txt"), "f\n").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();
        let as_user = Opts {
            user_config: true,
            env: vec![("GIT_CONFIG_GLOBAL", "/dev/null".into())],
            ..Opts::default()
        };
        let ok = undo_partial_checkout(&repo, &repo, &from, &to, &created, &as_user);
        assert!(!ok, "odd names and a symlinked folder are left, and said");
        let read = |p: &Path| std::fs::read_to_string(p).unwrap();
        assert_eq!(read(&dir.join("x\r")), "user\n");
        assert_eq!(read(&outside.join("f.txt")), "f\n");
        assert!(!dir.join("new/dir").exists());
        assert!(dir.join("new").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn finds_own_git_rejects_symlinked_dot_git() {
        let base = std::env::temp_dir().join(format!(
            "gitgo-merge-finds-own-git-{}-{}",
            std::process::id(),
            now()
        ));
        let src = base.join("src");
        let victim = base.join("victim");
        let check = base.join("check");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::create_dir_all(&check).unwrap();
        git(&src, &["init", "-q", "-b", "main"]);
        git(&victim, &["init", "-q", "-b", "main"]);
        std::os::unix::fs::symlink(victim.join(".git"), check.join(".git")).unwrap();

        let repo = Repo::open(&src).unwrap();
        let wt = repo.check_clone(&check);
        assert!(
            !finds_own_git(&wt, &check),
            "finds_own_git must return false when check/.git is a symlink"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn static_guards_only_sets_build_verified_false_and_emits_not_built() {
        let base = std::env::temp_dir().join(format!(
            "gitgo-merge-build-verified-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let repo_dir = base.join("repo");
        let check_dir = base.join("check");
        std::fs::create_dir_all(&repo_dir).unwrap();
        git(&repo_dir, &["init", "-q", "-b", "main"]);
        std::fs::write(repo_dir.join("a.txt"), "a\n").unwrap();
        git(&repo_dir, &["add", "a.txt"]);
        git(&repo_dir, &["commit", "-q", "-m", "init"]);

        git(&repo_dir, &["checkout", "-q", "-b", "feat/guard-only"]);
        std::fs::write(repo_dir.join("b.txt"), "b\n").unwrap();
        git(&repo_dir, &["add", "b.txt"]);
        git(&repo_dir, &["commit", "-q", "-m", "add b"]);
        git(&repo_dir, &["checkout", "-q", "main"]);

        let repo = Repo::open(&repo_dir).unwrap();
        let policy = Policy::default();

        // Static-guards-only check: `build_verified` is false and `not_built` warns.
        let r_static = run(
            &repo,
            &policy,
            &TrainOptions {
                dry_run: true,
                check: Some("true".into()),
                check_is_build: false,
                check_dir: Some(check_dir.clone()),
                ..TrainOptions::default()
            },
        )
        .unwrap();
        assert_eq!(r_static.checks_run, 1);
        assert!(!r_static.build_verified);
        assert!(
            r_static.branches.iter().any(|b| {
                b.branch == "feat/guard-only" && b.problems.iter().any(|p| {
                    p.code == "not_built"
                        && p.detail
                            == "no build/test check command ran (only built-in gitgo guards ran)"
                })
            }),
            "{r_static:?}"
        );

        // Real build/test check: `build_verified` is true and no `not_built` warning.
        let r_build = run(
            &repo,
            &policy,
            &TrainOptions {
                dry_run: true,
                check: Some("true".into()),
                check_is_build: true,
                check_dir: Some(check_dir),
                ..TrainOptions::default()
            },
        )
        .unwrap();
        assert_eq!(r_build.checks_run, 1);
        assert!(r_build.build_verified);
        assert!(
            !r_build
                .branches
                .iter()
                .any(|b| b.problems.iter().any(|p| p.code == "not_built")),
            "{r_build:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn check_memo_does_not_alias_same_tree_candidate_with_target() {
        let base = std::env::temp_dir().join(format!(
            "gitgo-merge-memo-h3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let repo_dir = base.join("repo");
        let check_dir = base.join("check");
        std::fs::create_dir_all(&repo_dir).unwrap();
        git(&repo_dir, &["init", "-q", "-b", "main"]);
        std::fs::write(repo_dir.join("a.txt"), "a\n").unwrap();
        git(&repo_dir, &["add", "a.txt"]);
        git(&repo_dir, &["commit", "-q", "-m", "init"]);

        // An empty commit has the exact same tree OID as `main`.
        git(&repo_dir, &["checkout", "-q", "-b", "feat/empty-bad"]);
        git(
            &repo_dir,
            &["commit", "-q", "--allow-empty", "-m", "BAD_COMMIT"],
        );
        git(&repo_dir, &["checkout", "-q", "main"]);

        let repo = Repo::open(&repo_dir).unwrap();
        let policy = Policy::default();
        // Check fails only when HEAD commit subject is BAD_COMMIT (passes on `main`).
        let r = run(
            &repo,
            &policy,
            &TrainOptions {
                dry_run: true,
                check: Some("! git log -1 --format=%s | grep -q BAD_COMMIT".into()),
                check_dir: Some(check_dir),
                ..TrainOptions::default()
            },
        )
        .unwrap();
        assert!(
            !matches!(r.target_move, TargetMove::TargetFailsCheck { .. }),
            "same-tree candidate must not alias target in check_memo: {r:?}"
        );
        assert!(
            r.branches.iter().any(|b| {
                b.branch == "feat/empty-bad"
                    && matches!(b.outcome, Outcome::Held { ref reason } if reason.contains("fails once it is merged"))
            }),
            "expected feat/empty-bad to be held instead of blaming target: {r:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reason_line_prefers_api_not_checked_summary_without_double_prefix() {
        let bump_out = "\
API impact not checked: no description for stripe 23.2.0. Run `--list-specs` to see available specs.
stripe: 22.0.0 -> 23.2.0
(exit code 3)
";
        let note = super::reason_line(bump_out);
        assert_eq!(
            note,
            "no description for stripe 23.2.0. Run `--list-specs` to see available specs."
        );
        let full = format!("{}{note}", super::API_NOT_CHECKED);
        assert!(
            full.starts_with("API impact not checked: no description for stripe 23.2.0")
                && !full.contains("API impact not checked: API impact not checked:"),
            "{full}"
        );

        // Fallback when no `API impact not checked:` line is present: last meaningful line.
        let plain_out = "first line\nno API description for 23.2.0\n(exit code 3)\n";
        assert_eq!(
            super::reason_line(plain_out),
            "no API description for 23.2.0"
        );
    }
}
