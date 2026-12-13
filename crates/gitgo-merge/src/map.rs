//! The branch map: every branch against the target and against each other.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::git::{BranchRef, branch_ref};
use crate::holds::Holds;
use crate::map_worktrees::{
    CommittedSource, InspectedWorktree, compute_dirty_overlaps_with_hunks,
    detached_committed_label, enrich_attached_worktrees, inspect_worktrees, to_dirty_worktree,
    worker_count,
};
use crate::policy::{Policy, draft_subject};
use crate::tree::{ConflictFile, NoMerge, merge_tree};
use crate::{Error, Oid, Repo, RepoCapabilities, now};

/// Where a branch stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    /// Every commit is already in the target and no checked-out worktree has uncommitted changes.
    Merged,
    /// Zero commits ahead of the target, but its checked-out worktree has uncommitted
    /// changes (or could not be safely inspected).
    Uncommitted,
    /// Merges into the target with no conflict.
    Clean,
    /// Merging into the target conflicts.
    Conflicts,
    /// Shares no history with the target.
    Unrelated,
    /// The policy never merges it automatically.
    Excluded { reason: String },
}

/// Counts of uncommitted changes in a worktree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyCounts {
    pub staged: usize,
    pub modified: usize,
    pub untracked: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unmerged: usize,
}

impl DirtyCounts {
    /// True when every uncommitted counter is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.staged == 0 && self.modified == 0 && self.untracked == 0 && self.unmerged == 0
    }
}

/// Checked-out worktree summary attached to a [`BranchStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchWorktree {
    pub path: String,
    pub total_dirty_files: usize,
    pub counts: DirtyCounts,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dirty_files_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_state: Option<State>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchStatus {
    pub name: String,
    pub tip: Oid,
    pub committed_at: i64,
    pub subject: String,
    /// Commits the target lacks.
    pub ahead: usize,
    /// Target commits the branch lacks.
    pub behind: usize,
    #[serde(flatten)]
    pub state: State,
    // Default values are left out of the JSON: agents read it, and at 50
    // branches they were half of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictFile>,
    /// Files the branch changed since its fork point.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Age of the fork point in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_age_days: Option<i64>,
    /// Days since the target first got a commit the branch still lacks;
    /// absent when it lacks none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_days: Option<i64>,
    /// Behind the target for longer than the policy allows.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stale: bool,
    /// The tip is a `fixup!`/`squash!`/WIP commit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub draft: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    /// Checked-out worktree state for this branch, if checked out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<BranchWorktree>,
}

/// Two branches (or a detached worktree) that change the same files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlap {
    pub a: String,
    pub b: String,
    pub files: Vec<String>,
    /// Files whose merge of the two branches conflicts (`None`, left out of
    /// the JSON: not checked within the time budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicts: Option<Vec<String>>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if signature"
)]
fn is_false(b: &bool) -> bool {
    !*b
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if signature"
)]
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// First-class status for every non-bare, non-check registered worktree
/// (main and linked, attached and detached, clean and dirty, prunable or errored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "flat JSON wire fields for worktree metadata"
)]
pub struct WorktreeStatus {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<Oid>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub detached: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_current: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub counts: DirtyCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ahead: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<usize>,
    /// Commits reachable from a detached HEAD and unreachable from any local branch.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub orphaned_commits: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_state: Option<State>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictFile>,
    pub total_dirty_files: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirty_files: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dirty_files_truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub prunable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// Present if this worktree could not be safely inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A worktree with uncommitted edits, surfaced so parallel agents see
/// in-flight file edits before commits land.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyWorktree {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<Oid>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub detached: bool,
    #[serde(default, skip_serializing_if = "DirtyCounts::is_empty")]
    pub counts: DirtyCounts,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub total_dirty_files: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dirty_files_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ahead: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub orphaned_commits: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_state: Option<State>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// An uncommitted file in a dirty worktree that also appears in another dirty
/// worktree or in an open branch's changed files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyOverlap {
    pub file: String,
    /// Labels identifying each holder: `"worktree:<branch-or-path>"`,
    /// `"branch:<name>"`, or `"detached:<worktree>"`.
    pub holders: Vec<String>,
    /// `Some(true)` if two holders touch overlapping/adjacent line ranges or
    /// both add the file; `Some(false)` if hunks on the same base are disjoint;
    /// `None` if skipped (budget/size/binary/diverged base).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunk_overlap: Option<bool>,
}

/// Summary of repository worktree health used by `gitgo doctor` and safety checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeHealth {
    pub worktrees: Vec<WorktreeStatus>,
    pub dirty_worktrees: Vec<DirtyWorktree>,
    pub dirty_overlaps: Vec<DirtyOverlap>,
    pub uninspected_worktrees: usize,
    pub worktrees_truncated: bool,
    pub dirty_zero_ahead_branches: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchMap {
    pub target: String,
    pub target_tip: Oid,
    pub branches: Vec<BranchStatus>,
    pub overlaps: Vec<Overlap>,
    /// The time budget ran out; some pairs were not merged.
    pub partial: bool,
    /// A shallow clone: "unrelated" may only mean history was not fetched.
    pub shallow: bool,
    /// Worktrees with uncommitted changes (modified, staged, or untracked).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirty_worktrees: Vec<DirtyWorktree>,
    /// Uncommitted files that overlap another dirty worktree or an open branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirty_overlaps: Vec<DirtyOverlap>,
    /// Every non-bare, non-check registered worktree (clean and dirty, attached and detached).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worktrees: Vec<WorktreeStatus>,
    /// Number of worktrees that could not be safely inspected (errors, symlink, `config_check`, cap).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub uninspected_worktrees: usize,
    /// True when the worktree inspection cap or wall-clock budget was hit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub worktrees_truncated: bool,
    /// Non-standard repository capabilities (partial clone, shallow clone, or
    /// colocated Jujutsu). Omitted from JSON for standard full Git clones.
    #[serde(default, skip_serializing_if = "RepoCapabilities::is_standard")]
    pub capabilities: RepoCapabilities,
}

#[derive(Debug, Clone)]
pub struct MapOptions {
    /// Merge every pair of open branches that touch the same files.
    pub pairs: bool,
    /// Time for pairwise merges.
    pub budget: Duration,
    /// Only these branches (empty: all).
    pub only: Vec<String>,
    /// Run bounded per-file hunk diffs for dirty cross-worktree overlaps.
    pub compute_hunks: bool,
}

impl Default for MapOptions {
    fn default() -> Self {
        Self {
            pairs: true,
            budget: Duration::from_secs(30),
            only: Vec::new(),
            compute_hunks: true,
        }
    }
}

/// Builds the map.
#[allow(
    clippy::too_many_lines,
    reason = "builds branch statuses, hardened worktree statuses, pairwise overlaps, and dirty overlaps"
)]
pub fn build(repo: &Repo, policy: &Policy, opts: &MapOptions) -> Result<BranchMap, Error> {
    let target_ref = branch_ref(&policy.target)?;
    let target_tip = repo
        .ref_target(&target_ref)?
        .ok_or_else(|| Error::NotFound(format!("no branch `{}`", policy.target)))?;
    let holds = Holds::load(repo)?;
    let mut scan = inspect_worktrees(repo, Some(&target_tip), true)?;
    let wt_by_branch = index_branch_worktrees(&scan.items);
    let raw_branches: Vec<BranchRef> = repo
        .branches()?
        .into_iter()
        .filter(|b| {
            b.name != policy.target && (opts.only.is_empty() || opts.only.contains(&b.name))
        })
        .collect();
    let mut tip_oids: Vec<&Oid> = Vec::with_capacity(raw_branches.len() + 1);
    tip_oids.push(&target_tip);
    tip_oids.extend(raw_branches.iter().map(|b| &b.tip));
    let mut summaries = repo.commit_summaries(&tip_oids)?;
    // Pre-compute ahead/behind and merge bases in parallel so unique
    // merge-base committer times are fetched in a single batched `git log`
    // call instead of one per branch.
    let pre = parallel_ahead_behind(repo, &target_tip, &raw_branches)?;
    let mut missing_bases: Vec<Oid> = Vec::new();
    for (_, _, base) in &pre {
        if let Some(base_oid) = base
            && !summaries.contains_key(base_oid)
        {
            missing_bases.push(base_oid.clone());
        }
    }
    if !missing_bases.is_empty() {
        let refs: Vec<&Oid> = missing_bases.iter().collect();
        summaries.extend(repo.commit_summaries(&refs)?);
    }
    let mut branch_bases: HashMap<String, Oid> = HashMap::new();
    for (b, (_, _, base)) in raw_branches.iter().zip(&pre) {
        if let Some(base_oid) = base {
            branch_bases.insert(b.name.clone(), base_oid.clone());
        }
    }
    let mut branches = parallel_branch_statuses(
        repo,
        policy,
        &holds,
        &target_tip,
        &raw_branches,
        pre,
        &summaries,
        &wt_by_branch,
    )?;
    branches.sort_by(|a, b| {
        a.committed_at
            .cmp(&b.committed_at)
            .then(a.name.cmp(&b.name))
    });
    enrich_attached_worktrees(&mut scan.items, &policy.target, &branches);
    let (overlaps, partial) = if opts.pairs {
        overlaps(repo, &branches, &scan.items, opts.budget)?
    } else {
        (Vec::new(), false)
    };
    let committed = collect_committed_sources(repo, &branches, &branch_bases, &scan.items);
    let dirty_overlaps =
        compute_dirty_overlaps_with_hunks(repo, &scan.items, &committed, opts.compute_hunks);
    let dirty_worktrees: Vec<DirtyWorktree> = scan
        .items
        .iter()
        .filter(|w| w.status.total_dirty_files > 0)
        .map(|w| to_dirty_worktree(&w.status))
        .collect();
    let worktrees: Vec<WorktreeStatus> = scan.items.into_iter().map(|w| w.status).collect();
    let capabilities = repo.capabilities();
    Ok(BranchMap {
        target: policy.target.clone(),
        target_tip,
        branches,
        overlaps,
        partial,
        shallow: capabilities.shallow,
        dirty_worktrees,
        dirty_overlaps,
        worktrees,
        uninspected_worktrees: scan.uninspected_worktrees,
        worktrees_truncated: scan.worktrees_truncated,
        capabilities,
    })
}

/// Hardened multi-worktree health check that avoids pairwise branch merges and
/// commit-age scans while inspecting all worktrees, detached-HEAD orphaned
/// commits, dirty 0-ahead branches, and accurate overlaps (including bounded
/// hunk overlap checks).
pub fn worktree_health(repo: &Repo, policy: &Policy) -> Result<WorktreeHealth, Error> {
    worktree_health_inner(repo, policy, true, true)
}

/// Fast multi-worktree health summary for `gitgo doctor` and dashboard views:
/// skips detached `merge-tree` and per-file hunk diffs while preserving exact
/// worktree, detached-commit, dirty-zero-ahead, and dirty-overlap counts.
pub fn worktree_health_summary(repo: &Repo, policy: &Policy) -> Result<WorktreeHealth, Error> {
    worktree_health_inner(repo, policy, false, false)
}

#[allow(
    clippy::too_many_lines,
    reason = "parallel worktree and branch health inspection with deterministic overlap collection"
)]
fn worktree_health_inner(
    repo: &Repo,
    policy: &Policy,
    run_detached_merge_tree: bool,
    compute_hunks: bool,
) -> Result<WorktreeHealth, Error> {
    let target_tip = branch_ref(&policy.target)
        .ok()
        .and_then(|r| repo.ref_target(&r).ok().flatten());
    let mut scan = inspect_worktrees(repo, target_tip.as_ref(), run_detached_merge_tree)?;
    let mut open_branch_data: Vec<(String, Oid, Oid, Vec<String>)> = Vec::new();
    let mut dirty_zero_ahead_branches = 0usize;
    let mut zero_ahead_counted: BTreeSet<String> = BTreeSet::new();

    if let Some(ref target_tip) = target_tip {
        let wt_by_branch = index_branch_worktrees(&scan.items);
        let has_dirty_worktrees = scan.items.iter().any(|w| w.status.total_dirty_files > 0);
        let candidate_branches: Vec<BranchRef> = repo
            .branches()?
            .into_iter()
            .filter(|b| b.name != policy.target && policy.excluded(&b.name).is_none())
            .collect();

        let branch_results = parallel_health_branches(
            repo,
            target_tip,
            &candidate_branches,
            &wt_by_branch,
            has_dirty_worktrees,
        );

        let mut branch_ahead_behind: HashMap<String, (usize, usize)> = HashMap::new();
        for (b, res) in candidate_branches.into_iter().zip(branch_results) {
            let Some(res) = res else {
                continue;
            };
            if res.is_merged {
                if let Some(wt) = wt_by_branch.get(b.name.as_str()) {
                    if (wt.total_dirty_files > 0 || wt.error.is_some())
                        && zero_ahead_counted.insert(b.name.clone())
                    {
                        dirty_zero_ahead_branches += 1;
                    }
                    if let Some((ahead, behind)) = res.ahead_behind {
                        branch_ahead_behind.insert(b.name.clone(), (ahead, behind));
                    }
                }
                continue;
            }
            if let Some((ahead, behind)) = res.ahead_behind {
                branch_ahead_behind.insert(b.name.clone(), (ahead, behind));
            }
            if let Some((base, files)) = res.open_files
                && !files.is_empty()
            {
                open_branch_data.push((b.name, base, b.tip, files));
            }
        }
        for item in &mut scan.items {
            if let Some(ref branch_name) = item.status.branch {
                if branch_name == &policy.target {
                    item.status.ahead = Some(0);
                    item.status.behind = Some(0);
                } else if let Some(&(ahead, behind)) = branch_ahead_behind.get(branch_name) {
                    item.status.ahead = Some(ahead);
                    item.status.behind = Some(behind);
                }
            }
        }
    }

    let mut committed: Vec<CommittedSource<'_>> = open_branch_data
        .iter()
        .map(|(name, base, tip, files)| CommittedSource {
            label: format!("branch:{name}"),
            origin_branch: Some(crate::resolve::resolution_of(name).unwrap_or(name)),
            wt_index: None,
            base: Some(base),
            tip,
            files: files.as_slice(),
        })
        .collect();
    let mut used_detached: BTreeSet<String> = BTreeSet::new();
    for (idx, item) in scan.items.iter().enumerate() {
        if item.status.detached
            && item.status.ahead.is_some_and(|a| a > 0)
            && !item.detached_committed_files.is_empty()
            && let Some(ref head) = item.status.head
        {
            committed.push(CommittedSource {
                label: detached_committed_label(&item.status, repo.dir(), &mut used_detached),
                origin_branch: None,
                wt_index: Some(idx),
                base: item.detached_base.as_ref(),
                tip: head,
                files: item.detached_committed_files.as_slice(),
            });
        }
    }

    let dirty_overlaps =
        compute_dirty_overlaps_with_hunks(repo, &scan.items, &committed, compute_hunks);
    let dirty_worktrees: Vec<DirtyWorktree> = scan
        .items
        .iter()
        .filter(|w| w.status.total_dirty_files > 0)
        .map(|w| to_dirty_worktree(&w.status))
        .collect();
    let worktrees: Vec<WorktreeStatus> = scan.items.into_iter().map(|w| w.status).collect();

    Ok(WorktreeHealth {
        worktrees,
        dirty_worktrees,
        dirty_overlaps,
        uninspected_worktrees: scan.uninspected_worktrees,
        worktrees_truncated: scan.worktrees_truncated,
        dirty_zero_ahead_branches,
    })
}

struct HealthBranchResult {
    is_merged: bool,
    ahead_behind: Option<(usize, usize)>,
    open_files: Option<(Oid, Vec<String>)>,
}

fn inspect_health_branch(
    repo: &Repo,
    target_tip: &Oid,
    b: &BranchRef,
    has_worktree: bool,
    need_open_files: bool,
) -> Option<HealthBranchResult> {
    if b.tip == *target_tip {
        return Some(HealthBranchResult {
            is_merged: true,
            ahead_behind: has_worktree.then_some((0, 0)),
            open_files: None,
        });
    }
    // One `rev-list --left-right --count` + optional merge-base replaces
    // separate `is_ancestor`, `ahead_behind_base`, and `merge_bases` calls.
    // Degrade gracefully per-branch on partial clones / missing objects so a
    // single broken branch never aborts `gitgo doctor` or `worktree_health`.
    let (behind, ahead, base) = ahead_behind_base(repo, target_tip, &b.tip).ok()?;
    if ahead == 0 {
        return Some(HealthBranchResult {
            is_merged: true,
            ahead_behind: has_worktree.then_some((0, behind)),
            open_files: None,
        });
    }
    let open_files = if need_open_files {
        match base {
            Some(base_oid) => changed_files(repo, &base_oid, &b.tip)
                .ok()
                .map(|files| (base_oid, files)),
            None => None,
        }
    } else {
        None
    };
    Some(HealthBranchResult {
        is_merged: false,
        ahead_behind: has_worktree.then_some((ahead, behind)),
        open_files,
    })
}

fn parallel_health_branches(
    repo: &Repo,
    target_tip: &Oid,
    branches: &[BranchRef],
    wt_by_branch: &HashMap<&str, &WorktreeStatus>,
    need_open_files: bool,
) -> Vec<Option<HealthBranchResult>> {
    let workers = worker_count(branches.len());
    if workers <= 1 {
        return branches
            .iter()
            .map(|b| {
                inspect_health_branch(
                    repo,
                    target_tip,
                    b,
                    wt_by_branch.contains_key(b.name.as_str()),
                    need_open_files,
                )
            })
            .collect();
    }
    let next = AtomicUsize::new(0);
    let mut results: Vec<(usize, Option<HealthBranchResult>)> = Vec::with_capacity(branches.len());
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next = &next;
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= branches.len() {
                            break;
                        }
                        let b = &branches[idx];
                        let res = inspect_health_branch(
                            repo,
                            target_tip,
                            b,
                            wt_by_branch.contains_key(b.name.as_str()),
                            need_open_files,
                        );
                        local.push((idx, res));
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(part) => results.extend(part),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    results.sort_by_key(|(idx, _)| *idx);
    results.into_iter().map(|(_, r)| r).collect()
}

type AheadBehindPre = (usize, usize, Option<Oid>);

fn parallel_ahead_behind(
    repo: &Repo,
    target_tip: &Oid,
    branches: &[BranchRef],
) -> Result<Vec<AheadBehindPre>, Error> {
    let workers = worker_count(branches.len());
    if workers <= 1 {
        return branches
            .iter()
            .map(|b| ahead_behind_base(repo, target_tip, &b.tip))
            .collect();
    }
    let next = AtomicUsize::new(0);
    let mut results: Vec<(usize, Result<AheadBehindPre, Error>)> =
        Vec::with_capacity(branches.len());
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next = &next;
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= branches.len() {
                            break;
                        }
                        let res = ahead_behind_base(repo, target_tip, &branches[idx].tip);
                        local.push((idx, res));
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(part) => results.extend(part),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    results.sort_by_key(|(idx, _)| *idx);
    results.into_iter().map(|(_, r)| r).collect()
}

#[allow(
    clippy::too_many_arguments,
    reason = "parallel fan-out for status_with_pre across precomputed branch inputs"
)]
fn parallel_branch_statuses(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target_tip: &Oid,
    raw_branches: &[BranchRef],
    pre: Vec<(usize, usize, Option<Oid>)>,
    summaries: &HashMap<Oid, (i64, String)>,
    wt_by_branch: &HashMap<&str, &WorktreeStatus>,
) -> Result<Vec<BranchStatus>, Error> {
    let workers = worker_count(raw_branches.len());
    if workers <= 1 {
        return raw_branches
            .iter()
            .zip(pre)
            .map(|(b, p)| {
                let wt = wt_by_branch.get(b.name.as_str()).copied();
                status_with_pre(repo, policy, holds, target_tip, b, p, summaries, wt)
            })
            .collect();
    }
    let next = AtomicUsize::new(0);
    let mut results: Vec<(usize, Result<BranchStatus, Error>)> =
        Vec::with_capacity(raw_branches.len());
    std::thread::scope(|s| {
        let pre = &pre;
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next = &next;
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= raw_branches.len() {
                            break;
                        }
                        let b = &raw_branches[idx];
                        let p = pre[idx].clone();
                        let wt = wt_by_branch.get(b.name.as_str()).copied();
                        let res =
                            status_with_pre(repo, policy, holds, target_tip, b, p, summaries, wt);
                        local.push((idx, res));
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(part) => results.extend(part),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    results.sort_by_key(|(idx, _)| *idx);
    results.into_iter().map(|(_, r)| r).collect()
}

/// Lightweight dirty-worktree and dirty-overlap check (backward-compatible
/// wrapper over [`worktree_health`]).
pub fn dirty_status(
    repo: &Repo,
    policy: &Policy,
) -> Result<(Vec<DirtyWorktree>, Vec<DirtyOverlap>), Error> {
    let h = worktree_health(repo, policy)?;
    Ok((h.dirty_worktrees, h.dirty_overlaps))
}

/// Inspects worktrees once for `train::run` (no pairwise `merge_tree`).
pub(crate) fn inspect_worktrees_for_train(
    repo: &Repo,
    target_tip: &Oid,
) -> Result<Vec<WorktreeStatus>, Error> {
    let scan = inspect_worktrees(repo, Some(target_tip), false)?;
    Ok(scan.items.into_iter().map(|i| i.status).collect())
}

/// Returns a warning string if `branch` is checked out with uncommitted changes
/// or in an uninspectable worktree (used by `resolve::start`).
pub(crate) fn branch_worktree_dirty_warning(repo: &Repo, branch: &str) -> Option<String> {
    let scan = inspect_worktrees(repo, None, false).ok()?;
    for item in &scan.items {
        if item.status.branch.as_deref() != Some(branch) {
            continue;
        }
        if let Some(ref err) = item.status.error {
            return Some(format!(
                "`{branch}` is checked out in {} which could not be safely inspected ({err})",
                item.status.path
            ));
        }
        if item.status.total_dirty_files > 0 {
            let c = &item.status.counts;
            return Some(format!(
                "`{branch}` has {} uncommitted file(s) in {} ({} staged, {} modified, {} untracked); committing there will move `{branch}` and supersede this resolution",
                item.status.total_dirty_files, item.status.path, c.staged, c.modified, c.untracked
            ));
        }
    }
    None
}

fn index_branch_worktrees(items: &[InspectedWorktree]) -> HashMap<&str, &WorktreeStatus> {
    let mut map: HashMap<&str, &WorktreeStatus> = HashMap::new();
    for item in items {
        let Some(ref branch) = item.status.branch else {
            continue;
        };
        let replace = match map.get(branch.as_str()) {
            None => true,
            Some(prev) => {
                // Prefer showing an errored or dirty worktree if a branch is
                // checked out in more than one worktree via `--force`.
                (item.status.error.is_some() && prev.error.is_none())
                    || (item.status.total_dirty_files > prev.total_dirty_files
                        && prev.error.is_none())
            }
        };
        if replace {
            map.insert(branch.as_str(), &item.status);
        }
    }
    map
}

fn collect_committed_sources<'a>(
    repo: &Repo,
    branches: &'a [BranchStatus],
    branch_bases: &'a HashMap<String, Oid>,
    items: &'a [InspectedWorktree],
) -> Vec<CommittedSource<'a>> {
    let mut out: Vec<CommittedSource<'a>> = branches
        .iter()
        .filter(|b| matches!(b.state, State::Clean | State::Conflicts) && !b.files.is_empty())
        .map(|b| CommittedSource {
            label: format!("branch:{}", b.name),
            origin_branch: Some(crate::resolve::resolution_of(&b.name).unwrap_or(&b.name)),
            wt_index: None,
            base: branch_bases.get(&b.name),
            tip: &b.tip,
            files: b.files.as_slice(),
        })
        .collect();
    let mut used_detached: BTreeSet<String> = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        if item.status.detached
            && item.status.ahead.is_some_and(|a| a > 0)
            && !item.detached_committed_files.is_empty()
            && let Some(ref head) = item.status.head
        {
            out.push(CommittedSource {
                label: detached_committed_label(&item.status, repo.dir(), &mut used_detached),
                origin_branch: None,
                wt_index: Some(idx),
                base: item.detached_base.as_ref(),
                tip: head,
                files: item.detached_committed_files.as_slice(),
            });
        }
    }
    out
}

pub(crate) fn ahead_behind_base(
    repo: &Repo,
    target: &Oid,
    tip: &Oid,
) -> Result<(usize, usize, Option<Oid>), Error> {
    if target == tip {
        return Ok((0, 0, Some(tip.clone())));
    }
    let counts = repo.text(&[
        "rev-list",
        "--left-right",
        "--count",
        &format!("{target}...{tip}"),
    ])?;
    let mut it = counts.split_whitespace();
    let (Some(behind), Some(ahead)) = (
        it.next().and_then(|n| n.parse::<usize>().ok()),
        it.next().and_then(|n| n.parse::<usize>().ok()),
    ) else {
        return Err(Error::Git(format!(
            "unexpected `git rev-list --left-right --count` output: {}",
            counts.trim()
        )));
    };
    let base = if ahead == 0 {
        Some(tip.clone())
    } else if behind == 0 {
        Some(target.clone())
    } else {
        repo.merge_bases(target, tip)?.into_iter().next()
    };
    Ok((behind, ahead, base))
}

/// One branch against the target tip.
pub fn status(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target: &Oid,
    b: &BranchRef,
) -> Result<BranchStatus, Error> {
    let pre = ahead_behind_base(repo, target, &b.tip)?;
    let mut oids = vec![&b.tip];
    if let Some(ref base) = pre.2 {
        oids.push(base);
    }
    let summaries = repo.commit_summaries(&oids)?;
    status_with_pre(repo, policy, holds, target, b, pre, &summaries, None)
}

#[allow(
    clippy::too_many_arguments,
    reason = "pre-computed ahead/behind, summaries, and worktree state avoid redundant git spawns"
)]
fn status_with_pre(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target: &Oid,
    b: &BranchRef,
    (behind, ahead, base): (usize, usize, Option<Oid>),
    summaries: &HashMap<Oid, (i64, String)>,
    wt: Option<&WorktreeStatus>,
) -> Result<BranchStatus, Error> {
    let subject = match summaries.get(&b.tip) {
        Some((_, s)) => s.clone(),
        None => repo.commit_info(&b.tip)?.subject,
    };
    let fork_age_days = match &base {
        Some(base) => {
            let ct = match summaries.get(base) {
                Some((t, _)) => *t,
                None => repo.commit_info(base)?.committer_time,
            };
            Some((now() - ct).max(0) / 86_400)
        }
        None => None,
    };
    let wt_dirty_or_err = wt.is_some_and(|w| w.total_dirty_files > 0 || w.error.is_some());
    let (state, conflicts) = if let Some(reason) = policy.excluded(&b.name) {
        (State::Excluded { reason }, Vec::new())
    } else if ahead == 0 {
        if wt_dirty_or_err {
            (State::Uncommitted, Vec::new())
        } else {
            (State::Merged, Vec::new())
        }
    } else {
        match merge_tree(repo, target, &b.tip)? {
            Err(NoMerge::Unrelated) => (State::Unrelated, Vec::new()),
            Ok(m) if m.clean => (State::Clean, Vec::new()),
            Ok(m) => (State::Conflicts, m.conflicts),
        }
    };
    let skip_expensive = matches!(
        state,
        State::Excluded { .. } | State::Merged | State::Uncommitted
    );
    let files = match &base {
        Some(base) if ahead > 0 && !skip_expensive => changed_files(repo, base, &b.tip)?,
        _ => Vec::new(),
    };
    let behind_days = if behind > 0 && !skip_expensive {
        behind_since_days(repo, target, &b.tip)?
    } else {
        None
    };
    let is_stale = matches!(state, State::Clean | State::Conflicts)
        && policy
            .stale_days
            .zip(behind_days)
            .is_some_and(|(limit, age)| age > i64::from(limit));
    let worktree = wt.map(|w| BranchWorktree {
        path: w.path.clone(),
        total_dirty_files: w.total_dirty_files,
        counts: w.counts.clone(),
        dirty_files_truncated: w.dirty_files_truncated,
        merge_state: Some(state.clone()),
        error: w.error.clone(),
    });
    Ok(BranchStatus {
        name: b.name.clone(),
        tip: b.tip.clone(),
        committed_at: b.committer_time,
        draft: draft_subject(&subject),
        subject,
        ahead,
        behind,
        state,
        conflicts,
        files,
        fork_age_days,
        behind_days,
        stale: is_stale,
        hold: holds.get(&b.name, &b.tip).map(|h| h.reason.clone()),
        worktree,
    })
}

/// Days the branch has been missing target work: since the oldest
/// first-parent commit of `target` that `tip` lacks, but never longer than
/// the branch's own oldest commit has existed. A branch made today is not
/// stale, even when the target just fast-forwarded to old-dated commits;
/// one that missed a month of target work is. `None` when `tip` lacks
/// nothing.
pub fn behind_since_days(repo: &Repo, target: &Oid, tip: &Oid) -> Result<Option<i64>, Error> {
    let oldest = |range: String, first_parent: bool| -> Result<Option<i64>, Error> {
        let mut args = vec!["log", "--format=%ct"];
        if first_parent {
            args.push("--first-parent");
        }
        args.push(&range);
        Ok(repo
            .text(&args)?
            .lines()
            .filter_map(|l| l.trim().parse::<i64>().ok())
            .min())
    };
    let Some(missing) = oldest(format!("{}..{}", tip.as_str(), target.as_str()), true)? else {
        return Ok(None);
    };
    let since = match oldest(format!("{}..{}", target.as_str(), tip.as_str()), false)? {
        Some(own) => missing.max(own),
        None => missing,
    };
    Ok(Some((now() - since).max(0) / 86_400))
}

/// Paths changed from `base` to `tip`.
pub fn changed_files(repo: &Repo, base: &Oid, tip: &Oid) -> Result<Vec<String>, Error> {
    Ok(repo
        .diff_tree(base, tip)?
        .iter()
        .flat_map(|c| [c.old_path.clone(), c.new_path.clone()])
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// Whether `p` and `q` are the same path or one is a `'/'`-bounded prefix of
/// the other (covering `FileDirectory` conflicts where one branch has a file
/// `dir` and the other has `dir/file`).
pub(crate) fn path_touches(p: &str, q: &str) -> bool {
    p == q
        || (!q.is_empty()
            && p.len() > q.len()
            && p.starts_with(q)
            && p.as_bytes().get(q.len()) == Some(&b'/'))
        || (!p.is_empty()
            && q.len() > p.len()
            && q.starts_with(p)
            && q.as_bytes().get(p.len()) == Some(&b'/'))
}

struct OpenTarget<'a> {
    name: String,
    tip: &'a Oid,
    files: &'a [String],
}

type PairConflictResult = Result<Option<Vec<String>>, Error>;

#[allow(
    clippy::too_many_lines,
    reason = "collects overlapping branch/detached pairs and evaluates pairwise merge-tree conflicts in parallel"
)]
fn overlaps(
    repo: &Repo,
    branches: &[BranchStatus],
    worktrees: &[InspectedWorktree],
    budget: Duration,
) -> Result<(Vec<Overlap>, bool), Error> {
    let mut open: Vec<OpenTarget<'_>> = branches
        .iter()
        .filter(|b| matches!(b.state, State::Clean | State::Conflicts) && !b.files.is_empty())
        .map(|b| OpenTarget {
            name: b.name.clone(),
            tip: &b.tip,
            files: b.files.as_slice(),
        })
        .collect();
    let mut used_detached: BTreeSet<String> = BTreeSet::new();
    for w in worktrees {
        if w.status.detached
            && w.status.ahead.is_some_and(|a| a > 0)
            && !w.detached_committed_files.is_empty()
            && let Some(ref head) = w.status.head
        {
            open.push(OpenTarget {
                name: detached_committed_label(&w.status, repo.dir(), &mut used_detached),
                tip: head,
                files: w.detached_committed_files.as_slice(),
            });
        }
    }
    let mut by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, b) in open.iter().enumerate() {
        for f in b.files {
            by_file.entry(f.as_str()).or_default().push(i);
        }
    }
    let mut pairs: BTreeMap<(usize, usize), Vec<String>> = BTreeMap::new();
    for (f, idx) in by_file {
        for (n, &i) in idx.iter().enumerate() {
            for &j in &idx[n + 1..] {
                pairs.entry((i, j)).or_default().push(f.to_owned());
            }
        }
    }
    let work: Vec<(usize, usize, Vec<String>)> = pairs
        .into_iter()
        .filter(|((i, j), _)| {
            // A branch and its own resolution overlap by design: noise.
            fn origin(n: &str) -> &str {
                crate::resolve::resolution_of(n).unwrap_or(n)
            }
            origin(&open[*i].name) != origin(&open[*j].name)
        })
        .map(|((i, j), files)| (i, j, files))
        .collect();

    let started = Instant::now();
    let partial = AtomicBool::new(false);
    let eval_pair = |i: usize, j: usize| -> Result<Option<Vec<String>>, Error> {
        let (a, b) = (&open[i], &open[j]);
        // The budget covers every git call for a pair, the ancestry checks
        // too: with hundreds of branches those alone took minutes.
        if started.elapsed() >= budget {
            partial.store(true, Ordering::Relaxed);
            return Ok(None);
        }
        if a.tip == b.tip || repo.is_ancestor(a.tip, b.tip)? || repo.is_ancestor(b.tip, a.tip)? {
            // One branch contains the other: they cannot conflict.
            return Ok(Some(Vec::new()));
        }
        match merge_tree(repo, a.tip, b.tip)? {
            Ok(m) => Ok(Some(
                m.conflicts
                    .iter()
                    .map(crate::tree::ConflictFile::shown_path)
                    .filter(|p| {
                        a.files.iter().any(|f| path_touches(p, f))
                            && b.files.iter().any(|f| path_touches(p, f))
                    })
                    .map(str::to_owned)
                    .collect(),
            )),
            Err(NoMerge::Unrelated) => Ok(None),
        }
    };

    let workers = worker_count(work.len());
    let conflict_results: Vec<PairConflictResult> = if workers <= 1 {
        work.iter().map(|&(i, j, _)| eval_pair(i, j)).collect()
    } else {
        let next = AtomicUsize::new(0);
        let mut results: Vec<(usize, PairConflictResult)> = Vec::with_capacity(work.len());
        std::thread::scope(|s| {
            let work = &work;
            let eval_pair = &eval_pair;
            let next = &next;
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= work.len() {
                                break;
                            }
                            let (i, j, _) = work[idx];
                            local.push((idx, eval_pair(i, j)));
                        }
                        local
                    })
                })
                .collect();
            for handle in handles {
                match handle.join() {
                    Ok(part) => results.extend(part),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        });
        results.sort_by_key(|(idx, _)| *idx);
        results.into_iter().map(|(_, r)| r).collect()
    };

    let mut out = Vec::with_capacity(work.len());
    for ((i, j, files), conflicts) in work.into_iter().zip(conflict_results) {
        let conflicts = conflicts?;
        out.push(Overlap {
            a: open[i].name.clone(),
            b: open[j].name.clone(),
            files,
            conflicts,
        });
    }
    Ok((out, partial.load(Ordering::Relaxed)))
}

#[cfg(test)]
fn compute_dirty_overlaps(dirty: &[DirtyWorktree], branches: &[BranchStatus]) -> Vec<DirtyOverlap> {
    struct Holder<'a> {
        label: String,
        origin_branch: Option<&'a str>,
        is_wt: bool,
    }
    if dirty.is_empty() {
        return Vec::new();
    }
    let mut branch_counts: HashMap<&str, usize> = HashMap::new();
    for w in dirty {
        if let Some(ref b) = w.branch {
            *branch_counts.entry(b.as_str()).or_default() += 1;
        }
    }
    let mut by_file: BTreeMap<&str, Vec<Holder<'_>>> = BTreeMap::new();
    for w in dirty {
        let label = match w.branch.as_deref() {
            Some(b) if branch_counts.get(b).copied().unwrap_or(0) <= 1 => format!("worktree:{b}"),
            Some(b) => format!("worktree:{b} ({})", w.path),
            None => format!("worktree:{}", w.path),
        };
        let origin_branch = w
            .branch
            .as_deref()
            .map(|b| crate::resolve::resolution_of(b).unwrap_or(b));
        for f in &w.files {
            by_file.entry(f.as_str()).or_default().push(Holder {
                label: label.clone(),
                origin_branch,
                is_wt: true,
            });
        }
    }
    for b in branches
        .iter()
        .filter(|b| matches!(b.state, State::Clean | State::Conflicts))
    {
        let origin = crate::resolve::resolution_of(&b.name).unwrap_or(&b.name);
        for f in &b.files {
            if let Some(list) = by_file.get_mut(f.as_str()) {
                list.push(Holder {
                    label: format!("branch:{}", b.name),
                    origin_branch: Some(origin),
                    is_wt: false,
                });
            }
        }
    }
    let mut out = Vec::new();
    for (file, entries) in by_file {
        let wt_branches: BTreeSet<&str> = entries
            .iter()
            .filter(|e| e.is_wt)
            .filter_map(|e| e.origin_branch)
            .collect();
        let mut holders: Vec<String> = Vec::new();
        for e in entries {
            if !e.is_wt
                && e.origin_branch
                    .is_some_and(|name| wt_branches.contains(name))
            {
                continue;
            }
            if !holders.contains(&e.label) {
                holders.push(e.label);
            }
        }
        if holders.len() >= 2 {
            out.push(DirtyOverlap {
                file: file.to_owned(),
                holders,
                hunk_overlap: None,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{BranchStatus, DirtyWorktree, State, compute_dirty_overlaps};
    use crate::Oid;

    fn branch(name: &str, files: &[&str]) -> BranchStatus {
        BranchStatus {
            name: name.to_owned(),
            tip: Oid::parse("1111111111111111111111111111111111111111").unwrap(),
            committed_at: 0,
            subject: "s".to_owned(),
            ahead: 1,
            behind: 0,
            state: State::Clean,
            conflicts: Vec::new(),
            files: files.iter().map(|s| (*s).to_owned()).collect(),
            fork_age_days: None,
            behind_days: None,
            stale: false,
            draft: false,
            hold: None,
            worktree: None,
        }
    }

    fn dirty_wt(path: &str, branch: Option<&str>, files: &[&str]) -> DirtyWorktree {
        DirtyWorktree {
            path: path.into(),
            branch: branch.map(str::to_owned),
            files: files.iter().map(|s| (*s).to_owned()).collect(),
            head: None,
            detached: branch.is_none(),
            counts: super::DirtyCounts::default(),
            total_dirty_files: files.len(),
            dirty_files_truncated: false,
            ahead: None,
            behind: None,
            orphaned_commits: 0,
            merge_state: None,
            conflicts: Vec::new(),
            error: None,
        }
    }

    #[test]
    fn dirty_overlaps_flags_cross_worktree_and_cross_branch_without_self_overlap() {
        let dirty = vec![
            dirty_wt("/wt/a", Some("feat/a"), &["src/shared.rs", "src/own.rs"]),
            dirty_wt("/wt/b", Some("feat/b"), &["src/shared.rs", "src/vs_c.rs"]),
        ];
        let branches = vec![
            branch("feat/a", &["src/own.rs"]),
            branch("feat/c", &["src/vs_c.rs"]),
        ];
        let overlaps = compute_dirty_overlaps(&dirty, &branches);
        assert_eq!(overlaps.len(), 2, "{overlaps:?}");
        assert_eq!(overlaps[0].file, "src/shared.rs");
        assert_eq!(
            overlaps[0].holders,
            vec!["worktree:feat/a", "worktree:feat/b"]
        );
        assert_eq!(overlaps[1].file, "src/vs_c.rs");
        assert_eq!(
            overlaps[1].holders,
            vec!["worktree:feat/b", "branch:feat/c"]
        );
    }

    #[test]
    fn excluded_and_merged_skip_files_and_behind_days_and_dirty_status_matches_build() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-map-perf-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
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
        std::fs::write(dir.join("base.txt"), "v1\n").unwrap();
        git(&["add", "base.txt"]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["branch", "merged-old"]);
        git(&["checkout", "-q", "-b", "wip/excluded"]);
        std::fs::write(dir.join("wip.txt"), "w\n").unwrap();
        git(&["add", "wip.txt"]);
        git(&["commit", "-q", "-m", "wip"]);
        git(&["checkout", "-q", "main"]);
        git(&["checkout", "-q", "-b", "feat/open"]);
        std::fs::write(dir.join("shared.txt"), "open\n").unwrap();
        git(&["add", "shared.txt"]);
        git(&["commit", "-q", "-m", "open"]);
        git(&["checkout", "-q", "main"]);
        std::fs::write(dir.join("main2.txt"), "m2\n").unwrap();
        git(&["add", "main2.txt"]);
        git(&["commit", "-q", "-m", "main moves"]);
        std::fs::write(dir.join("shared.txt"), "dirty\n").unwrap();

        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();
        let m = super::build(&repo, &policy, &super::MapOptions::default()).unwrap();

        let excluded = m
            .branches
            .iter()
            .find(|b| b.name == "wip/excluded")
            .unwrap();
        assert!(matches!(excluded.state, State::Excluded { .. }));
        assert!(excluded.files.is_empty(), "{excluded:?}");
        assert_eq!(excluded.behind_days, None, "{excluded:?}");

        let merged = m.branches.iter().find(|b| b.name == "merged-old").unwrap();
        assert_eq!(merged.state, State::Merged);
        assert!(merged.files.is_empty(), "{merged:?}");
        assert_eq!(merged.behind_days, None, "{merged:?}");

        let open = m.branches.iter().find(|b| b.name == "feat/open").unwrap();
        assert_eq!(open.state, State::Clean);
        assert_eq!(open.files, vec!["shared.txt".to_owned()]);
        assert!(open.behind_days.is_some(), "{open:?}");

        let (dw, ov) = super::dirty_status(&repo, &policy).unwrap();
        assert_eq!(dw, m.dirty_worktrees);
        assert_eq!(ov, m.dirty_overlaps);
        assert_eq!(ov.len(), 1);
        assert_eq!(ov[0].file, "shared.txt");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn overlaps_do_not_blame_partner_branch_for_preexisting_target_conflict() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-map-bug-b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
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
        std::fs::write(dir.join("admin.ts"), "export const role = 'base';\n").unwrap();
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n\n# top\n\n\n\n# bottom\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);

        // `feat/a` forks from base, edits `admin.ts` and top of `pnpm-lock.yaml`.
        git(&["checkout", "-q", "-b", "feat/a"]);
        std::fs::write(dir.join("admin.ts"), "export const role = 'feat-a';\n").unwrap();
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n\n# top-a\n\n\n\n# bottom\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "feat a"]);

        // `main` advances and conflicts with `feat/a` in `admin.ts`.
        git(&["checkout", "-q", "main"]);
        std::fs::write(dir.join("admin.ts"), "export const role = 'main-v2';\n").unwrap();
        git(&["add", "admin.ts"]);
        git(&["commit", "-q", "-m", "main edits admin"]);

        // Clean `feat/b` forks from updated `main`, edits only bottom of `pnpm-lock.yaml`.
        git(&["checkout", "-q", "-b", "feat/b"]);
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n\n# top\n\n\n\n# bottom-b\n",
        )
        .unwrap();
        git(&["add", "pnpm-lock.yaml"]);
        git(&["commit", "-q", "-m", "feat b lock"]);
        git(&["checkout", "-q", "main"]);

        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();
        let m = super::build(&repo, &policy, &super::MapOptions::default()).unwrap();

        let feat_a = m.branches.iter().find(|b| b.name == "feat/a").unwrap();
        assert_eq!(feat_a.state, State::Conflicts);
        let feat_b = m.branches.iter().find(|b| b.name == "feat/b").unwrap();
        assert_eq!(feat_b.state, State::Clean);

        let ov = m
            .overlaps
            .iter()
            .find(|o| (o.a == "feat/a" && o.b == "feat/b") || (o.a == "feat/b" && o.b == "feat/a"))
            .expect("expected pnpm-lock.yaml overlap between feat/a and feat/b");
        assert_eq!(ov.files, vec!["pnpm-lock.yaml".to_owned()]);
        assert_eq!(
            ov.conflicts.as_deref(),
            Some(&[][..]),
            "feat/a's conflict with main in admin.ts must not be attributed to feat/a + feat/b: {ov:?}"
        );

        // Verify path_touches handles exact matches and '/'-bounded FileDirectory prefixes,
        // without falsely matching sibling prefixes (`admin.ts` vs `admin.tsx`).
        assert!(super::path_touches("dir", "dir/child.ts"));
        assert!(super::path_touches("dir/child.ts", "dir"));
        assert!(!super::path_touches("dir", "dir2/child.ts"));
        assert!(!super::path_touches("admin.ts", "admin.tsx"));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
