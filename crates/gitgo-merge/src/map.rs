//! The branch map: every branch against the target and against each other.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::git::{BranchRef, Opts, branch_ref, parse_status_z};
use crate::holds::Holds;
use crate::policy::{Policy, draft_subject};
use crate::tree::{ConflictFile, NoMerge, merge_tree};
use crate::{Error, Oid, Repo, RepoCapabilities, now};

/// Where a branch stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    /// Every commit is already in the target.
    Merged,
    /// Merges into the target with no conflict.
    Clean,
    /// Merging into the target conflicts.
    Conflicts,
    /// Shares no history with the target.
    Unrelated,
    /// The policy never merges it automatically.
    Excluded { reason: String },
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
}

/// Two branches that change the same files.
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

/// A worktree with uncommitted edits, surfaced so parallel agents see
/// in-flight file edits before commits land.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyWorktree {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub files: Vec<String>,
}

/// An uncommitted file in a dirty worktree that also appears in another dirty
/// worktree or in an open branch's changed files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyOverlap {
    pub file: String,
    /// Labels identifying each holder: `"worktree:<branch-or-path>"` or `"branch:<name>"`.
    pub holders: Vec<String>,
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
}

impl Default for MapOptions {
    fn default() -> Self {
        Self {
            pairs: true,
            budget: Duration::from_secs(30),
            only: Vec::new(),
        }
    }
}

/// Builds the map.
pub fn build(repo: &Repo, policy: &Policy, opts: &MapOptions) -> Result<BranchMap, Error> {
    let target_ref = branch_ref(&policy.target)?;
    let target_tip = repo
        .ref_target(&target_ref)?
        .ok_or_else(|| Error::NotFound(format!("no branch `{}`", policy.target)))?;
    let holds = Holds::load(repo)?;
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
    // Pre-compute ahead/behind and merge bases so unique merge-base committer
    // times are fetched in a single batched `git log` call instead of one per
    // branch.
    let mut pre: Vec<(usize, usize, Option<Oid>)> = Vec::with_capacity(raw_branches.len());
    let mut missing_bases: Vec<Oid> = Vec::new();
    for b in &raw_branches {
        let (behind, ahead, base) = ahead_behind_base(repo, &target_tip, &b.tip)?;
        if let Some(ref base_oid) = base
            && !summaries.contains_key(base_oid)
        {
            missing_bases.push(base_oid.clone());
        }
        pre.push((behind, ahead, base));
    }
    if !missing_bases.is_empty() {
        let refs: Vec<&Oid> = missing_bases.iter().collect();
        summaries.extend(repo.commit_summaries(&refs)?);
    }
    let mut branches = Vec::with_capacity(raw_branches.len());
    for (b, (behind, ahead, base)) in raw_branches.iter().zip(pre) {
        branches.push(status_with_pre(
            repo,
            policy,
            &holds,
            &target_tip,
            b,
            (behind, ahead, base),
            &summaries,
        )?);
    }
    branches.sort_by(|a, b| {
        a.committed_at
            .cmp(&b.committed_at)
            .then(a.name.cmp(&b.name))
    });
    let (overlaps, partial) = if opts.pairs {
        overlaps(repo, &branches, opts.budget)?
    } else {
        (Vec::new(), false)
    };
    let dirty_worktrees = collect_dirty_worktrees(repo);
    let dirty_overlaps = compute_dirty_overlaps(&dirty_worktrees, &branches);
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
        capabilities,
    })
}

/// Lightweight dirty-worktree and dirty-overlap check (used by `gitgo doctor`)
/// that avoids running trial merges, pairwise overlaps, or commit-age scans.
pub fn dirty_status(
    repo: &Repo,
    policy: &Policy,
) -> Result<(Vec<DirtyWorktree>, Vec<DirtyOverlap>), Error> {
    let dirty_worktrees = collect_dirty_worktrees(repo);
    if dirty_worktrees.is_empty() {
        return Ok((dirty_worktrees, Vec::new()));
    }
    let target_tip = branch_ref(&policy.target)
        .ok()
        .and_then(|r| repo.ref_target(&r).ok().flatten());
    let mut branch_files: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(target_tip) = target_tip {
        for b in repo.branches()? {
            if b.name == policy.target || policy.excluded(&b.name).is_some() || b.tip == target_tip
            {
                continue;
            }
            let Some(base) = repo.merge_bases(&target_tip, &b.tip)?.into_iter().next() else {
                continue;
            };
            if base == b.tip {
                // Already merged into target (`ahead == 0`).
                continue;
            }
            let files = changed_files(repo, &base, &b.tip)?;
            if !files.is_empty() {
                branch_files.push((b.name, files));
            }
        }
    }
    let dirty_overlaps = compute_dirty_overlaps_from_files(
        &dirty_worktrees,
        branch_files
            .iter()
            .map(|(name, files)| (name.as_str(), files.as_slice())),
    );
    Ok((dirty_worktrees, dirty_overlaps))
}

fn ahead_behind_base(
    repo: &Repo,
    target: &Oid,
    tip: &Oid,
) -> Result<(usize, usize, Option<Oid>), Error> {
    let counts = repo.text(&[
        "rev-list",
        "--left-right",
        "--count",
        &format!("{target}...{tip}"),
    ])?;
    let mut it = counts
        .split_whitespace()
        .map(|n| n.parse::<usize>().unwrap_or(0));
    let (behind, ahead) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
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
    status_with_pre(repo, policy, holds, target, b, pre, &summaries)
}

fn status_with_pre(
    repo: &Repo,
    policy: &Policy,
    holds: &Holds,
    target: &Oid,
    b: &BranchRef,
    (behind, ahead, base): (usize, usize, Option<Oid>),
    summaries: &HashMap<Oid, (i64, String)>,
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
    let (state, conflicts) = if let Some(reason) = policy.excluded(&b.name) {
        (State::Excluded { reason }, Vec::new())
    } else if ahead == 0 {
        (State::Merged, Vec::new())
    } else {
        match merge_tree(repo, target, &b.tip)? {
            Err(NoMerge::Unrelated) => (State::Unrelated, Vec::new()),
            Ok(m) if m.clean => (State::Clean, Vec::new()),
            Ok(m) => (State::Conflicts, m.conflicts),
        }
    };
    let skip_expensive = matches!(state, State::Excluded { .. } | State::Merged);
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

fn overlaps(
    repo: &Repo,
    branches: &[BranchStatus],
    budget: Duration,
) -> Result<(Vec<Overlap>, bool), Error> {
    let open: Vec<&BranchStatus> = branches
        .iter()
        .filter(|b| matches!(b.state, State::Clean | State::Conflicts) && !b.files.is_empty())
        .collect();
    let mut by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, b) in open.iter().enumerate() {
        for f in &b.files {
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
    let started = Instant::now();
    let mut partial = false;
    let mut out = Vec::new();
    for ((i, j), files) in pairs {
        let (a, b) = (open[i], open[j]);
        // A branch and its own resolution overlap by design: noise.
        let origin = |n: &str| crate::resolve::resolution_of(n).unwrap_or(n).to_owned();
        if origin(&a.name) == origin(&b.name) {
            continue;
        }
        // The budget covers every git call for a pair, the ancestry checks
        // too: with hundreds of branches those alone took minutes.
        let conflicts = if started.elapsed() >= budget {
            partial = true;
            None
        } else if repo.is_ancestor(&a.tip, &b.tip)? || repo.is_ancestor(&b.tip, &a.tip)? {
            // One branch contains the other: they cannot conflict.
            Some(Vec::new())
        } else {
            match merge_tree(repo, &a.tip, &b.tip)? {
                Ok(m) => Some(
                    m.conflicts
                        .iter()
                        .map(|c| c.shown_path().to_owned())
                        .collect(),
                ),
                Err(NoMerge::Unrelated) => None,
            }
        };
        out.push(Overlap {
            a: a.name.clone(),
            b: b.name.clone(),
            files,
            conflicts,
        });
    }
    Ok((out, partial))
}

/// Cap per worktree so huge untracked directories do not bloat the map.
const MAX_DIRTY_FILES_PER_WORKTREE: usize = 200;

/// Lists non-bare, non-check worktrees with uncommitted modified, staged, or
/// untracked files. Read-only (`GIT_OPTIONAL_LOCKS=0`), never takes `index.lock`.
fn collect_dirty_worktrees(repo: &Repo) -> Vec<DirtyWorktree> {
    let Ok(entries) = crate::train::worktrees(repo) else {
        return Vec::new();
    };
    let opts = Opts {
        env: vec![("GIT_OPTIONAL_LOCKS", "0".to_owned())],
        ..Opts::default()
    };
    let mut dirty = Vec::new();
    for w in entries {
        if w.bare || w.prunable || w.is_check() || !w.path.exists() {
            continue;
        }
        let Ok(wt) = repo.worktree(&w.path) else {
            continue;
        };
        let Ok(out) = wt.ok_with(
            &["status", "--porcelain=v1", "-z", "--untracked-files=normal"],
            &opts,
        ) else {
            continue;
        };
        let files: Vec<String> = parse_status_z(&out)
            .into_iter()
            .flat_map(|e| [Some(e.path), e.old_path])
            .flatten()
            .filter(|p| !crate::policy::jj_dir(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_DIRTY_FILES_PER_WORKTREE)
            .collect();
        if files.is_empty() {
            continue;
        }
        let branch = w
            .branch
            .as_deref()
            .map(|r| r.strip_prefix("refs/heads/").unwrap_or(r).to_owned());
        dirty.push(DirtyWorktree {
            path: w.path.to_string_lossy().into_owned(),
            branch,
            files,
        });
    }
    dirty
}

struct FileHolder<'a> {
    label: String,
    branch: Option<&'a str>,
    is_wt: bool,
}

/// Finds uncommitted files that also appear in another dirty worktree or in
/// another open branch's changed files (a worktree editing a file already
/// committed on its own branch does not self-overlap).
fn compute_dirty_overlaps(dirty: &[DirtyWorktree], branches: &[BranchStatus]) -> Vec<DirtyOverlap> {
    compute_dirty_overlaps_from_files(
        dirty,
        branches
            .iter()
            .filter(|b| matches!(b.state, State::Clean | State::Conflicts))
            .map(|b| (b.name.as_str(), b.files.as_slice())),
    )
}

fn compute_dirty_overlaps_from_files<'a>(
    dirty: &'a [DirtyWorktree],
    open_branches: impl IntoIterator<Item = (&'a str, &'a [String])>,
) -> Vec<DirtyOverlap> {
    if dirty.is_empty() {
        return Vec::new();
    }
    let mut by_file: BTreeMap<&str, Vec<FileHolder<'_>>> = BTreeMap::new();
    for w in dirty {
        let label = match &w.branch {
            Some(b) => format!("worktree:{b}"),
            None => format!("worktree:{}", w.path),
        };
        for f in &w.files {
            by_file.entry(f.as_str()).or_default().push(FileHolder {
                label: label.clone(),
                branch: w.branch.as_deref(),
                is_wt: true,
            });
        }
    }
    for (name, files) in open_branches {
        for f in files {
            if let Some(list) = by_file.get_mut(f.as_str()) {
                // Only add if this branch isn't solely the same branch as the only worktree touching `f`.
                list.push(FileHolder {
                    label: format!("branch:{name}"),
                    branch: Some(name),
                    is_wt: false,
                });
            }
        }
    }
    let mut out = Vec::new();
    for (file, entries) in by_file {
        let wt_count = entries.iter().filter(|e| e.is_wt).count();
        let wt_branches: BTreeSet<&str> = entries
            .iter()
            .filter(|e| e.is_wt)
            .filter_map(|e| e.branch)
            .collect();
        let other_branch_exists = entries
            .iter()
            .any(|e| !e.is_wt && e.branch.is_some_and(|name| !wt_branches.contains(name)));
        if wt_count >= 2 || other_branch_exists {
            let mut holders: Vec<String> = Vec::new();
            for e in entries {
                if !e.is_wt && e.branch.is_some_and(|name| wt_branches.contains(name)) {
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
                });
            }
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
        }
    }

    #[test]
    fn dirty_overlaps_flags_cross_worktree_and_cross_branch_without_self_overlap() {
        let dirty = vec![
            DirtyWorktree {
                path: "/wt/a".into(),
                branch: Some("feat/a".into()),
                files: vec!["src/shared.rs".into(), "src/own.rs".into()],
            },
            DirtyWorktree {
                path: "/wt/b".into(),
                branch: Some("feat/b".into()),
                files: vec!["src/shared.rs".into(), "src/vs_c.rs".into()],
            },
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
}
