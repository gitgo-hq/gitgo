//! Hardened multi-worktree inspection, cross-worktree dirty overlap resolution,
//! and bounded hunk-level conflict detection for [`crate::map`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::checked::Checked;
use crate::git::{Opts, clip, parse_status_z};
use crate::map::{
    BranchStatus, DirtyCounts, DirtyOverlap, DirtyWorktree, State, WorktreeStatus,
    ahead_behind_base, changed_files, path_touches,
};
use crate::train::WorktreeEntry;
use crate::tree::{NoMerge, merge_tree};
use crate::{Error, Oid, Repo};

/// Maximum number of non-bare, non-check worktrees inspected in one scan.
pub(crate) const MAX_INSPECTED_WORKTREES: usize = 64;
/// Total wall-clock budget for scanning linked worktrees.
pub(crate) const WORKTREE_SCAN_BUDGET: Duration = Duration::from_secs(15);
/// Per-worktree timeout for `git status` and `config_check`.
pub(crate) const PER_WORKTREE_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap per worktree for serialized `dirty_files` display lists.
pub(crate) const MAX_DIRTY_FILES_PER_WORKTREE: usize = 200;
/// Cap per worktree for internal overlap computation before truncation.
pub(crate) const MAX_OVERLAP_PATHS_PER_WORKTREE: usize = 10_000;
/// Bounded traversal cap when two worktrees share a collapsed untracked dir.
const MAX_SHARED_UNTRACKED_DIR_ENTRIES: usize = 500;
/// Total budget for bounded hunk-level overlap inspection.
const HUNK_BUDGET: Duration = Duration::from_secs(5);
/// Maximum number of overlapping files checked for hunk-level overlap.
const MAX_HUNK_FILES: usize = 100;
/// Maximum file size (2 MiB) eligible for hunk-level diff inspection.
const MAX_HUNK_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Internal inspected representation of one registered worktree.
pub(crate) struct InspectedWorktree {
    pub(crate) status: WorktreeStatus,
    /// Validated `Repo` handle for this worktree, when inspection succeeded.
    pub(crate) repo: Option<Repo>,
    /// Exact non-directory dirty paths (up to `MAX_OVERLAP_PATHS_PER_WORKTREE`).
    pub(crate) exact_files: BTreeSet<String>,
    /// Collapsed untracked directories emitted by `--untracked-files=normal` (trailing `/`).
    pub(crate) untracked_dirs: Vec<String>,
    /// Exact paths that are untracked (`??`) in this worktree.
    pub(crate) untracked_exact: BTreeSet<String>,
    /// Exact paths staged as newly added (`A `) in this worktree.
    pub(crate) staged_added: BTreeSet<String>,
    /// Exact destination paths staged as renamed or copied (`R`/`C`) in this worktree.
    pub(crate) staged_dest: BTreeSet<String>,
    /// Committed files vs target for detached worktrees with `ahead > 0`.
    pub(crate) detached_committed_files: Vec<String>,
    /// Merge base with target for detached worktrees with `ahead > 0`.
    pub(crate) detached_base: Option<Oid>,
}

/// Complete result of inspecting all non-bare, non-check worktrees of a repo.
pub(crate) struct WorktreeScan {
    pub(crate) items: Vec<InspectedWorktree>,
    pub(crate) uninspected_worktrees: usize,
    pub(crate) worktrees_truncated: bool,
}

/// Bounded worker thread count for parallel read-only git inspection.
pub(crate) fn worker_count(tasks: usize) -> usize {
    if tasks <= 1 {
        return tasks;
    }
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    cpus.clamp(1, 8).min(tasks)
}

/// Inspects every non-bare, non-check worktree safely:
/// - rejects leaf symlinks and non-directories without following symlinks,
/// - validates `common_dir` ownership via [`Repo::worktree`],
/// - runs [`Repo::config_check`] on every linked worktree,
/// - runs `git status` with `GIT_ATTR_SOURCE=<empty_tree>` and `GIT_ATTR_NOSYSTEM=1`
///   so malicious `.gitattributes` / `config.worktree` filters cannot execute,
/// - enforces `MAX_INSPECTED_WORKTREES` and `WORKTREE_SCAN_BUDGET`,
/// - surfaces every failure explicitly in `WorktreeStatus::error` and `uninspected_worktrees`.
#[allow(
    clippy::too_many_lines,
    reason = "bounded parallel worktree inspection preserving deterministic cap assignment and order"
)]
pub(crate) fn inspect_worktrees(
    repo: &Repo,
    target_tip: Option<&Oid>,
    run_detached_merge_tree: bool,
) -> Result<WorktreeScan, Error> {
    let entries: Vec<WorktreeEntry> = crate::train::worktrees(repo)?
        .into_iter()
        .filter(|w| !w.bare && !w.is_check())
        .collect();
    if entries.is_empty() {
        return Ok(WorktreeScan {
            items: Vec::new(),
            uninspected_worktrees: 0,
            worktrees_truncated: false,
        });
    }

    let started = Instant::now();
    // Deterministically assign inspection-cap slots before parallel fan-out so
    // non-prunable worktrees keep exact cap behavior regardless of scheduling.
    let mut non_prunable_seen = 0usize;
    let mut worktrees_truncated = false;
    let within_cap: Vec<bool> = entries
        .iter()
        .map(|w| {
            if w.prunable {
                true
            } else if non_prunable_seen < MAX_INSPECTED_WORKTREES {
                non_prunable_seen += 1;
                true
            } else {
                worktrees_truncated = true;
                false
            }
        })
        .collect();

    let truncated_flag = AtomicBool::new(worktrees_truncated);
    let workers = worker_count(entries.len());
    let mut indexed: Vec<(usize, InspectedWorktree)> = if workers <= 1 {
        entries
            .iter()
            .enumerate()
            .map(|(idx, w)| {
                (
                    idx,
                    inspect_one_worktree(
                        repo,
                        w,
                        target_tip,
                        run_detached_merge_tree,
                        started,
                        within_cap[idx],
                        &truncated_flag,
                    ),
                )
            })
            .collect()
    } else {
        let next_idx = AtomicUsize::new(0);
        let mut results: Vec<(usize, InspectedWorktree)> = Vec::with_capacity(entries.len());
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let entries = &entries;
                    let within_cap = &within_cap;
                    let next_idx = &next_idx;
                    let truncated_flag = &truncated_flag;
                    s.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= entries.len() {
                                break;
                            }
                            let item = inspect_one_worktree(
                                repo,
                                &entries[idx],
                                target_tip,
                                run_detached_merge_tree,
                                started,
                                within_cap[idx],
                                truncated_flag,
                            );
                            local.push((idx, item));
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
        results
    };

    let mut items = Vec::with_capacity(indexed.len());
    let mut uninspected_worktrees = 0usize;
    for (_, item) in indexed.drain(..) {
        if item.status.error.is_some() {
            uninspected_worktrees += 1;
        }
        items.push(item);
    }

    Ok(WorktreeScan {
        items,
        uninspected_worktrees,
        worktrees_truncated: truncated_flag.load(Ordering::Relaxed),
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "enforces prunable, cap, and scan-budget gates before detached inspection and git status"
)]
fn inspect_one_worktree(
    repo: &Repo,
    w: &WorktreeEntry,
    target_tip: Option<&Oid>,
    run_detached_merge_tree: bool,
    started: Instant,
    within_cap: bool,
    worktrees_truncated: &AtomicBool,
) -> InspectedWorktree {
    let branch = w
        .branch
        .as_deref()
        .map(|r| r.strip_prefix("refs/heads/").unwrap_or(r).to_owned());
    let detached = w.detached || (branch.is_none() && w.head.is_some());
    let is_current = same_path(&w.path, repo.dir());
    let path_str = w.path.to_string_lossy().into_owned();

    let mut status = WorktreeStatus {
        path: path_str,
        branch,
        head: w.head.clone(),
        detached,
        is_current,
        subject: None,
        counts: DirtyCounts::default(),
        ahead: None,
        behind: None,
        orphaned_commits: 0,
        merge_state: None,
        conflicts: Vec::new(),
        total_dirty_files: 0,
        dirty_files: Vec::new(),
        dirty_files_truncated: false,
        prunable: w.prunable,
        locked: w.locked.clone(),
        error: None,
    };

    let mut detached_committed_files = Vec::new();
    let mut detached_base = None;

    if w.prunable {
        if detached && let Some(head_oid) = status.head.clone() {
            populate_detached_info(
                repo,
                &head_oid,
                target_tip,
                run_detached_merge_tree,
                &mut status,
                &mut detached_committed_files,
                &mut detached_base,
            );
        }
        if w.locked.is_some() {
            status.error = Some("locked worktree directory is missing".to_owned());
        }
        return empty_inspected(status, None, detached_committed_files, detached_base);
    }

    if !within_cap {
        worktrees_truncated.store(true, Ordering::Relaxed);
        status.error = Some(format!(
            "skipped: worktree inspection limit ({MAX_INSPECTED_WORKTREES}) reached"
        ));
        return empty_inspected(status, None, detached_committed_files, detached_base);
    }

    let Some(remaining) = WORKTREE_SCAN_BUDGET.checked_sub(started.elapsed()) else {
        worktrees_truncated.store(true, Ordering::Relaxed);
        status.error = Some(format!(
            "skipped: worktree inspection budget ({}s) reached",
            WORKTREE_SCAN_BUDGET.as_secs()
        ));
        return empty_inspected(status, None, detached_committed_files, detached_base);
    };

    if detached && let Some(head_oid) = status.head.clone() {
        populate_detached_info(
            repo,
            &head_oid,
            target_tip,
            run_detached_merge_tree,
            &mut status,
            &mut detached_committed_files,
            &mut detached_base,
        );
    }

    let wt = match open_verified_worktree(repo, &w.path, remaining.min(PER_WORKTREE_TIMEOUT)) {
        Ok(wt) => wt,
        Err(err) => {
            status.error = Some(err);
            return empty_inspected(status, None, detached_committed_files, detached_base);
        }
    };

    let raw = match run_worktree_status(&wt, started, worktrees_truncated) {
        Ok(out) => out,
        Err(err) => {
            status.error = Some(err);
            return empty_inspected(status, Some(wt), detached_committed_files, detached_base);
        }
    };

    let parsed = parse_worktree_status(&raw);
    status.counts = parsed.counts;
    status.total_dirty_files = parsed.total_dirty_files;
    status.dirty_files = parsed.display_files;
    status.dirty_files_truncated = parsed.truncated;

    InspectedWorktree {
        status,
        repo: Some(wt),
        exact_files: parsed.exact_files,
        untracked_dirs: parsed.untracked_dirs,
        untracked_exact: parsed.untracked_exact,
        staged_added: parsed.staged_added,
        staged_dest: parsed.staged_dest,
        detached_committed_files,
        detached_base,
    }
}

fn run_worktree_status(
    wt: &Repo,
    started: Instant,
    worktrees_truncated: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let status_timeout = WORKTREE_SCAN_BUDGET
        .saturating_sub(started.elapsed())
        .min(PER_WORKTREE_TIMEOUT);
    if status_timeout.is_zero() {
        worktrees_truncated.store(true, Ordering::Relaxed);
        return Err(format!(
            "skipped: worktree inspection budget ({}s) reached",
            WORKTREE_SCAN_BUDGET.as_secs()
        ));
    }
    let status_opts = Opts {
        env: vec![
            ("GIT_OPTIONAL_LOCKS", "0".to_owned()),
            ("GIT_ATTR_NOSYSTEM", "1".to_owned()),
            ("GIT_ATTR_SOURCE", wt.empty_tree().as_str().to_owned()),
        ],
        timeout: Some(status_timeout),
        ..Opts::default()
    };
    wt.ok_with(
        &["status", "--porcelain=v1", "-z", "--untracked-files=normal"],
        &status_opts,
    )
    .map_err(|e| format!("git status failed: {}", clip(&e.to_string(), 200)))
}

fn empty_inspected(
    status: WorktreeStatus,
    repo: Option<Repo>,
    detached_committed_files: Vec<String>,
    detached_base: Option<Oid>,
) -> InspectedWorktree {
    InspectedWorktree {
        status,
        repo,
        exact_files: BTreeSet::new(),
        untracked_dirs: Vec::new(),
        untracked_exact: BTreeSet::new(),
        staged_added: BTreeSet::new(),
        staged_dest: BTreeSet::new(),
        detached_committed_files,
        detached_base,
    }
}

fn open_verified_worktree(repo: &Repo, path: &Path, timeout: Duration) -> Result<Repo, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat worktree directory: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("worktree path is a symlink (refusing to follow)".to_owned());
    }
    if !meta.file_type().is_dir() {
        return Err("worktree path is not a directory".to_owned());
    }
    let wt = repo.worktree(path)?;
    let cfg_opts = Opts {
        timeout: Some(timeout),
        ..Opts::default()
    };
    match wt.config_check(&cfg_opts) {
        Checked::Checked(None) => Ok(wt),
        Checked::Checked(Some(why)) | Checked::NotChecked(why) => Err(why),
    }
}

fn populate_detached_info(
    repo: &Repo,
    head_oid: &Oid,
    target_tip: Option<&Oid>,
    run_merge_tree: bool,
    status: &mut WorktreeStatus,
    committed_files: &mut Vec<String>,
    base_out: &mut Option<Oid>,
) {
    if let Ok(info) = repo.commit_info(head_oid) {
        status.subject = Some(info.subject);
    }
    if let Ok(cnt) = repo.text(&[
        "rev-list",
        "--count",
        head_oid.as_str(),
        "--not",
        "--branches",
    ]) && let Ok(n) = cnt.trim().parse::<usize>()
    {
        status.orphaned_commits = n;
    }
    let Some(target) = target_tip else {
        return;
    };
    let Ok((behind, ahead, base)) = ahead_behind_base(repo, target, head_oid) else {
        return;
    };
    status.ahead = Some(ahead);
    status.behind = Some(behind);
    if ahead == 0 {
        status.merge_state = Some(State::Merged);
        return;
    }
    if let Some(ref base_oid) = base
        && let Ok(files) = changed_files(repo, base_oid, head_oid)
    {
        *committed_files = files;
        *base_out = Some(base_oid.clone());
    }
    if run_merge_tree && let Ok(res) = merge_tree(repo, target, head_oid) {
        match res {
            Err(NoMerge::Unrelated) => status.merge_state = Some(State::Unrelated),
            Ok(m) if m.clean => status.merge_state = Some(State::Clean),
            Ok(m) => {
                status.merge_state = Some(State::Conflicts);
                status.conflicts = m.conflicts;
            }
        }
    }
}

struct ParsedStatus {
    counts: DirtyCounts,
    total_dirty_files: usize,
    display_files: Vec<String>,
    truncated: bool,
    exact_files: BTreeSet<String>,
    untracked_dirs: Vec<String>,
    untracked_exact: BTreeSet<String>,
    staged_added: BTreeSet<String>,
    staged_dest: BTreeSet<String>,
}

fn parse_worktree_status(raw: &[u8]) -> ParsedStatus {
    let mut counts = DirtyCounts::default();
    let mut all_paths = BTreeSet::new();
    let mut exact_files = BTreeSet::new();
    let mut untracked_dirs = Vec::new();
    let mut untracked_exact = BTreeSet::new();
    let mut staged_added = BTreeSet::new();
    let mut staged_dest = BTreeSet::new();
    let mut overlap_cap_hit = false;

    for e in parse_status_z(raw) {
        if crate::policy::jj_dir(&e.path) {
            continue;
        }
        if e.index == b'!' && e.worktree == b'!' {
            continue;
        }
        let is_untracked = e.index == b'?' && e.worktree == b'?';
        let is_unmerged = matches!(
            (e.index, e.worktree),
            (b'U', _) | (_, b'U') | (b'D', b'D') | (b'A', b'A')
        );
        if is_untracked {
            counts.untracked += 1;
        } else if is_unmerged {
            counts.unmerged += 1;
        } else {
            if e.index != b' ' {
                counts.staged += 1;
            }
            if e.worktree != b' ' {
                counts.modified += 1;
            }
        }

        let staged_new = e.index == b'A' && !is_unmerged;
        let staged_rc = matches!(e.index, b'R' | b'C') && !is_unmerged;
        all_paths.insert(e.path.clone());
        if let Some(ref old) = e.old_path
            && !crate::policy::jj_dir(old)
        {
            all_paths.insert(old.clone());
        }

        if is_untracked && e.path.ends_with('/') {
            if untracked_dirs.len() < MAX_OVERLAP_PATHS_PER_WORKTREE {
                untracked_dirs.push(e.path);
            } else {
                overlap_cap_hit = true;
            }
        } else {
            if exact_files.len() < MAX_OVERLAP_PATHS_PER_WORKTREE {
                if is_untracked {
                    untracked_exact.insert(e.path.clone());
                } else if staged_new {
                    staged_added.insert(e.path.clone());
                } else if staged_rc {
                    staged_dest.insert(e.path.clone());
                }
                exact_files.insert(e.path);
            } else {
                overlap_cap_hit = true;
            }
            if let Some(old) = e.old_path
                && !crate::policy::jj_dir(&old)
            {
                if exact_files.len() < MAX_OVERLAP_PATHS_PER_WORKTREE {
                    exact_files.insert(old);
                } else {
                    overlap_cap_hit = true;
                }
            }
        }
    }

    let total_dirty_files = all_paths.len();
    let display_files: Vec<String> = all_paths
        .into_iter()
        .take(MAX_DIRTY_FILES_PER_WORKTREE)
        .collect();
    let truncated = overlap_cap_hit || total_dirty_files > display_files.len();

    ParsedStatus {
        counts,
        total_dirty_files,
        display_files,
        truncated,
        exact_files,
        untracked_dirs,
        untracked_exact,
        staged_added,
        staged_dest,
    }
}

/// Converts a dirty [`WorktreeStatus`] into the backward-compatible enriched
/// [`DirtyWorktree`] view.
pub(crate) fn to_dirty_worktree(w: &WorktreeStatus) -> DirtyWorktree {
    DirtyWorktree {
        path: w.path.clone(),
        branch: w.branch.clone(),
        files: w.dirty_files.clone(),
        head: w.head.clone(),
        detached: w.detached,
        counts: w.counts.clone(),
        total_dirty_files: w.total_dirty_files,
        dirty_files_truncated: w.dirty_files_truncated,
        ahead: w.ahead,
        behind: w.behind,
        orphaned_commits: w.orphaned_commits,
        merge_state: w.merge_state.clone(),
        conflicts: w.conflicts.clone(),
        error: w.error.clone(),
    }
}

/// A committed source of changed files (named open branch or ahead detached worktree).
pub(crate) struct CommittedSource<'a> {
    pub(crate) label: String,
    pub(crate) origin_branch: Option<&'a str>,
    pub(crate) wt_index: Option<usize>,
    pub(crate) base: Option<&'a Oid>,
    pub(crate) tip: &'a Oid,
    pub(crate) files: &'a [String],
}

#[derive(Clone)]
struct OverlapEntry<'a> {
    label: String,
    origin_branch: Option<&'a str>,
    wt_index: Option<usize>,
    is_wt: bool,
    /// Backing info for bounded hunk-level inspection.
    hunk_source: HunkSource<'a>,
}

#[derive(Clone, Copy)]
enum WorktreeFileKind {
    Modified,
    Added,
    StagedDest,
}

#[derive(Clone)]
enum HunkSource<'a> {
    Worktree { idx: usize, kind: WorktreeFileKind },
    Committed { base: Option<&'a Oid>, tip: &'a Oid },
}

struct CandidateOverlap<'a> {
    file: String,
    kept: Vec<OverlapEntry<'a>>,
    wt_count: usize,
}

/// Computes accurate cross-worktree and cross-branch dirty overlaps:
/// - uses up to 10,000 paths per worktree (never truncated at display cap 200),
/// - resolves collapsed untracked directories via symlink-safe component walking,
/// - handles file/directory (`path_touches`) and shared-untracked-dir overlaps,
/// - disambiguates duplicate-branch worktree labels,
/// - normalizes `resolve/<tip8>/<branch>` so resolutions do not self-overlap,
/// - computes bounded `hunk_overlap` within 5s / 100 files / 2 MiB limits.
#[allow(
    clippy::too_many_lines,
    reason = "overlap pipeline: index exact paths, probe collapsed dirs, filter self-overlaps, optionally check hunks in parallel"
)]
pub(crate) fn compute_dirty_overlaps_with_hunks(
    repo: &Repo,
    items: &[InspectedWorktree],
    committed: &[CommittedSource<'_>],
    compute_hunks: bool,
) -> Vec<DirtyOverlap> {
    let dirty_indices: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, w)| w.status.total_dirty_files > 0)
        .map(|(i, _)| i)
        .collect();
    if dirty_indices.is_empty() {
        return Vec::new();
    }

    let wt_labels = build_worktree_labels(items, repo.dir());
    let mut by_file: BTreeMap<String, Vec<OverlapEntry<'_>>> = BTreeMap::new();

    // 1. Insert all exact dirty files from every dirty worktree.
    for &idx in &dirty_indices {
        let w = &items[idx];
        let origin_branch = w
            .status
            .branch
            .as_deref()
            .map(|b| crate::resolve::resolution_of(b).unwrap_or(b));
        for f in &w.exact_files {
            let kind = if w.untracked_exact.contains(f) || w.staged_added.contains(f) {
                WorktreeFileKind::Added
            } else if w.staged_dest.contains(f) {
                WorktreeFileKind::StagedDest
            } else {
                WorktreeFileKind::Modified
            };
            by_file.entry(f.clone()).or_default().push(OverlapEntry {
                label: wt_labels[idx].clone(),
                origin_branch,
                wt_index: Some(idx),
                is_wt: true,
                hunk_source: HunkSource::Worktree { idx, kind },
            });
        }
    }

    // Collect all candidate exact paths across exact worktrees and committed sources
    // so collapsed untracked directories can be probed in O(candidates) without walking disk.
    let mut candidate_files: BTreeSet<String> = by_file.keys().cloned().collect();
    for src in committed {
        for f in src.files {
            candidate_files.insert(f.clone());
        }
    }

    // 2. Resolve collapsed untracked directories against candidate exact paths.
    for &idx in &dirty_indices {
        let w = &items[idx];
        if w.untracked_dirs.is_empty() {
            continue;
        }
        let wt_root = Path::new(&w.status.path);
        let origin_branch = w
            .status
            .branch
            .as_deref()
            .map(|b| crate::resolve::resolution_of(b).unwrap_or(b));
        for cand in &candidate_files {
            if w.exact_files.contains(cand.as_str()) {
                continue;
            }
            if w.untracked_dirs.iter().any(|dir| cand.starts_with(dir))
                && safe_exists_inside_worktree(wt_root, cand)
            {
                by_file.entry(cand.clone()).or_default().push(OverlapEntry {
                    label: wt_labels[idx].clone(),
                    origin_branch,
                    wt_index: Some(idx),
                    is_wt: true,
                    hunk_source: HunkSource::Worktree {
                        idx,
                        kind: WorktreeFileKind::Added,
                    },
                });
            }
        }
    }

    // 3. Handle shared collapsed untracked directories between pairs of worktrees
    // (when neither worktree listed exact files under that directory yet).
    resolve_shared_untracked_dirs(items, &dirty_indices, &wt_labels, &mut by_file);

    // 4. Attach committed sources to exact matches AND file/directory (`path_touches`) collisions.
    let wt_keys: Vec<String> = by_file.keys().cloned().collect();
    for src in committed {
        for f in src.files {
            if let Some(list) = by_file.get_mut(f.as_str()) {
                list.push(OverlapEntry {
                    label: src.label.clone(),
                    origin_branch: src.origin_branch,
                    wt_index: src.wt_index,
                    is_wt: false,
                    hunk_source: HunkSource::Committed {
                        base: src.base,
                        tip: src.tip,
                    },
                });
            } else {
                // Check file/directory prefix collision (e.g. file `foo` vs `foo/bar.rs`).
                for k in &wt_keys {
                    if path_touches(k, f)
                        && let Some(list) = by_file.get_mut(k.as_str())
                    {
                        list.push(OverlapEntry {
                            label: src.label.clone(),
                            origin_branch: src.origin_branch,
                            wt_index: src.wt_index,
                            is_wt: false,
                            hunk_source: HunkSource::Committed {
                                base: src.base,
                                tip: src.tip,
                            },
                        });
                    }
                }
            }
        }
    }

    // 5. Check file/directory collisions between dirty worktrees (e.g. `foo` vs `foo/bar`).
    add_worktree_path_touches(&wt_keys, &mut by_file);

    // 6. Filter out self-overlaps, deduplicate holders, prioritize live
    // multi-worktree overlaps before running bounded hunk checks, and sort
    // outputs so live cross-worktree collisions always appear first.
    let mut candidates: Vec<CandidateOverlap<'_>> = Vec::new();
    for (file, entries) in by_file {
        let wt_indices: BTreeSet<usize> = entries
            .iter()
            .filter(|e| e.is_wt)
            .filter_map(|e| e.wt_index)
            .collect();
        let wt_branches: BTreeSet<&str> = entries
            .iter()
            .filter(|e| e.is_wt)
            .filter_map(|e| e.origin_branch)
            .collect();

        let mut kept: Vec<OverlapEntry<'_>> = Vec::new();
        let mut seen_labels: BTreeSet<String> = BTreeSet::new();
        for e in entries {
            if !e.is_wt {
                let same_branch = e
                    .origin_branch
                    .is_some_and(|name| wt_branches.contains(name));
                let same_detached = e.wt_index.is_some_and(|idx| wt_indices.contains(&idx));
                if same_branch || same_detached {
                    continue;
                }
            }
            if seen_labels.insert(e.label.clone()) {
                kept.push(e);
            }
        }

        let wt_count = kept.iter().filter(|e| e.is_wt).count();
        if wt_count == 0 || kept.len() < 2 {
            continue;
        }

        candidates.push(CandidateOverlap {
            file,
            kept,
            wt_count,
        });
    }

    // Check multi-worktree overlaps (`wt_count >= 2`) before single-worktree-vs-branch
    // overlaps so live cross-worktree collisions never starve behind branch-overlap noise.
    candidates.sort_by(|a, b| {
        (b.wt_count >= 2)
            .cmp(&(a.wt_count >= 2))
            .then_with(|| b.wt_count.cmp(&a.wt_count))
            .then_with(|| a.file.cmp(&b.file))
    });

    let mut hunk_results: Vec<Option<bool>> = vec![None; candidates.len()];
    if compute_hunks {
        let eligible: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(|(_, cand)| !cand.file.ends_with('/'))
            .take(MAX_HUNK_FILES)
            .map(|(i, _)| i)
            .collect();
        let hunk_deadline = Instant::now() + HUNK_BUDGET;
        let workers = worker_count(eligible.len());
        if workers <= 1 {
            for idx in eligible {
                if Instant::now() >= hunk_deadline {
                    break;
                }
                let cand = &candidates[idx];
                hunk_results[idx] =
                    check_hunk_overlap(repo, items, &cand.file, &cand.kept, hunk_deadline);
            }
        } else {
            let next = AtomicUsize::new(0);
            std::thread::scope(|s| {
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        let eligible = &eligible;
                        let candidates = &candidates;
                        let next = &next;
                        s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let pos = next.fetch_add(1, Ordering::Relaxed);
                                if pos >= eligible.len() || Instant::now() >= hunk_deadline {
                                    break;
                                }
                                let idx = eligible[pos];
                                let cand = &candidates[idx];
                                let res = check_hunk_overlap(
                                    repo,
                                    items,
                                    &cand.file,
                                    &cand.kept,
                                    hunk_deadline,
                                );
                                local.push((idx, res));
                            }
                            local
                        })
                    })
                    .collect();
                for handle in handles {
                    match handle.join() {
                        Ok(part) => {
                            for (idx, res) in part {
                                hunk_results[idx] = res;
                            }
                        }
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            });
        }
    }

    let mut scored: Vec<(bool, DirtyOverlap)> = candidates
        .into_iter()
        .zip(hunk_results)
        .map(|(cand, hunk_overlap)| {
            (
                cand.wt_count >= 2,
                DirtyOverlap {
                    file: cand.file,
                    holders: cand.kept.into_iter().map(|e| e.label).collect(),
                    hunk_overlap,
                },
            )
        })
        .collect();

    scored.sort_by(|(a_multi, a), (b_multi, b)| {
        b_multi
            .cmp(a_multi)
            .then_with(|| (b.hunk_overlap == Some(true)).cmp(&(a.hunk_overlap == Some(true))))
            .then_with(|| a.file.cmp(&b.file))
    });

    scored.into_iter().map(|(_, ov)| ov).collect()
}

/// Builds unique, human-readable holder labels for every inspected worktree.
/// Single worktree on `branch` -> `worktree:<branch>` (backward-compatible).
/// Multiple worktrees on the same `branch` -> `worktree:<branch> (<short-path>)`.
/// Detached worktree -> `worktree:<path>`.
fn build_worktree_labels(items: &[InspectedWorktree], repo_dir: &Path) -> Vec<String> {
    let mut branch_counts: HashMap<&str, usize> = HashMap::new();
    for w in items {
        if let Some(ref b) = w.status.branch {
            *branch_counts.entry(b.as_str()).or_default() += 1;
        }
    }
    let mut labels = Vec::with_capacity(items.len());
    let mut used: BTreeSet<String> = BTreeSet::new();
    for w in items {
        let base_label = match w.status.branch.as_deref() {
            Some(b) if branch_counts.get(b).copied().unwrap_or(0) <= 1 => format!("worktree:{b}"),
            Some(b) => {
                let short = short_wt_name(Path::new(&w.status.path), repo_dir);
                let candidate = format!("worktree:{b} ({short})");
                if used.contains(&candidate) {
                    format!("worktree:{b} ({})", w.status.path)
                } else {
                    candidate
                }
            }
            None => format!("worktree:{}", w.status.path),
        };
        used.insert(base_label.clone());
        labels.push(base_label);
    }
    labels
}

fn short_wt_name(wt_path: &Path, repo_dir: &Path) -> String {
    if let Some(name) = wt_path.file_name().and_then(|n| n.to_str())
        && !name.is_empty()
    {
        return name.to_owned();
    }
    wt_path
        .strip_prefix(repo_dir)
        .unwrap_or(wt_path)
        .to_string_lossy()
        .into_owned()
}

fn resolve_shared_untracked_dirs<'a>(
    items: &'a [InspectedWorktree],
    dirty_indices: &[usize],
    wt_labels: &[String],
    by_file: &mut BTreeMap<String, Vec<OverlapEntry<'a>>>,
) {
    let with_dirs: Vec<usize> = dirty_indices
        .iter()
        .copied()
        .filter(|&i| !items[i].untracked_dirs.is_empty())
        .collect();
    if with_dirs.len() < 2 {
        return;
    }
    for (pos, &i) in with_dirs.iter().enumerate() {
        let wi = &items[i];
        let origin_i = wi
            .status
            .branch
            .as_deref()
            .map(|b| crate::resolve::resolution_of(b).unwrap_or(b));
        let root_i = Path::new(&wi.status.path);
        for &j in &with_dirs[pos + 1..] {
            let wj = &items[j];
            let origin_j = wj
                .status
                .branch
                .as_deref()
                .map(|b| crate::resolve::resolution_of(b).unwrap_or(b));
            let root_j = Path::new(&wj.status.path);
            for di in &wi.untracked_dirs {
                let left_dir = di.trim_end_matches('/');
                for dj in &wj.untracked_dirs {
                    let right_dir = dj.trim_end_matches('/');
                    if !path_touches(left_dir, right_dir) {
                        continue;
                    }
                    let common_dir = if di.len() >= dj.len() { di } else { dj };
                    let (shared_files, capped) =
                        find_shared_untracked_files(root_i, root_j, common_dir);
                    if shared_files.is_empty() && capped {
                        push_untracked_pair(
                            by_file,
                            common_dir.clone(),
                            (i, &wt_labels[i], origin_i),
                            (j, &wt_labels[j], origin_j),
                        );
                    } else {
                        for rel in shared_files {
                            push_untracked_pair(
                                by_file,
                                rel,
                                (i, &wt_labels[i], origin_i),
                                (j, &wt_labels[j], origin_j),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn push_untracked_pair<'a>(
    by_file: &mut BTreeMap<String, Vec<OverlapEntry<'a>>>,
    path: String,
    a: (usize, &str, Option<&'a str>),
    b: (usize, &str, Option<&'a str>),
) {
    let list = by_file.entry(path).or_default();
    for (idx, label, origin_branch) in [a, b] {
        if !list.iter().any(|e| e.is_wt && e.wt_index == Some(idx)) {
            list.push(OverlapEntry {
                label: label.to_owned(),
                origin_branch,
                wt_index: Some(idx),
                is_wt: true,
                hunk_source: HunkSource::Worktree {
                    idx,
                    kind: WorktreeFileKind::Added,
                },
            });
        }
    }
}

/// Bounded symlink-safe intersection walk under `dir_rel` in two worktrees.
/// Returns `(matching_files, cap_reached)`.
fn find_shared_untracked_files(root_a: &Path, root_b: &Path, dir_rel: &str) -> (Vec<String>, bool) {
    let dir_clean = dir_rel.trim_end_matches('/');
    let mut files = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![dir_clean.to_owned()];
    while let Some(rel) = stack.pop() {
        let Some(dir_a) = safe_dir_inside_worktree(root_a, &rel) else {
            continue;
        };
        if safe_dir_inside_worktree(root_b, &rel).is_none() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir_a) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > MAX_SHARED_UNTRACKED_DIR_ENTRIES {
                return (files, true);
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.is_empty() || name == ".git" || name == ".jj" {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let Ok(meta_a) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let ft_a = meta_a.file_type();
            if ft_a.is_symlink() {
                continue;
            }
            if ft_a.is_dir() {
                stack.push(child_rel);
            } else if ft_a.is_file() && safe_exists_inside_worktree(root_b, &child_rel) {
                files.push(child_rel);
            }
        }
    }
    (files, false)
}

fn add_worktree_path_touches<'a>(
    keys: &[String],
    by_file: &mut BTreeMap<String, Vec<OverlapEntry<'a>>>,
) {
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            if !path_touches(&keys[i], &keys[j]) {
                continue;
            }
            let left: Vec<OverlapEntry<'a>> = by_file
                .get(&keys[i])
                .map(|v| v.iter().filter(|e| e.is_wt).cloned().collect())
                .unwrap_or_default();
            let right: Vec<OverlapEntry<'a>> = by_file
                .get(&keys[j])
                .map(|v| v.iter().filter(|e| e.is_wt).cloned().collect())
                .unwrap_or_default();
            if let Some(list) = by_file.get_mut(&keys[i]) {
                for r in &right {
                    if !list.iter().any(|e| e.is_wt && e.wt_index == r.wt_index) {
                        list.push(r.clone());
                    }
                }
            }
            if let Some(list) = by_file.get_mut(&keys[j]) {
                for l in &left {
                    if !list.iter().any(|e| e.is_wt && e.wt_index == l.wt_index) {
                        list.push(l.clone());
                    }
                }
            }
        }
    }
}

/// Walks each relative path component of `rel` under `root` using
/// `symlink_metadata`, refusing `..`, root/prefix components, NULs, and any
/// symlink along the path. Returns `true` only when `rel` resolves to a real
/// non-symlink file inside `root`.
pub(crate) fn safe_exists_inside_worktree(root: &Path, rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return false;
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return false;
    }
    let mut cur = root.to_path_buf();
    let mut comps = Path::new(rel).components().peekable();
    if comps.peek().is_none() {
        return false;
    }
    while let Some(c) = comps.next() {
        let Component::Normal(part) = c else {
            return false;
        };
        cur.push(part);
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return false;
        }
        if comps.peek().is_some() {
            if !ft.is_dir() {
                return false;
            }
        } else if !ft.is_file() {
            return false;
        }
    }
    true
}

fn safe_dir_inside_worktree(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains('\0') {
        return None;
    }
    let root_meta = std::fs::symlink_metadata(root).ok()?;
    let root_ft = root_meta.file_type();
    if root_ft.is_symlink() || !root_ft.is_dir() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for c in Path::new(rel).components() {
        let Component::Normal(part) = c else {
            return None;
        };
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            return None;
        }
    }
    Some(cur)
}

/// Validates every component of `rel` under `root` via `symlink_metadata` before
/// running `git diff HEAD -- <rel>`: refuses symlinked root/ancestors/leaf,
/// non-normal path components, FIFOs/devices/sockets, and working-tree files
/// larger than [`MAX_HUNK_FILE_BYTES`]. Returns `true` when the path does not
/// exist on disk (deleted in working tree) or is a regular bounded file.
pub(crate) fn safe_worktree_hunk_target(root: &Path, rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return false;
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return false;
    }
    let mut cur = root.to_path_buf();
    let mut comps = Path::new(rel).components().peekable();
    if comps.peek().is_none() {
        return false;
    }
    while let Some(c) = comps.next() {
        let Component::Normal(part) = c else {
            return false;
        };
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // File or parent directory was deleted in the working tree:
                // diffing HEAD against a missing path is safe.
                return true;
            }
            Err(_) => return false,
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return false;
                }
                if comps.peek().is_some() {
                    if !ft.is_dir() {
                        return false;
                    }
                } else if !ft.is_file() || meta.len() > MAX_HUNK_FILE_BYTES {
                    return false;
                }
            }
        }
    }
    true
}

/// Bounded hunk-overlap check for one overlapped file across its holders.
/// Returns `Some(true)` on add/add collision or overlapping/adjacent line
/// ranges on a matching base blob for any extracted pair, `Some(false)` when at
/// least two holders (including every worktree holder) extracted cleanly and
/// all extracted pairs share a base blob with strictly disjoint hunks, or
/// `None` when skipped (budget, size, binary, or diverged bases).
fn check_hunk_overlap(
    repo: &Repo,
    items: &[InspectedWorktree],
    file: &str,
    holders: &[OverlapEntry<'_>],
    deadline: Instant,
) -> Option<bool> {
    if file.ends_with('/') || Instant::now() >= deadline {
        return None;
    }

    let mut extracted: Vec<(bool, Option<HolderHunks>)> = Vec::with_capacity(holders.len());
    for h in holders {
        let hunks = deadline
            .checked_duration_since(Instant::now())
            .and_then(|remaining| {
                extract_holder_hunks(repo, items, file, &h.hunk_source, remaining)
            });
        extracted.push((h.is_wt, hunks));
    }

    let mut extracted_count = 0usize;
    let mut all_wt_extracted = true;
    for (is_wt, hunks) in &extracted {
        if hunks.is_some() {
            extracted_count += 1;
        } else if *is_wt {
            all_wt_extracted = false;
        }
    }

    let mut compared_pairs = 0usize;
    let mut all_extracted_pairs_comparable = true;
    for i in 0..extracted.len() {
        let Some(ref left) = extracted[i].1 else {
            continue;
        };
        for (_, right_opt) in &extracted[(i + 1)..] {
            let Some(ref right) = *right_opt else {
                continue;
            };
            match (left, right) {
                (HolderHunks::Added, HolderHunks::Added) => return Some(true),
                (
                    HolderHunks::Ranges {
                        base_blob: b1,
                        ranges: r1,
                    },
                    HolderHunks::Ranges {
                        base_blob: b2,
                        ranges: r2,
                    },
                ) if b1 == b2 => {
                    if ranges_overlap(r1, r2) {
                        return Some(true);
                    }
                    compared_pairs += 1;
                }
                _ => {
                    all_extracted_pairs_comparable = false;
                }
            }
        }
    }

    if extracted_count >= 2
        && all_wt_extracted
        && compared_pairs > 0
        && all_extracted_pairs_comparable
    {
        Some(false)
    } else {
        None
    }
}

enum HolderHunks {
    /// File does not exist at this holder's base (untracked or newly added).
    Added,
    /// Line-boundary intervals `[start, end]` touched relative to `base_blob`.
    Ranges {
        base_blob: Oid,
        ranges: Vec<(usize, usize)>,
    },
}

fn extract_holder_hunks(
    repo: &Repo,
    items: &[InspectedWorktree],
    file: &str,
    src: &HunkSource<'_>,
    timeout: Duration,
) -> Option<HolderHunks> {
    match src {
        HunkSource::Worktree { idx, kind } => {
            extract_worktree_hunks(repo, &items[*idx], file, *kind, timeout)
        }
        HunkSource::Committed { base, tip } => {
            extract_committed_hunks(repo, (*base)?, tip, file, timeout)
        }
    }
}

fn extract_worktree_hunks(
    repo: &Repo,
    item: &InspectedWorktree,
    file: &str,
    kind: WorktreeFileKind,
    timeout: Duration,
) -> Option<HolderHunks> {
    if matches!(kind, WorktreeFileKind::Added) {
        return Some(HolderHunks::Added);
    }
    let wt_repo = item.repo.as_ref()?;
    let Some(head) = item.status.head.as_ref() else {
        return matches!(kind, WorktreeFileKind::StagedDest).then_some(HolderHunks::Added);
    };
    let Some(base_entry) = repo.file_at(head, file).ok()? else {
        return matches!(kind, WorktreeFileKind::StagedDest).then_some(HolderHunks::Added);
    };
    if base_entry.kind != "blob" || !base_entry.mode.starts_with("100") {
        return None;
    }
    let base_sizes = repo.object_sizes(&[&base_entry.oid]).ok()?;
    if base_sizes
        .first()
        .and_then(Option::as_ref)
        .is_none_or(|(_, n)| *n > MAX_HUNK_FILE_BYTES)
    {
        return None;
    }
    if !safe_worktree_hunk_target(Path::new(&item.status.path), file) {
        return None;
    }
    let diff_opts = Opts {
        env: vec![
            ("GIT_OPTIONAL_LOCKS", "0".to_owned()),
            ("GIT_ATTR_NOSYSTEM", "1".to_owned()),
            ("GIT_ATTR_SOURCE", wt_repo.empty_tree().as_str().to_owned()),
        ],
        timeout: Some(timeout),
        ..Opts::default()
    };
    let out = wt_repo
        .run_with(
            &[
                "diff",
                "-U0",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "HEAD",
                "--",
                file,
            ],
            &diff_opts,
        )
        .ok()?;
    if !out.success() {
        return None;
    }
    let ranges = parse_unified_hunk_ranges(&out.stdout)?;
    Some(HolderHunks::Ranges {
        base_blob: base_entry.oid,
        ranges,
    })
}

fn extract_committed_hunks(
    repo: &Repo,
    base: &Oid,
    tip: &Oid,
    file: &str,
    timeout: Duration,
) -> Option<HolderHunks> {
    let base_entry = repo.file_at(base, file).ok()?;
    let Some(base_entry) = base_entry else {
        return Some(HolderHunks::Added);
    };
    if base_entry.kind != "blob" || !base_entry.mode.starts_with("100") {
        return None;
    }
    let mut size_oids = vec![&base_entry.oid];
    let tip_entry = repo.file_at(tip, file).ok().flatten();
    if let Some(ref te) = tip_entry
        && te.kind == "blob"
    {
        size_oids.push(&te.oid);
    }
    let sizes = repo.object_sizes(&size_oids).ok()?;
    if sizes
        .iter()
        .any(|s| s.as_ref().is_none_or(|(_, n)| *n > MAX_HUNK_FILE_BYTES))
    {
        return None;
    }
    let diff_opts = Opts {
        no_attributes: true,
        timeout: Some(timeout),
        ..Opts::default()
    };
    let out = repo
        .run_with(
            &[
                "diff",
                "-U0",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                base.as_str(),
                tip.as_str(),
                "--",
                file,
            ],
            &diff_opts,
        )
        .ok()?;
    if !out.success() {
        return None;
    }
    let ranges = parse_unified_hunk_ranges(&out.stdout)?;
    Some(HolderHunks::Ranges {
        base_blob: base_entry.oid,
        ranges,
    })
}

/// Parses `git diff -U0` hunk headers (`@@ -old_start[,old_count] +... @@`) into
/// line-boundary intervals `[start, end]`. Returns `None` on binary diffs.
pub(crate) fn parse_unified_hunk_ranges(diff_stdout: &[u8]) -> Option<Vec<(usize, usize)>> {
    let text = std::str::from_utf8(diff_stdout).ok()?;
    let mut ranges = Vec::new();
    for line in text.lines() {
        if line.starts_with("Binary files ") || line == "GIT binary patch" {
            return None;
        }
        let Some(rest) = line.strip_prefix("@@ -") else {
            continue;
        };
        let old_part = rest.split_whitespace().next()?;
        let (start, count) = match old_part.split_once(',') {
            Some((s, c)) => (s.parse::<usize>().ok()?, c.parse::<usize>().ok()?),
            None => (old_part.parse::<usize>().ok()?, 1usize),
        };
        if count == 0 {
            ranges.push((start, start));
        } else {
            let lo = start.saturating_sub(1);
            let hi = start.saturating_add(count).saturating_sub(1);
            ranges.push((lo, hi));
        }
    }
    Some(ranges)
}

/// True when any boundary interval in `a` intersects any interval in `b`.
pub(crate) fn ranges_overlap(a: &[(usize, usize)], b: &[(usize, usize)]) -> bool {
    a.iter()
        .any(|&(a0, a1)| b.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Populates `ahead`, `behind`, `subject`, `merge_state` on attached worktrees
/// using already-computed [`BranchStatus`] rows and target metadata.
pub(crate) fn enrich_attached_worktrees(
    items: &mut [InspectedWorktree],
    target: &str,
    branches: &[BranchStatus],
) {
    let by_name: HashMap<&str, &BranchStatus> =
        branches.iter().map(|b| (b.name.as_str(), b)).collect();
    for item in items {
        let Some(ref branch_name) = item.status.branch else {
            continue;
        };
        if branch_name == target {
            item.status.ahead = Some(0);
            item.status.behind = Some(0);
        } else if let Some(bs) = by_name.get(branch_name.as_str()) {
            item.status.ahead = Some(bs.ahead);
            item.status.behind = Some(bs.behind);
            item.status.subject = Some(bs.subject.clone());
            item.status.merge_state = Some(bs.state.clone());
            if item.status.conflicts.is_empty() && !bs.conflicts.is_empty() {
                item.status.conflicts = bs.conflicts.clone();
            }
        }
    }
}

/// Builds a short, unique label for a detached worktree's committed changes,
/// falling back to the full path if another detached worktree already claimed
/// the same basename in `used`.
pub(crate) fn detached_committed_label(
    w: &WorktreeStatus,
    repo_dir: &Path,
    used: &mut BTreeSet<String>,
) -> String {
    let short = short_wt_name(Path::new(&w.path), repo_dir);
    let candidate = format!("detached:{short}");
    let label = if used.contains(&candidate) {
        format!("detached:{}", w.path)
    } else {
        candidate
    };
    used.insert(label.clone());
    label
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-map-wt-{label}-{}-{}",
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
    fn safe_worktree_hunk_target_and_safe_dir_enforce_boundaries() {
        let base = scratch("hunk-target");
        let root = base.join("wt");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/ok.txt"), "hello\n").unwrap();

        // Regular bounded file and deleted (missing) files are safe.
        assert!(safe_worktree_hunk_target(&root, "sub/ok.txt"));
        assert!(safe_worktree_hunk_target(&root, "sub/deleted.txt"));
        assert!(safe_worktree_hunk_target(&root, "gone_dir/file.txt"));

        // Path traversal / absolute / empty / NUL are rejected.
        assert!(!safe_worktree_hunk_target(&root, ""));
        assert!(!safe_worktree_hunk_target(&root, "../escape.txt"));
        assert!(!safe_worktree_hunk_target(&root, "/etc/passwd"));
        assert!(!safe_worktree_hunk_target(&root, "sub/a\0b"));

        // Oversized working-tree file (> MAX_HUNK_FILE_BYTES) is rejected.
        let big = root.join("sub/big.bin");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_HUNK_FILE_BYTES + 1).unwrap();
        assert!(!safe_worktree_hunk_target(&root, "sub/big.bin"));

        // Real root directory passes safe_dir_inside_worktree even with empty rel.
        assert_eq!(safe_dir_inside_worktree(&root, ""), Some(root.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Symlinked root must be rejected even when `rel` is empty.
            let root_link = base.join("wt-link");
            symlink(&root, &root_link).unwrap();
            assert_eq!(safe_dir_inside_worktree(&root_link, ""), None);
            assert!(!safe_worktree_hunk_target(&root_link, "sub/ok.txt"));

            // Ancestor symlink and leaf symlink must be rejected.
            let outside = base.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("secret.txt"), "secret\n").unwrap();
            symlink(&outside, root.join("symdir")).unwrap();
            assert!(!safe_worktree_hunk_target(&root, "symdir/secret.txt"));

            symlink(outside.join("secret.txt"), root.join("sub/leaf_sym.txt")).unwrap();
            assert!(!safe_worktree_hunk_target(&root, "sub/leaf_sym.txt"));

            // FIFO (named pipe) must be rejected so `git diff` never blocks on it.
            let fifo = root.join("sub/pipe");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs");
            assert!(status.success());
            assert!(!safe_worktree_hunk_target(&root, "sub/pipe"));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
