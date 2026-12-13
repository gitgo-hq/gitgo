//! Conflict-resolution jobs.
//!
//! [`prepare`] merges the target into a branch that conflicts with it and
//! writes only the conflicted files, with `diff3` markers, to a job
//! directory (`<git-common-dir>/gitgo-merge/jobs/<branch>/work/`), next to
//! each side's version (`sides/base|ours|theirs/`). Nothing is checked out,
//! no hook runs and the user's index is never touched.
//!
//! A person or a coding agent edits the files in `work/`. Conflicts with no
//! markers to edit (binary files, submodules, mode changes, a file deleted
//! on one side) take a [`Pick`] instead.
//!
//! [`finish`] refuses a result that:
//! * comes from a branch that moved since `prepare`;
//! * still has conflict markers (`<<<<<<<`, `|||||||`, `>>>>>>>`, or a
//!   `=======` neither side had);
//! * deleted a conflicted file, or left a pick-only conflict unpicked;
//! * fails the [`gate`] checks;
//! * drops lines the target added, unless `accept_drops` (the most common
//!   bad resolution is "keep my side").
//!
//! Only the conflicted paths are read back, so no other file can change.
//! The merge commit (parents: the branch, the target) goes to
//! `resolve/<tip8>/<branch>`, created or moved forward by compare-and-swap;
//! the branch itself is never rewritten. When the target moves again before
//! that lands, the next job starts from the `resolve/` branch, so each
//! resolution builds on the last one.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::checked::Checked;
use crate::comments::{self, commented_out};
use crate::drop::{self, counts, meaningful};
use crate::gate::{self, Problem, is_marker};
use crate::git::{Opts, branch_ref, clip};
use crate::holds::Holds;
use crate::pathname::{is_dot_git, is_dot_gitmodules};
use crate::tree::{ConflictFile, ConflictKind, NoMerge, Stage, merge_tree_styled};
use crate::worktree::{Lock, slug, state_dir, write_atomic};
use crate::{Error, Oid, Policy, Repo, now};

/// A job older than this may be taken over by another owner.
pub const TAKEOVER: i64 = 30 * 60;

/// How a conflict without markers is resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    /// The branch's version (or its deletion).
    Ours,
    /// The target's version (or its deletion).
    Theirs,
    /// Delete the path.
    Delete,
    /// The file as edited in `work/`.
    Edited,
}

impl std::str::FromStr for Pick {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "ours" | "branch" => Ok(Self::Ours),
            "theirs" | "target" => Ok(Self::Theirs),
            "delete" => Ok(Self::Delete),
            "edited" => Ok(Self::Edited),
            other => Err(Error::Invalid(format!(
                "unknown pick `{other}` (ours, theirs, delete, edited)"
            ))),
        }
    }
}

/// A resolution job on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub branch: String,
    /// The branch tip when the job started.
    pub tip: Oid,
    /// What the target is merged into: the tip, or an earlier resolution of
    /// it that has not landed.
    pub ours: Oid,
    pub target: String,
    pub target_tip: Oid,
    /// `refs/heads/resolve/<tip8>/<branch>`.
    pub resolve_ref: String,
    /// Where that ref was when the job started (`None`: did not exist).
    pub resolve_old: Option<Oid>,
    /// `merge-tree`'s result, conflict markers and all.
    pub merged_tree: Oid,
    pub conflicts: Vec<ConflictFile>,
    /// The job directory; files to edit are under `work/`.
    pub dir: PathBuf,
    pub owner: String,
    pub created_at: i64,
    /// Present when the conflicted branch is checked out with uncommitted
    /// changes (or in an uninspectable worktree): committing there supersedes
    /// this resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_worktree_dirty: Option<String>,
}

impl Job {
    pub fn work_dir(&self) -> PathBuf {
        self.dir.join("work")
    }

    /// Conflicts that need a [`Pick`] rather than an edit.
    pub fn pick_only(&self) -> impl Iterator<Item = &ConflictFile> {
        self.conflicts.iter().filter(|c| !c.editable())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Prepared {
    /// Files to resolve.
    Job { job: Box<Job> },
    /// The branch merges with the target cleanly: nothing to resolve.
    Clean,
    /// An earlier resolution of this tip already merges cleanly; the train
    /// merges it. [`redo`] starts over from the branch tip.
    Resolved { resolution: String },
    /// Every commit of the branch is in the target.
    AlreadyMerged,
}

/// Lines a resolution loses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    pub path: String,
    /// `target` or `branch`: whose added lines are gone.
    pub side: String,
    pub count: usize,
    pub sample: Vec<String>,
    /// Set when the whole version is lost and can't be shown as lines
    /// (binary, over 8 MiB, a submodule): what it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole: Option<String>,
}

impl Lost {
    /// One line for people: what of `who`'s work this drops.
    pub fn describe(&self, who: &str) -> String {
        if let Some(what) = &self.whole {
            return format!("{}: {who}'s version ({what}) is discarded", self.path);
        }
        let sample: Vec<String> = self
            .sample
            .iter()
            .map(|x| format!("`{}`", clip(&crate::gate::redact(x), 100)))
            .collect();
        let lines = if self.count == 1 {
            "1 line".to_owned()
        } else {
            format!("{} lines", self.count)
        };
        format!(
            "{}: drops {lines} {who} added, e.g. {}",
            self.path,
            sample.join(", ")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finished {
    pub commit: Oid,
    /// The `resolve/...` branch name (without `refs/heads/`).
    pub branch: String,
    pub resolved: Vec<String>,
    /// Gate warnings (blocking problems refuse the finish).
    pub problems: Vec<Problem>,
    pub lost: Vec<Lost>,
    /// Lines the train will still hold the result for: dropped from the
    /// target but not judged here (gone in the automatic merge, or in an
    /// earlier merge on the branch), or in a file too big to check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub train_holds: Vec<Lost>,
    /// The drop check ran out of time before every file was read: the
    /// train reads the rest itself and may hold the result for them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drops_unread: bool,
    /// The job directory, kept (moved aside) rather than deleted: a file in
    /// it holds work the commit does not, or changed while finish ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<PathBuf>,
    /// Those files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsaved: Vec<String>,
}

/// Options for [`finish`].
#[derive(Debug, Clone, Default)]
pub struct FinishOptions {
    /// Picks by path.
    pub picks: BTreeMap<String, Pick>,
    /// Finish even if the resolution drops lines the target added; the train
    /// will not hold the result for them.
    pub accept_drops: bool,
    /// Only check; write no commit or ref and keep the job.
    pub check_only: bool,
}

fn jobs_dir(repo: &Repo) -> Result<PathBuf, Error> {
    let d = state_dir(repo)?.join("jobs");
    fs::create_dir_all(&d)?;
    Ok(d)
}

fn job_dir(repo: &Repo, branch: &str) -> Result<PathBuf, Error> {
    Ok(jobs_dir(repo)?.join(slug(branch)))
}

/// The lock beside a job directory (`<slug>.lock`; never `with_extension`,
/// which would cut a branch name at its last dot).
fn job_lock(dir: &Path) -> PathBuf {
    let mut name = dir.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    dir.with_file_name(name)
}

/// The job for `branch`, if one exists.
pub fn load(repo: &Repo, branch: &str) -> Result<Option<Job>, Error> {
    let path = job_dir(repo, branch)?.join("job.json");
    match fs::read(&path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Every open job.
pub fn list(repo: &Repo) -> Result<Vec<Job>, Error> {
    let mut v = Vec::new();
    for e in fs::read_dir(jobs_dir(repo)?)? {
        let p = e?.path().join("job.json");
        if let Ok(b) = fs::read(&p)
            && let Ok(j) = serde_json::from_slice::<Job>(&b)
        {
            v.push(j);
        }
    }
    v.sort_by_key(|a| a.created_at);
    Ok(v)
}

/// The `resolve/` branch for a tip.
pub fn resolve_branch(branch: &str, tip: &Oid) -> String {
    format!("resolve/{}/{branch}", tip.short())
}

/// The branch a `resolve/<tip>/<branch>` resolution was made for.
pub fn resolution_of(name: &str) -> Option<&str> {
    let (tip, branch) = name.strip_prefix("resolve/")?.split_once('/')?;
    (tip.len() >= 7 && tip.bytes().all(|c| c.is_ascii_hexdigit()) && !branch.is_empty())
        .then_some(branch)
}

/// Starts a job for `branch` against the policy's target.
pub fn prepare(
    repo: &Repo,
    policy: &Policy,
    branch: &str,
    owner: &str,
    force: bool,
) -> Result<Prepared, Error> {
    start(repo, policy, branch, owner, force, false)
}

/// Like [`prepare`], but from the branch tip even when an earlier
/// resolution exists: finishing replaces that resolution.
pub fn redo(
    repo: &Repo,
    policy: &Policy,
    branch: &str,
    owner: &str,
    force: bool,
) -> Result<Prepared, Error> {
    start(repo, policy, branch, owner, force, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "one check after another before the job is written"
)]
fn start(
    repo: &Repo,
    policy: &Policy,
    branch: &str,
    owner: &str,
    force: bool,
    from_tip: bool,
) -> Result<Prepared, Error> {
    let dir = job_dir(repo, branch)?;
    let _lock = Lock::acquire(&job_lock(&dir), Duration::from_secs(30))?;
    let existing = load(repo, branch)?;
    if let Some(old) = &existing
        && !force
    {
        let idle = now() - last_activity(old);
        if old.owner != owner && idle < TAKEOVER {
            return Err(Error::Conflict(format!(
                "`{branch}` already has a job (owner `{}`, last touched {idle}s ago); finish or abort it, or take it over with force",
                old.owner
            )));
        }
        if edited(repo, old)? {
            return Err(Error::Conflict(format!(
                "`{branch}` already has a job with edits in {}; finish it, abort it, or start over with force (the edits are moved aside, not deleted)",
                old.work_dir().display()
            )));
        }
    }
    let tip = repo
        .ref_target(&branch_ref(branch)?)?
        .ok_or_else(|| Error::NotFound(format!("no branch `{branch}`")))?;
    let target_tip = repo
        .ref_target(&branch_ref(&policy.target)?)?
        .ok_or_else(|| Error::NotFound(format!("no branch `{}`", policy.target)))?;
    if repo.is_ancestor(&tip, &target_tip)? {
        return Ok(Prepared::AlreadyMerged);
    }
    let resolve_name = resolve_branch(branch, &tip);
    let resolve_ref = branch_ref(&resolve_name)?;
    // A branch named like a folder of the resolution's name (`resolve`)
    // would make saving it fail after the work is done: say so now.
    let mut prefix = String::new();
    let folders = resolve_name.rsplit_once('/').map_or("", |(dir, _)| dir);
    for part in folders.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if repo.ref_target(&branch_ref(&prefix)?)?.is_some() {
            return Err(Error::Invalid(format!(
                "a branch named `{prefix}` exists, so the resolution cannot be saved as `{resolve_name}`; rename it (`git branch -m {prefix} {prefix}-old`) and start again"
            )));
        }
    }
    let resolve_old = repo.ref_target(&resolve_ref)?;
    // Build on an earlier resolution of this tip, if it is one, unless
    // asked to start over.
    let ours = match &resolve_old {
        Some(r) if repo.is_ancestor(&tip, r)? => {
            if repo.is_ancestor(r, &target_tip)? {
                return Ok(Prepared::AlreadyMerged);
            }
            if from_tip { tip.clone() } else { r.clone() }
        }
        Some(_) if from_tip => tip.clone(),
        Some(r) => {
            return Err(Error::Conflict(format!(
                "`{resolve_name}` exists at {} and does not contain the branch tip; start over with redo (it is replaced when you finish)",
                r.short()
            )));
        }
        None => tip.clone(),
    };
    let merged = match merge_tree_styled(repo, &ours, &target_tip, "diff3")? {
        Err(NoMerge::Unrelated) => {
            return Err(Error::Conflict(if repo.is_shallow() {
                format!(
                    "`{branch}` has no common commit with {} in this shallow clone; fetch more history (`git fetch --unshallow`)",
                    policy.target
                )
            } else {
                format!("`{branch}` shares no history with {}", policy.target)
            }));
        }
        Ok(m) if m.clean => {
            return Ok(if ours == tip {
                Prepared::Clean
            } else {
                Prepared::Resolved {
                    resolution: resolve_name,
                }
            });
        }
        Ok(m) => m,
    };
    let merged_entries = refuse_too_big(repo, branch, &merged)?;
    // Only now, with a new job to write, does the old one go, and it goes
    // aside: whatever someone typed into it stays on disk. A folder with no
    // job.json (a crash before it was written) goes aside too: files are
    // only ever written into a folder this run made.
    if fs::symlink_metadata(&dir).is_ok() {
        set_aside(repo, &dir)?;
    }
    fs::create_dir(&dir)?;
    fs::create_dir(dir.join("work"))?;
    let labels = labels(branch, &ours, &policy.target, &target_tip);
    let preloaded = preload_blobs(repo, &merged_entries, &merged.conflicts, MAX_CONFLICT)?;
    for c in &merged.conflicts {
        let rel = safe_rel(&c.path)?;
        if c.editable()
            && let Some(entry) = merged_entries.get(&c.path)
        {
            let bytes = preloaded
                .get(&entry.oid)
                .and_then(Option::as_deref)
                .ok_or_else(|| too_big(branch, &[&c.path]))?;
            write_new(
                &dir,
                &Path::new("work").join(&rel),
                &relabel(bytes, &labels),
            )?;
        }
        for (side, stage) in [("base", &c.base), ("ours", &c.ours), ("theirs", &c.theirs)] {
            if let Some(stage) = stage.as_ref().filter(|s| s.mode.starts_with("100"))
                && let Some(bytes) = preloaded.get(&stage.oid).and_then(Option::as_deref)
            {
                write_new(&dir, &Path::new("sides").join(side).join(&rel), bytes)?;
            }
        }
    }
    let source_worktree_dirty = crate::map::branch_worktree_dirty_warning(repo, branch);
    let job = Job {
        branch: branch.to_owned(),
        tip,
        ours,
        target: policy.target.clone(),
        target_tip,
        resolve_ref,
        resolve_old,
        merged_tree: merged.tree,
        conflicts: merged.conflicts,
        dir: dir.clone(),
        owner: owner.to_owned(),
        created_at: now(),
        source_worktree_dirty,
    };
    write_atomic(&dir.join("job.json"), &serde_json::to_vec_pretty(&job)?)?;
    Ok(Prepared::Job { job: Box::new(job) })
}

/// Conflicted files bigger than this are not read into a job.
const MAX_CONFLICT: u64 = 64 << 20;

/// Pre-fetches the merged tree entries and all unique conflict blob bodies up
/// to `max` bytes in batched `ls-tree` + `cat-file --batch` calls.
fn preload_blobs(
    repo: &Repo,
    merged_entries: &HashMap<String, crate::git::TreeEntry>,
    conflicts: &[ConflictFile],
    max: u64,
) -> Result<HashMap<Oid, Option<Vec<u8>>>, Error> {
    let mut oids: Vec<&Oid> = Vec::new();
    let mut seen: HashSet<&Oid> = HashSet::new();
    for c in conflicts {
        if c.editable()
            && let Some(entry) = merged_entries.get(&c.path)
            && seen.insert(&entry.oid)
        {
            oids.push(&entry.oid);
        }
        for stage in [&c.base, &c.ours, &c.theirs].into_iter().flatten() {
            if !stage.is_submodule() && seen.insert(&stage.oid) {
                oids.push(&stage.oid);
            }
        }
    }
    let bodies = repo.blobs(&oids, max)?;
    Ok(oids.into_iter().cloned().zip(bodies).collect())
}

/// Refuses a merge with a conflicted file too big to read: the job would
/// hold an empty stand-in for it, and finishing would commit that. Returns the
/// batched merged-tree entries for editable conflicts so callers need not query
/// `ls-tree` again.
fn refuse_too_big(
    repo: &Repo,
    branch: &str,
    merged: &crate::MergeResult,
) -> Result<HashMap<String, crate::git::TreeEntry>, Error> {
    let editable_paths: Vec<String> = merged
        .conflicts
        .iter()
        .filter(|c| c.editable())
        .map(|c| c.path.clone())
        .collect();
    let entries = repo.tree_entries(&merged.tree, &editable_paths)?;
    let present: Vec<(&str, &Oid)> = merged
        .conflicts
        .iter()
        .filter(|c| c.editable())
        .filter_map(|c| entries.get(&c.path).map(|e| (c.path.as_str(), &e.oid)))
        .collect();
    let oids: Vec<&Oid> = present.iter().map(|(_, o)| *o).collect();
    let sizes = repo.object_sizes(&oids)?;
    let big: Vec<&str> = present
        .iter()
        .zip(&sizes)
        .filter(|(_, s)| s.as_ref().is_none_or(|(_, n)| *n > MAX_CONFLICT))
        .map(|((path, _), _)| *path)
        .collect();
    if big.is_empty() {
        Ok(entries)
    } else {
        Err(too_big(branch, &big))
    }
}

fn too_big(branch: &str, paths: &[&str]) -> Error {
    Error::Conflict(format!(
        "too big to resolve here (over 64 MiB with conflict markers): {}; merge the target into `{branch}` with git and resolve them there",
        clip(&paths.join(", "), 300)
    ))
}

/// How conflict markers name the two sides: `branch (1a2b3c4d)`.
fn labels(branch: &str, ours: &Oid, target: &str, target_tip: &Oid) -> [(String, String); 2] {
    [
        (
            ours.as_str().to_owned(),
            format!("{branch} ({})", ours.short()),
        ),
        (
            target_tip.as_str().to_owned(),
            format!("{target} ({})", target_tip.short()),
        ),
    ]
}

/// When anyone last wrote in the job: its creation or its newest work file.
fn last_activity(job: &Job) -> i64 {
    fn newest(dir: &Path, best: &mut i64) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let Ok(meta) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                newest(&e.path(), best);
            } else if let Ok(t) = meta.modified()
                && let Ok(d) = t.duration_since(std::time::UNIX_EPOCH)
            {
                *best = (*best).max(i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            }
        }
    }
    let mut best = job.created_at;
    newest(&job.work_dir(), &mut best);
    best
}

/// Whether any file in the job directory holds something `prepare` did not
/// write there.
fn edited(repo: &Repo, job: &Job) -> Result<bool, Error> {
    let seen = read_job_dir(&job.dir)?;
    Ok(!unsaved(
        &seen,
        &written_by_start(repo, job)?,
        &HashMap::new(),
        &job_paths(job),
    )
    .is_empty())
}

/// One file in a job directory as read: its size, when it was last
/// modified, and a hash of its bytes (of where it points, for a link).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    len: u64,
    modified: Option<std::time::SystemTime>,
    hash: u64,
}

fn hash_of(bytes: &[u8]) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = std::hash::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Every file under `dir` by its path relative to `dir`, as the system
/// spells it (never re-spelled as UTF-8). Links are not followed, and a
/// pipe or other special file is not opened. An error means some of it
/// could not be read.
fn read_job_dir(dir: &Path) -> Result<BTreeMap<PathBuf, Seen>, Error> {
    let mut out = BTreeMap::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        for e in fs::read_dir(dir.join(&rel))? {
            let e = e?;
            let rel = rel.join(e.file_name());
            let meta = fs::symlink_metadata(e.path())?;
            let kind = meta.file_type();
            if kind.is_dir() {
                todo.push(rel);
                continue;
            }
            let hash = if kind.is_file() {
                hash_of(&fs::read(e.path())?)
            } else if kind.is_symlink() {
                hash_of(fs::read_link(e.path())?.as_os_str().as_encoded_bytes())
            } else {
                0
            };
            out.insert(
                rel,
                Seen {
                    len: meta.len(),
                    modified: meta.modified().ok(),
                    hash,
                },
            );
        }
    }
    Ok(out)
}

/// Size and hash of each file `start` wrote into the job directory, by
/// path relative to it.
type Wrote = HashMap<PathBuf, (u64, u64)>;

/// What `start` wrote for `job`, worked out again from its objects.
fn written_by_start(repo: &Repo, job: &Job) -> Result<Wrote, Error> {
    let editable_paths: Vec<String> = job
        .conflicts
        .iter()
        .filter(|c| c.editable())
        .map(|c| c.path.clone())
        .collect();
    let merged_entries = repo.tree_entries(&job.merged_tree, &editable_paths)?;
    let preloaded = preload_blobs(repo, &merged_entries, &job.conflicts, MAX_CONFLICT)?;
    Ok(written_by_start_cached(job, &merged_entries, &preloaded))
}

/// What `start` wrote for `job`, computed from pre-fetched conflict blobs.
fn written_by_start_cached(
    job: &Job,
    merged_entries: &HashMap<String, crate::git::TreeEntry>,
    preloaded: &HashMap<Oid, Option<Vec<u8>>>,
) -> Wrote {
    let labels = labels(&job.branch, &job.ours, &job.target, &job.target_tip);
    let mut out = HashMap::new();
    let mut add = |rel: PathBuf, bytes: &[u8]| {
        out.insert(rel, (bytes.len() as u64, hash_of(bytes)));
    };
    for c in &job.conflicts {
        let Ok(rel) = safe_rel(&c.path) else {
            continue;
        };
        if c.editable()
            && let Some(entry) = merged_entries.get(&c.path)
            && let Some(bytes) = preloaded.get(&entry.oid).and_then(Option::as_deref)
        {
            add(Path::new("work").join(&rel), &relabel(bytes, &labels));
        }
        for (side, stage) in [("base", &c.base), ("ours", &c.ours), ("theirs", &c.theirs)] {
            if let Some(stage) = stage.as_ref().filter(|s| s.mode.starts_with("100"))
                && let Some(bytes) = preloaded.get(&stage.oid).and_then(Option::as_deref)
            {
                add(Path::new("sides").join(side).join(&rel), bytes);
            }
        }
    }
    out
}

/// Every path in a job directory that belongs to one of the job's
/// conflicts, written there or not: `work/<path>` and
/// `sides/{base,ours,theirs}/<path>`.
fn job_paths(job: &Job) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for c in &job.conflicts {
        let Ok(rel) = safe_rel(&c.path) else {
            continue;
        };
        out.insert(Path::new("work").join(&rel));
        for side in ["base", "ours", "theirs"] {
            out.insert(Path::new("sides").join(side).join(&rel));
        }
    }
    out
}

/// Whether `rel` is provably an editor's or merge tool's leftover of one of
/// the job's own files (`paths`) beside it: `<name>.orig`, `<name>~`,
/// `.<name>.swp` or `.<name>.swo`. Anything else, `.DS_Store` included,
/// may be work.
fn leftover_of_job_file(rel: &Path, paths: &HashSet<PathBuf>) -> bool {
    let (Some(dir), Some(name)) = (rel.parent(), rel.file_name().and_then(|n| n.to_str())) else {
        return false;
    };
    let of = |stem: Option<&str>| {
        stem.is_some_and(|stem| !stem.is_empty() && paths.contains(&dir.join(stem)))
    };
    of(name.strip_suffix(".orig"))
        || of(name.strip_suffix('~'))
        || of(name
            .strip_prefix('.')
            .and_then(|n| n.strip_suffix(".swp").or_else(|| n.strip_suffix(".swo"))))
}

/// Files in a job directory (as read, `seen`) that hold something saved
/// nowhere else: not what `start` wrote there (`wrote`), nor what a finish
/// committed (`committed`). Compared by their raw paths, so a name that is
/// not UTF-8 never passes for a conflict's. The job's own state (job.json,
/// the private index) aside, and an editor's leftover of one of the job's
/// own files (`paths`, see [`leftover_of_job_file`]); a file of the job is
/// never a leftover, whatever its name (`nginx.conf.orig`, `CHANGELOG~`).
/// A file the job wrote that is gone loses nothing.
fn unsaved(
    seen: &BTreeMap<PathBuf, Seen>,
    wrote: &Wrote,
    committed: &Wrote,
    paths: &HashSet<PathBuf>,
) -> Vec<String> {
    let own = |rel: &Path| rel == Path::new("job.json") || rel == Path::new("index");
    seen.iter()
        .filter(|(rel, _)| !own(rel))
        .filter(|(rel, _)| paths.contains(*rel) || !leftover_of_job_file(rel, paths))
        .filter(|(rel, s)| {
            let same = |m: &Wrote| m.get(*rel) == Some(&(s.len, s.hash));
            !same(wrote) && !same(committed)
        })
        .map(|(rel, _)| rel.display().to_string())
        .collect()
}

/// Files that changed, came or went between two reads of a job directory.
fn changed_between(
    before: &BTreeMap<PathBuf, Seen>,
    after: &BTreeMap<PathBuf, Seen>,
) -> Vec<String> {
    let paths: BTreeSet<&PathBuf> = before.keys().chain(after.keys()).collect();
    paths
        .into_iter()
        .filter(|p| before.get(*p) != after.get(*p))
        .map(|p| p.display().to_string())
        .collect()
}

/// A test's hook, run before a job directory is deleted.
type Hook = Box<dyn FnMut(&Path)>;

thread_local! {
    static BEFORE_DELETE: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// For tests: runs `f` with the job directory once its files were checked
/// and before it is moved and deleted (abort, finish), where an editor's
/// save could land. On this thread only.
#[doc(hidden)]
pub fn before_delete(f: impl FnMut(&Path) + 'static) {
    BEFORE_DELETE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

/// Deletes the job directory `dir` only when every file in it was saved
/// elsewhere (see [`unsaved`]) and nothing in it changed since it was read
/// (`seen`). It is moved aside first, so no save can land in it by its old
/// path, then read again right before the delete. Otherwise it stays,
/// moved aside: where, and the files that held unsaved work or changed.
fn delete_job(
    repo: &Repo,
    dir: &Path,
    job: Option<&Job>,
    seen: Result<&BTreeMap<PathBuf, Seen>, &Error>,
    committed: &Wrote,
    wrote_cached: Option<&Wrote>,
) -> Result<Option<(PathBuf, Vec<String>)>, Error> {
    let mut keep = match (job, seen) {
        (Some(job), Ok(seen)) => match wrote_cached {
            Some(wrote) => unsaved(seen, wrote, committed, &job_paths(job)),
            None => match written_by_start(repo, job) {
                Ok(wrote) => unsaved(seen, &wrote, committed, &job_paths(job)),
                Err(e) => vec![format!("(cannot tell what the job wrote: {e})")],
            },
        },
        (None, _) => vec!["(job.json cannot be read)".to_owned()],
        (_, Err(e)) => vec![format!("(cannot read the job directory: {e})")],
    };
    BEFORE_DELETE.with(|h| {
        if let Some(f) = h.borrow_mut().as_mut() {
            f(dir);
        }
    });
    let aside = set_aside(repo, dir)?;
    if let (true, Ok(seen)) = (keep.is_empty(), seen) {
        match read_job_dir(&aside) {
            Ok(now) => keep = changed_between(seen, &now),
            Err(e) => keep.push(format!("(cannot read it again: {e})")),
        }
        if keep.is_empty() {
            match fs::remove_dir_all(&aside) {
                Ok(()) => return Ok(None),
                Err(e) => keep.push(format!("(cannot delete it: {e})")),
            }
        }
    }
    Ok(Some((aside, keep)))
}

/// The files of a job directory moved aside (by [`abort`], `finish` or a
/// forced start) that hold work saved nowhere else.
pub fn unsaved_in(repo: &Repo, dir: &Path) -> Result<Vec<String>, Error> {
    let job: Job = serde_json::from_slice(&fs::read(dir.join("job.json"))?)?;
    Ok(unsaved(
        &read_job_dir(dir)?,
        &written_by_start(repo, &job)?,
        &HashMap::new(),
        &job_paths(&job),
    ))
}

/// Moves a job directory to `<state>/jobs-replaced/<slug>-<time>`.
fn set_aside(repo: &Repo, dir: &Path) -> Result<PathBuf, Error> {
    let aside = state_dir(repo)?.join("jobs-replaced");
    fs::create_dir_all(&aside)?;
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let mut n = 0;
    loop {
        let to = aside.join(format!("{name}-{}-{n}", now()));
        if !to.exists() {
            fs::rename(dir, &to)?;
            return Ok(to);
        }
        n += 1;
    }
}

/// What [`abort`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Aborted {
    /// There was no job.
    NoJob,
    /// The job had no edits; it is gone.
    Dropped,
    /// The job had edits: moved here, never deleted.
    SetAside { dir: PathBuf },
}

/// Drops the job for `branch`. A job with edits is moved aside instead:
/// an abort never deletes work.
pub fn abort(repo: &Repo, branch: &str) -> Result<Aborted, Error> {
    let dir = job_dir(repo, branch)?;
    let _lock = Lock::acquire(&job_lock(&dir), Duration::from_secs(30))?;
    if !dir.exists() {
        return Ok(Aborted::NoJob);
    }
    // Unreadable job state keeps everything.
    let job = load(repo, branch).ok().flatten();
    match delete_job(
        repo,
        &dir,
        job.as_ref(),
        read_job_dir(&dir).as_ref(),
        &HashMap::new(),
        None,
    )? {
        None => Ok(Aborted::Dropped),
        Some((dir, _)) => Ok(Aborted::SetAside { dir }),
    }
}

/// Checks the edited files and, when they pass, commits the resolution.
#[allow(clippy::too_many_lines, reason = "one check per pick, then one commit")]
pub fn finish(
    repo: &Repo,
    policy: &Policy,
    branch: &str,
    opts: &FinishOptions,
) -> Result<Finished, Error> {
    let dir = job_dir(repo, branch)?;
    let _lock = Lock::acquire(&job_lock(&dir), Duration::from_secs(30))?;
    let job =
        load(repo, branch)?.ok_or_else(|| Error::NotFound(format!("no job for `{branch}`")))?;
    let now_tip = repo.ref_target(&branch_ref(branch)?)?;
    if now_tip.as_ref() != Some(&job.tip) {
        return Err(Error::Conflict(format!(
            "`{branch}` moved from {} to {} since the job started; start over with `resolve start {branch} --force` (your edits are moved to jobs-replaced/, not deleted)",
            job.tip.short(),
            now_tip.as_ref().map_or("(deleted)", Oid::short)
        )));
    }
    checked_job(&job, branch, &dir)?;
    for p in opts.picks.keys() {
        match job
            .conflicts
            .iter()
            .find(|c| &c.path == p || c.shown_path() == p)
        {
            None => {
                return Err(Error::Invalid(format!(
                    "`{p}` is not one of the job's conflicts"
                )));
            }
            // No pick settles a file against a directory.
            Some(c) if c.kinds.contains(&ConflictKind::FileDirectory) => {
                return Err(Error::Invalid(format!(
                    "no pick settles this: {}",
                    file_directory_help(c, branch)
                )));
            }
            Some(_) => {}
        }
    }
    let work = job.work_dir();
    let extra = strays(&work, &job);
    if !extra.is_empty() {
        return Err(Error::Conflict(format!(
            "only the conflicted files in work/ are read back; these would not be saved: {}\nmove them out of {} (commit them to `{branch}` once the resolution lands), then finish again",
            clip(&extra.join(", "), 400),
            work.display()
        )));
    }
    let mut refusals = Vec::new();
    let mut entries = String::new();
    let mut lost = Vec::new();
    // Per file, the target's lines judged here that the train may take as
    // judged: kept other than word for word, or (accepted) dropped. A file
    // whose dropped version can't be read as lines (binary, huge) is listed
    // whole, accepted.
    let mut judged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut whole: BTreeSet<String> = BTreeSet::new();
    // Each work file read for the commit, as read: the job directory is
    // deleted at the end only if they still hold just that.
    let mut committed: Wrote = HashMap::new();
    let editable_paths: Vec<String> = job
        .conflicts
        .iter()
        .filter(|c| c.editable())
        .map(|c| c.path.clone())
        .collect();
    let merged_entries = repo.tree_entries(&job.merged_tree, &editable_paths)?;
    let preloaded = preload_blobs(repo, &merged_entries, &job.conflicts, MAX_CONFLICT)?;
    for c in &job.conflicts {
        if c.kinds.contains(&ConflictKind::FileDirectory) {
            refusals.push(file_directory_help(c, branch));
            continue;
        }
        let pick = opts
            .picks
            .get(&c.path)
            .copied()
            .or(c.editable().then_some(Pick::Edited));
        let Some(pick) = pick else {
            refusals.push(format!(
                "{}: needs a pick ({}; ours, theirs{})",
                c.path,
                c.labels().join(", "),
                if c.deleted_on_one_side() {
                    ", delete"
                } else {
                    ""
                }
            ));
            continue;
        };
        let zero = job.tip.zero_like();
        match pick {
            Pick::Ours | Pick::Theirs => {
                let stage = if pick == Pick::Ours {
                    &c.ours
                } else {
                    &c.theirs
                };
                match stage {
                    Some(s) => {
                        let _ = write!(entries, "{} {}\t{}\0", s.mode, s.oid, c.path);
                    }
                    None => {
                        let _ = write!(entries, "0 {zero}\t{}\0", c.path);
                    }
                }
                if pick == Pick::Ours
                    && let Some(theirs) = &c.theirs
                    && let Some((l, lines)) = lost_lines(
                        &preloaded,
                        c,
                        c.base.as_ref(),
                        theirs,
                        stage.as_ref(),
                        "target",
                    )
                {
                    accept_whole(opts.accept_drops, &c.path, lines, &mut judged, &mut whole);
                    lost.push(l);
                }
                // The branch's own work given up: said, never blocking.
                if pick == Pick::Theirs
                    && let Some(ours) = &c.ours
                {
                    lost.extend(
                        lost_lines(
                            &preloaded,
                            c,
                            c.base.as_ref(),
                            ours,
                            stage.as_ref(),
                            "branch",
                        )
                        .map(|(l, _)| l),
                    );
                }
            }
            Pick::Delete => {
                if !c.deleted_on_one_side() {
                    refusals.push(format!(
                        "{}: both sides kept this file; delete it only by picking a side that deleted it",
                        c.path
                    ));
                    continue;
                }
                let _ = write!(entries, "0 {zero}\t{}\0", c.path);
                // Deleting a file the target edited throws its edits away,
                // the same loss as picking ours over them.
                if let Some(theirs) = &c.theirs
                    && let Some((l, lines)) =
                        lost_lines(&preloaded, c, c.base.as_ref(), theirs, None, "target")
                {
                    accept_whole(opts.accept_drops, &c.path, lines, &mut judged, &mut whole);
                    lost.push(l);
                }
                if let Some(ours) = &c.ours {
                    lost.extend(
                        lost_lines(&preloaded, c, c.base.as_ref(), ours, None, "branch")
                            .map(|(l, _)| l),
                    );
                }
            }
            Pick::Edited => {
                let rel = safe_rel(&c.path)?;
                if !real_folders(&work, &rel) {
                    refusals.push(format!(
                        "{}: a folder on its path in the job directory is a link",
                        c.path
                    ));
                    continue;
                }
                let file = work.join(&rel);
                let meta = fs::symlink_metadata(&file);
                let bytes = match meta {
                    Ok(m) if m.file_type().is_file() => {
                        let mut opts = fs::OpenOptions::new();
                        opts.read(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt as _;
                            let flags = crate::snapshot::open_nofollow_nonblock_flags();
                            if flags != 0 {
                                opts.custom_flags(flags);
                            }
                        }
                        let mut f = opts.open(&file)?;
                        let fmeta = f.metadata()?;
                        if !fmeta.is_file() {
                            refusals.push(format!(
                                "{}: not a regular file in the job directory",
                                c.path
                            ));
                            continue;
                        }
                        let mut buf = Vec::new();
                        std::io::Read::read_to_end(&mut f, &mut buf)?;
                        buf
                    }
                    Ok(_) => {
                        refusals.push(format!(
                            "{}: not a regular file in the job directory",
                            c.path
                        ));
                        continue;
                    }
                    Err(_) => {
                        refusals.push(format!(
                            "{}: deleted; a resolution keeps every conflicted file (pick `delete` where one side deleted it)",
                            c.path
                        ));
                        continue;
                    }
                };
                committed.insert(
                    Path::new("work").join(safe_rel(&c.path)?),
                    (bytes.len() as u64, hash_of(&bytes)),
                );
                if let Some(problem) = leftover_markers(&preloaded, c, &bytes)? {
                    refusals.push(format!("{}: {problem}", c.path));
                    continue;
                }
                // An editor on Windows (or `core.autocrlf`) may save CRLF; a
                // file no side stored with CRs keeps LF, or every line
                // changes.
                // A side too big to read may have CRs: kept as saved.
                let lf_sides = matches!(sides_have_cr(&preloaded, c), Checked::Checked(false));
                let bytes =
                    if !is_utf16(&bytes) && bytes.windows(2).any(|w| w == b"\r\n") && lf_sides {
                        crlf_to_lf(&bytes)
                    } else {
                        bytes
                    };
                let oid = repo.ok_with(
                    &["hash-object", "-w", "--no-filters", "--stdin"],
                    &Opts {
                        stdin: Some(&bytes),
                        ..Opts::default()
                    },
                )?;
                let oid = Oid::parse(&String::from_utf8_lossy(&oid))?;
                // Three-way on the mode too: a side that changed it (the
                // target making a script executable, say) wins over one that
                // left it as it was.
                let mode = match (&c.base, &c.ours, &c.theirs) {
                    (Some(b), Some(o), Some(t)) if o.mode == b.mode => t.mode.as_str(),
                    // Both added it: executable if either side made it so.
                    (None, Some(_), Some(t)) if t.mode == "100755" => t.mode.as_str(),
                    (_, Some(o), _) => o.mode.as_str(),
                    (_, None, Some(t)) => t.mode.as_str(),
                    _ => "100644",
                };
                let mode = if mode.starts_with("100") {
                    mode
                } else {
                    "100644"
                };
                let _ = write!(entries, "{mode} {oid}\t{}\0", c.path);
                let j = hunk_losses(&merged_entries, &preloaded, c, &gate::text_of(&bytes))?;
                lost.extend(j.lost);
                let lines = judged.entry(c.path.clone()).or_default();
                lines.extend(j.excused);
                if opts.accept_drops {
                    lines.extend(j.dropped);
                }
            }
        }
    }
    // The job directory as of now: what the delete at the end must still
    // find there.
    let seen = read_job_dir(&dir);
    if !refusals.is_empty() {
        return Err(Error::Conflict(format!(
            "not resolved:\n  {}",
            refusals.join("\n  ")
        )));
    }
    let target_lost: Vec<&Lost> = lost.iter().filter(|l| l.side == "target").collect();
    if !target_lost.is_empty() && !opts.accept_drops {
        let detail: Vec<String> = target_lost
            .iter()
            .map(|l| l.describe(&job.target))
            .collect();
        return Err(Error::Conflict(format!(
            "the resolution drops work from {}:\n  {}\nkeep that work, or add `--accept-drops` if dropping it is right",
            job.target,
            detail.join("\n  ")
        )));
    }
    // The resolved tree: merge-tree's result with the conflicted paths
    // replaced, in a private index.
    let index = dir.join("index");
    let _ = fs::remove_file(&index);
    let env = vec![("GIT_INDEX_FILE", index.to_string_lossy().into_owned())];
    repo.ok_with(
        &["read-tree", job.merged_tree.as_str()],
        &Opts::index(&env, None),
    )?;
    repo.ok_with(
        &["update-index", "-z", "--index-info"],
        &Opts::index(&env, Some(entries.as_bytes())),
    )?;
    let tree = Oid::parse(&String::from_utf8_lossy(
        &repo.ok_with(&["write-tree"], &Opts::index(&env, None))?,
    ))?;
    let _ = fs::remove_file(&index);
    let resolved: Vec<String> = job.conflicts.iter().map(|c| c.path.clone()).collect();
    let name = resolve_branch(branch, &job.tip);
    let mut message = format!(
        "Merge {branch} into {}\n\nResolved by gitgo-merge resolve:\n",
        job.target
    );
    for p in &resolved {
        let _ = writeln!(message, "* {p}");
    }
    let _ = write!(
        message,
        "\nGitgo-Branch: {branch}\nGitgo-Tip: {}\nGitgo-Target: {}\n",
        job.tip, job.target_tip
    );
    if let Some(trailer) = policy.co_author.as_deref() {
        message = crate::policy::append_co_author_trailer(&message, trailer);
    }
    // The target first: when the train fast-forwards the target to this
    // commit, the target's first-parent history stays its own.
    let commit = repo.commit_tree(&tree, &[&job.target_tip, &job.ours], &message)?;
    // Checked as the commit it lands as, not its tree: the history and
    // message checks read the commits between the target and it, and a
    // tree has none.
    let problems = gate::check(repo, policy, &job.target_tip, &commit)?;
    if gate::blocks(&problems) {
        let first: Vec<String> = problems
            .iter()
            .filter(|p| p.severity == gate::Severity::Block)
            .map(|p| {
                format!(
                    "{} {}: {}",
                    p.code,
                    p.path.as_deref().unwrap_or(""),
                    p.detail
                )
            })
            .collect();
        return Err(Error::Conflict(format!(
            "the resolved merge fails checks:\n  {}",
            first.join("\n  ")
        )));
    }
    // What the train will see as dropped. The files resolved here were
    // judged hunk by hunk above: a line rewritten together with the other
    // side's, or joined into a longer line, is kept, and one dropped was
    // refused unless accepted. The train takes that judgment over its
    // coarser whole-line one; other files it still judges itself.
    // Out of time in git: nothing vouched, the train judges every line.
    let report = match drop::check(
        repo,
        &job.target_tip,
        &commit,
        &commit,
        Duration::from_secs(120),
    ) {
        Err(Error::Timeout(_)) => drop::DropReport {
            partial: true,
            ..drop::DropReport::default()
        },
        r => r?,
    };
    // Only lines judged here: a line the report lists that no hunk judged
    // (gone in the automatic merge, in a file not conflicted) is the
    // train's to judge.
    let vouched: BTreeMap<String, BTreeSet<String>> = report
        .by_path()
        .into_iter()
        .filter_map(|(path, lines)| {
            let lines: BTreeSet<String> = if whole.contains(&path) {
                if opts.accept_drops {
                    lines
                } else {
                    BTreeSet::new()
                }
            } else {
                let ok = judged.get(&path)?;
                lines.into_iter().filter(|l| ok.contains(l)).collect()
            };
            (!lines.is_empty()).then_some((path, lines))
        })
        .collect();
    // A resolution built on an earlier one keeps what that one had
    // accepted (below); what is left the train holds the result for.
    let builds_on = job.resolve_old.as_ref() == Some(&job.ours);
    let prior = if builds_on {
        Holds::load(repo)?
            .accepted_drops
            .get(&name)
            .cloned()
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut train_holds: Vec<Lost> = report
        .files
        .iter()
        .filter_map(|f| {
            let ok = |l: &String| {
                vouched.get(&f.path).is_some_and(|v| v.contains(l))
                    || prior.get(&f.path).is_some_and(|v| v.contains(l))
            };
            let left: Vec<String> = f.lines.iter().filter(|l| !ok(l)).cloned().collect();
            // Lines past the listing limit are never vouched for.
            let unlisted = f.count.saturating_sub(f.lines.len());
            (!left.is_empty() || unlisted > 0).then(|| Lost {
                path: f.path.clone(),
                side: "target".into(),
                count: left.len() + unlisted,
                sample: left.into_iter().take(5).collect(),
                whole: None,
            })
        })
        .collect();
    train_holds.extend(report.unchecked.iter().map(|p| Lost {
        path: p.clone(),
        side: "target".into(),
        count: 1,
        sample: Vec::new(),
        whole: Some("binary or too big for the drop check".into()),
    }));
    // A check alone saves nothing: the commit is only an object, for a
    // look (`git show`), that `git gc` prunes.
    if opts.check_only {
        return Ok(Finished {
            commit,
            branch: name,
            resolved,
            problems,
            lost,
            train_holds,
            drops_unread: report.partial,
            kept: None,
            unsaved: Vec::new(),
        });
    }
    if !repo.update_ref_cas(
        &job.resolve_ref,
        &commit,
        job.resolve_old.as_ref(),
        "gitgo-merge: resolve",
    )? {
        if repo.ref_target(&job.resolve_ref)? == job.resolve_old {
            return Err(crate::train::stuck_ref(repo, &job.resolve_ref));
        }
        return Err(Error::Conflict(format!(
            "`{name}` changed while the job ran; start over with `resolve start {branch} --force` (your edits are moved to jobs-replaced/, not deleted)"
        )));
    }
    // Line by line, as the train will see them, for this commit. A later
    // resolution built on this one keeps it and is judged only on what it
    // drops itself; one started over (`--redo`) starts with nothing.
    Holds::update(repo, |h| {
        if !builds_on {
            h.accepted_drops.remove(&name);
            h.accepted_at.remove(&name);
        }
        if !vouched.is_empty() {
            let entry = h.accepted_drops.entry(name.clone()).or_default();
            for (path, lines) in vouched {
                entry.entry(path).or_default().extend(lines);
            }
        }
        if h.accepted_drops.contains_key(&name) {
            h.accepted_at.insert(name.clone(), commit.clone());
        }
    })?;
    // The resolution is saved: from here an error only keeps the folder.
    let wrote = written_by_start_cached(&job, &merged_entries, &preloaded);
    let (kept, unsaved) = match delete_job(
        repo,
        &dir,
        Some(&job),
        seen.as_ref(),
        &committed,
        Some(&wrote),
    ) {
        Ok(None) => (None, Vec::new()),
        Ok(Some((aside, files))) => (Some(aside), files),
        Err(e) => (Some(dir.clone()), vec![format!("(cannot delete it: {e})")]),
    };
    Ok(Finished {
        commit,
        branch: name,
        resolved,
        problems,
        lost,
        train_holds,
        drops_unread: report.partial,
        kept,
        unsaved,
    })
}

/// What to do about a file on one side and a directory on the other: no
/// pick keeps both, and git's stand-in name (`conf~<id>`) must never land.
pub fn file_directory_help(c: &ConflictFile, branch: &str) -> String {
    format!(
        "`{}` is a file on one side and a directory on the other; rename one of them on {branch}, commit, and run the train again",
        c.display_path()
    )
}

/// Whether any side stores the file with carriage returns; not checked
/// when a side is too big to read.
fn sides_have_cr(preloaded: &HashMap<Oid, Option<Vec<u8>>>, c: &ConflictFile) -> Checked<bool> {
    for s in [&c.base, &c.ours, &c.theirs].into_iter().flatten() {
        match side_bytes(preloaded, s) {
            Checked::Checked(b) if b.contains(&b'\r') => return Checked::Checked(true),
            Checked::Checked(_) => {}
            Checked::NotChecked(why) => return Checked::NotChecked(why),
        }
    }
    Checked::Checked(false)
}

/// A conflict side's bytes; not checked (never read as empty) when over
/// [`MAX_CONFLICT`].
fn side_bytes<'a>(preloaded: &'a HashMap<Oid, Option<Vec<u8>>>, s: &Stage) -> Checked<&'a [u8]> {
    match preloaded.get(&s.oid).and_then(Option::as_deref) {
        Some(b) => Checked::Checked(b),
        None => Checked::not_checked(format!(
            "a side is over {} MiB, too big to judge here; merge the target in with git and resolve it there",
            MAX_CONFLICT >> 20
        )),
    }
}

/// Whether `bytes` look like UTF-16 text (byte-order mark, or nine in ten
/// code units in the first 4 KiB have one NUL and one non-NUL byte).
fn is_utf16(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return true;
    }
    let head = &bytes[..bytes.len().min(4096) & !1];
    let units = head.len() / 2;
    if units < 8 {
        return false;
    }
    let low = head
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|p| p[0] != 0 && p[1] == 0)
        .count();
    let high = head
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|p| p[0] == 0 && p[1] != 0)
        .count();
    low * 10 >= units * 9 || high * 10 >= units * 9
}

fn is_binary_bytes(bytes: &[u8]) -> bool {
    !is_utf16(bytes) && bytes.iter().take(8000).any(|b| *b == 0)
}

/// A conflict side as text (none: empty), or why it was not read.
fn side_text(preloaded: &HashMap<Oid, Option<Vec<u8>>>, s: Option<&Stage>) -> Checked<String> {
    match s {
        Some(s) => side_bytes(preloaded, s).map(|b| gate::text_of(b).into_owned()),
        None => Checked::Checked(String::new()),
    }
}

/// Markers left in a resolved file, or a `=======` neither side had.
fn leftover_markers(
    preloaded: &HashMap<Oid, Option<Vec<u8>>>,
    c: &ConflictFile,
    bytes: &[u8],
) -> Result<Option<String>, Error> {
    if is_binary_bytes(bytes) {
        return Ok(Some("binary content in a text conflict".into()));
    }
    let text = gate::text_of(bytes);
    let raw_utf8 = is_utf16(bytes).then(|| String::from_utf8_lossy(bytes));
    // Per kind of marker line: how many the sides account for (each side's
    // own, both sides' added ones together: two new setext headings keep
    // two `=======` lines). More than that is a marker left behind.
    let kinds: [MarkerKind; 4] = [
        ("<<<<<<<", |l| is_marker(l, '<')),
        (">>>>>>>", |l| is_marker(l, '>')),
        ("|||||||", |l| is_marker(l, '|')),
        ("=======", |l| l == "======="),
    ];
    let count =
        |t: &str, f: fn(&str) -> bool| t.lines().filter(|l| f(l.trim_end_matches('\r'))).count();
    let mut sides = Vec::new();
    for s in [&c.base, &c.ours, &c.theirs] {
        match side_text(preloaded, s.as_ref()) {
            Checked::Checked(t) => sides.push(t),
            Checked::NotChecked(why) => return Ok(Some(why)),
        }
    }
    let [b, o, t]: [String; 3] = sides
        .try_into()
        .map_err(|_| Error::Invalid("three sides".into()))?;
    for (name, f) in kinds {
        let (nb, no, nt) = (count(&b, f), count(&o, f), count(&t, f));
        let allowed = (no + nt).saturating_sub(nb).max(no).max(nt);
        for candidate in std::iter::once(text.as_ref()).chain(raw_utf8.as_deref()) {
            if count(candidate, f) > allowed {
                let at = candidate
                    .lines()
                    .position(|l| f(l.trim_end_matches('\r')))
                    .map_or(0, |n| n + 1);
                return Ok(Some(format!(
                    "a `{name}` conflict marker left behind (line {at}; more than the sides have)"
                )));
            }
        }
    }
    Ok(None)
}

/// What [`hunk_losses`] made of one file.
#[derive(Debug, Default)]
struct Judged {
    /// Lines lost, by side.
    lost: Vec<Lost>,
    /// The target's lines kept other than word for word: joined into a
    /// longer line, touched up, or rewritten together with the branch's.
    excused: BTreeSet<String>,
    /// The target's lines dropped.
    dropped: BTreeSet<String>,
}

/// Lines a resolution wrote (in neither side) between two anchors, with
/// their words and look-alikes worked out once.
/// The lines are their code only: a comment (`// audit.record()`, or one
/// after the code) keeps nothing and rewrites nothing.
struct Place<'a> {
    lines: Vec<&'a str>,
    /// Each line's words outside strings.
    word_sets: Vec<HashSet<String>>,
    /// Each line's words, strings too.
    all_words: Vec<HashSet<String>>,
    /// The comments on every line there, written or not.
    notes: HashSet<&'a str>,
    /// Keys set to a plain value there (`timeout = 50`).
    keys: HashSet<&'a str>,
    look: drop::LookAlikes<'a>,
}

/// How a side's new line fared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// There as often as wanted.
    Kept,
    /// Joined into a longer line or touched up where it was.
    Changed,
    Missing,
}

/// What a resolution of an editable conflict loses, judged hunk by hunk on
/// the `diff3` file `prepare` wrote:
///
/// * a hunk resolved by keeping the branch's lines while the target's new
///   lines vanished is "keep my side": the target's lines are lost;
/// * a target line rewritten together with the branch's (neither side kept,
///   and a line written in the hunk's place shares a word with it) is kept;
/// * a line outside the hunks (merged automatically) that the target added
///   and the resolution deleted is lost.
///
/// Only lines written in a hunk's (or line's) place in the result speak for
/// it: the nearest lines around it that occur once in the marked file and
/// once in the result bound that place. A line written for another hunk
/// excuses nothing here.
///
/// The same for the branch's lines, reported (`side: "branch"`) but never
/// blocking. Generated files (lock files, snapshots) are not judged, as the
/// train's drop check does not judge them.
#[allow(
    clippy::too_many_lines,
    reason = "places, then each side's lines outside and inside the hunks"
)]
fn hunk_losses(
    merged_entries: &HashMap<String, crate::git::TreeEntry>,
    preloaded: &HashMap<Oid, Option<Vec<u8>>>,
    c: &ConflictFile,
    result: &str,
) -> Result<Judged, Error> {
    if drop::skip_path(&c.path) {
        return Ok(Judged::default());
    }
    let Some(entry) = merged_entries.get(&c.path) else {
        return Ok(Judged::default());
    };
    // Too big to read is never "nothing lost": the finish is refused.
    let refuse = |why: String| Error::Conflict(format!("not resolved:\n  {}: {why}", c.path));
    let Some(marked) = preloaded.get(&entry.oid).and_then(Option::as_deref) else {
        return Err(refuse(format!(
            "over {} MiB with conflict markers, too big to judge here",
            MAX_CONFLICT >> 20
        )));
    };
    let read = |s: &Option<Stage>| -> Result<String, Error> {
        side_text(preloaded, s.as_ref())
            .into_result()
            .map_err(refuse)
    };
    let (base, ours, theirs) = (read(&c.base)?, read(&c.ours)?, read(&c.theirs)?);
    let marked = gate::text_of(marked);
    let (context, hunks) = split_hunks(&marked, &base, &theirs);
    let syn = comments::syntax(&c.path);
    let rlines: Vec<&str> = result.lines().map(|l| l.trim_end_matches('\r')).collect();
    let (rcode, rkeys) = comments::read(&rlines, &syn);
    // The syntax of the code each result line is in (a markup file's
    // `<script>`), by its code.
    let r_syn: HashMap<&str, comments::Syntax> = comments::regions(&c.path, &rlines)
        .into_iter()
        .zip(&rcode)
        .filter_map(|(s, code)| Some((code.as_str(), s?)))
        .collect();
    let rc = counts(result);
    // Every version's lines by their code, spaces aside: a line kept only
    // in a comment (a `/* */` or docstring around it, a trailing one) is not
    // kept, and one re-indented or re-spaced is.
    let (b_lines, bk) = keyed(&base, &syn);
    let (o_lines, ok) = keyed(&ours, &syn);
    let (t_lines, tk) = keyed(&theirs, &syn);
    let b_kc = keys_and_code(&b_lines);
    // A line reflowed over lines counts as the line (see `keyed`), at the
    // row its run starts.
    let rjoins = comments::joined(&rlines, &rcode, &rkeys, &syn);
    let mut rk: HashMap<&str, usize> = HashMap::new();
    for k in rkeys.iter().chain(rjoins.iter().map(|(_, _, k, _)| k)) {
        *rk.entry(k.as_str()).or_insert(0) += 1;
    }
    // Rows of the result with this key, joined runs too.
    let mut rows: HashMap<&str, Vec<usize>> = HashMap::new();
    for (row, k) in rkeys
        .iter()
        .enumerate()
        .chain(rjoins.iter().map(|(row, _, k, _)| (*row, k)))
    {
        rows.entry(k.as_str()).or_default().push(row);
    }
    let rows_of = |k: &str| -> &[usize] { rows.get(k).map_or(&[], Vec::as_slice) };
    // Runs that are a line reflowed: they, not their first lines, are what
    // was written there.
    let reflows: Vec<&comments::Run> = rjoins
        .iter()
        .filter(|(from, _, _, code)| comments::reflowed(&rcode[*from], code, &syn))
        .collect();
    let mut code_of: HashMap<&str, &str> = HashMap::new();
    let mut key_of: HashMap<&str, &str> = HashMap::new();
    for (l, c, k) in t_lines.iter().chain(&o_lines).chain(&b_lines) {
        code_of.entry(*l).or_insert(c.as_str());
        key_of.entry(*l).or_insert(k.as_str());
    }
    // A side's line as code.
    let code = |l: &str| -> String {
        let l = l.trim_end_matches('\r');
        code_of
            .get(l)
            .map_or_else(|| l.trim().to_owned(), |c| (*c).to_owned())
    };
    // A side's line's key, where it stands in that side's file.
    let key = |l: &str| -> String {
        let l = l.trim_end_matches('\r');
        key_of.get(l).map_or_else(
            || comments::key(l, &code(l), false, &syn),
            |k| (*k).to_owned(),
        )
    };
    // A line of a long string, judged only against such lines: code
    // wrapped in a string is not code kept.
    let strung = |l: &str| key(l).starts_with('"');
    let side_keys: HashSet<&str> = ok.keys().chain(tk.keys()).map(String::as_str).collect();
    // Anchors: lines outside the hunks that occur once in the marked file
    // and once in the result, at their place in the result.
    let mc = counts(&marked);
    let once: HashMap<&str, usize> = rlines
        .iter()
        .enumerate()
        .filter(|(_, l)| rc.get(*l) == Some(&1))
        .map(|(i, l)| (*l, i))
        .collect();
    let anchor: Vec<Option<usize>> = context
        .iter()
        .map(|l| {
            if meaningful(l) && mc.get(l) == Some(&1) {
                once.get(l).copied()
            } else {
                None
            }
        })
        .collect();
    // before[k]: the last anchor in context[..k]; after[k]: the first in
    // context[k..].
    let mut before = vec![None; context.len() + 1];
    for k in 0..context.len() {
        before[k + 1] = anchor[k].or(before[k]);
    }
    let mut after = vec![None; context.len() + 1];
    for k in (0..context.len()).rev() {
        after[k] = anchor[k].or(after[k + 1]);
    }
    // A place between two anchors. Anchors out of order (a block moved)
    // leave no place: nothing written can be told apart as this hunk's, so
    // nothing excuses a line there.
    let places: RefCell<HashMap<(usize, usize, bool), std::rc::Rc<Place<'_>>>> =
        RefCell::new(HashMap::new());
    let place = |lo: Option<usize>, hi: Option<usize>, strings: bool| {
        let (start, end) = (lo.map_or(0, |p| p + 1), hi.unwrap_or(rlines.len()));
        let (start, end) = if start <= end { (start, end) } else { (0, 0) };
        if let Some(p) = places.borrow().get(&(start, end, strings)) {
            return p.clone();
        }
        // Written here: code in neither side's version, spaces and comments
        // aside (a side's line re-indented, or given a trailing comment, is
        // that side's line kept, not an edit of the other's), nor the
        // base's (`VERIFY_SSL = False` back over both sides' values is no
        // rewrite). Code, or lines of long strings.
        // A line that opens a run (`audit_export_event(`) is no line by
        // itself: the run, joined, is.
        let written = |k: &str| {
            !side_keys.contains(k) && !bk.contains_key(k) && k.starts_with('"') == strings
        };
        let local_run_starts: HashSet<usize> = reflows
            .iter()
            .filter(|(from, to, _, _)| start <= *from && *to <= end)
            .map(|(from, _, _, _)| *from)
            .collect();
        let lines: Vec<&str> = (start..end)
            .filter(|i| {
                !rcode[*i].is_empty() && !local_run_starts.contains(i) && written(&rkeys[*i])
            })
            .map(|i| rcode[i].as_str())
            .chain(
                reflows
                    .iter()
                    .filter(|(from, to, k, _)| start <= *from && *to <= end && written(k))
                    .map(|(_, _, _, code)| code.as_str()),
            )
            .collect();
        // Comments here: after code, or a whole line.
        let notes: HashSet<&str> = (start..end)
            .filter_map(|i| {
                rlines[i]
                    .trim()
                    .strip_prefix(rcode[i].as_str())
                    .map(str::trim)
            })
            .filter(|n| !n.is_empty())
            .collect();
        // Words outside strings: a message naming a call is not the call.
        let word_sets: Vec<HashSet<String>> = lines
            .iter()
            .map(|r| words(&comments::bare(r, &syn)).map(str::to_owned).collect())
            .collect();
        let all_words: Vec<HashSet<String>> = lines
            .iter()
            .map(|r| words(r).map(str::to_owned).collect())
            .collect();
        let keys: HashSet<&str> = lines.iter().filter_map(|r| scalar_key(r)).collect();
        let look = drop::LookAlikes::new(&lines);
        let p = std::rc::Rc::new(Place {
            lines,
            word_sets,
            all_words,
            notes,
            keys,
            look,
        });
        places.borrow_mut().insert((start, end, strings), p.clone());
        p
    };
    // Comparisons are budgeted: past the budget nothing more counts as
    // kept, and no rewrite is excused (below), so a line is reported lost
    // rather than waved through.
    let budget = std::cell::Cell::new(FUZZY_BUDGET);
    let exhausted = std::cell::Cell::new(false);
    let spend = |n: usize| {
        let left = budget.get();
        budget.set(left.saturating_sub(n));
        exhausted.set(exhausted.get() || left < n);
        left >= n
    };
    // Result lines that end their block (a Rust tail value).
    let r_last = comments::last_in_block(&rcode);
    // Words on many lines of the result say nothing about a rewrite (`err`
    // on every Go line, a `config` passed everywhere).
    let mut line_freq: HashMap<&str, usize> = HashMap::new();
    for l in &rlines {
        for w in words(l).collect::<HashSet<_>>() {
            *line_freq.entry(w).or_insert(0) += 1;
        }
    }
    let common = (rlines.len() / 20).max(4);
    // A string holding the line is a message about it, not the line.
    let quoted = |holder: &str, part: &str| {
        holder.contains(part) && !comments::holds_as_code(holder, part, &syn)
    };
    // Rewritten together with the other side's: one line written there
    // (its code, outside strings) holds at least half of the line's telling
    // words, those not in the hunk's base and not common in the file.
    // Not weakened, or turned round only as the other side's own version
    // of the line (`others`: the line it made of the same base line) turns
    // it.
    let weak = |t: &str, r: &str, exact: bool, others: Others<'_>| {
        let line_syn = r_syn.get(r.trim()).copied().unwrap_or(syn);
        comments::weakened_by_neither(t, r, &line_syn, exact, r_last.contains(r.trim()), others)
    };
    let rewritten = |p: &Place<'_>,
                     base_words: &HashSet<&str>,
                     line_anchors: &[String],
                     l: &str,
                     others: Others<'_>| {
        if exhausted.get() || p.lines.is_empty() || !spend(p.lines.len()) {
            return false;
        }
        let t = code(l);
        let outside = comments::bare(&t, &syn);
        let code_words: HashSet<&str> = words(&outside).collect();
        let mine: HashSet<&str> = words(&t)
            .filter(|w| !base_words.contains(w) && line_freq.get(w).copied().unwrap_or(0) <= common)
            .collect();
        // Its code words carry on as code and its string words (a query's
        // new column) as text, at least half of each: a log message with
        // the target's `"admin"` is no rewrite of `require_role(user,
        // "admin")`, nor is another query in the same `cur.execute(.., (uid,))`
        // one of `DELETE FROM sessions`.
        let (as_code, as_text): (Vec<&str>, Vec<&str>) =
            mine.iter().copied().partition(|w| code_words.contains(w));
        let half = |n: usize, of: usize| of == 0 || n * 2 >= of;
        // The other side's version of the line with every new code word
        // kept is that side's line, not one rewritten with it: then this
        // line's code words must all be kept too (`client.send(payload, {
        // timeout, retries })` drops the target's `signed(payload)`).
        let other_words = std::cell::OnceCell::new();
        let others_kept = |ws: &HashSet<String>| {
            other_words
                .get_or_init(|| {
                    others()
                        .iter()
                        .map(|o| {
                            words(&comments::bare(o, &syn))
                                .filter(|w| !base_words.contains(w))
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .collect::<Vec<_>>()
                })
                .iter()
                .any(|o| o.iter().all(|w| ws.contains(w)))
        };
        let carried = !mine.is_empty()
            && p.word_sets
                .iter()
                .zip(&p.all_words)
                .zip(&p.lines)
                .any(|((ws, all), r)| {
                    let kept = as_code.iter().filter(|w| ws.contains(**w)).count();
                    let anchors_kept = anchors_preserved_count(&outside, r, line_anchors, &syn);
                    !comments::has_dead_guard(r, &syn)
                        && !weak(&t, r, false, others)
                        && half(anchors_kept, line_anchors.len())
                        && (kept == as_code.len()
                            || (half(kept, as_code.len()) && !others_kept(ws)))
                        && half(
                            as_text.iter().filter(|w| all.contains(**w)).count(),
                            as_text.len(),
                        )
                });
        // A plain value changed on the same key (`timeout = 45` and
        // `timeout = 60` made `timeout = 50`) is a rewrite too; a command or
        // an expression replaced is not, and a weakened or boolean-flipped
        // scalar (`verify_tls = true` turned into `verify_tls = false`, or
        // `verify_tls = !skip` turned into `verify_tls = skip`) is never
        // accepted.
        carried
            || scalar_key_val(&t).is_some_and(|(k, old_v)| {
                p.keys.contains(k)
                    && p.lines.iter().any(|r| {
                        scalar_key_val(r).is_some_and(|(rk, new_v)| {
                            rk == k
                                && !scalar_bool_flipped(old_v, new_v)
                                && !comments::has_dead_guard(r, &syn)
                                && !weak(&t, r, false, others)
                        })
                    })
            })
    };
    // Kept whole inside a longer line written there (two sides' edits
    // joined into one): as code, or with every word of the line's code in
    // one written line (`v1 feature text, target text` keeps
    // `v1 target text`). A side's own longer line
    // (`request_timeout_ms: 5000,` over `timeout_ms: 5000,`) keeps nothing,
    // and neither does a commented-out or quoted copy.
    let inside = |p: &Place<'_>, l: &str, others: Others<'_>| {
        let t = code(l);
        if t.is_empty() || p.lines.is_empty() || !spend(p.lines.len()) {
            return false;
        }
        let outside = comments::bare(&t, &syn);
        let mine: Vec<&str> = words(&outside).collect();
        // Every word of its strings too: the same call with another value
        // (`headers["Referrer-Policy"]` for `headers["X-Frame-Options"]`)
        // keeps nothing.
        let text: Vec<&str> = words(&t).collect();
        p.lines
            .iter()
            .zip(&p.word_sets)
            .zip(&p.all_words)
            .any(|((r, ws), all)| {
                *r != t
                    && ((r.contains(t.as_str()) && comments::holds_as_code(r, &t, &syn))
                        || (mine.len() >= 2
                            && mine.iter().all(|w| ws.contains(*w))
                            && text.iter().all(|w| all.contains(*w))
                            && code_words_kept(&mine, &comments::bare(r, &syn))))
                    && !comments::has_dead_guard(r, &syn)
                    && !commented_out(r, &t)
                    && !weak(&t, r, false, others)
            })
    };
    // Touched up: a look-alike written there that keeps the words the line
    // added to the base line it was made of (`added_of`, read only for a
    // look-alike). Without them it is that base line, or the other side's
    // version of it, touched up.
    let edited = |p: &Place<'_>, l: &str, added_of: Others<'_>, others: Others<'_>| {
        let t = code(l);
        let added = std::cell::OnceCell::new();
        // Every word of the line must survive in the look-alike, not only
        // the added ones: `current_period_end` in place of
        // `current_period_start` is a replacement, not a touch-up. Code words
        // must survive as code (outside string literals) so a string-literal
        // look-alike cannot masquerade as the code it dropped.
        let outside = comments::bare(&t, &syn);
        let line_code_words: Vec<&str> = words(&outside).collect();
        let code_set: HashSet<&str> = line_code_words.iter().copied().collect();
        let line_str_words: Vec<&str> = words(&t).filter(|w| !code_set.contains(w)).collect();
        !t.is_empty()
            && !p.lines.is_empty()
            && spend(p.lines.len())
            && p.look.of(&t).iter().any(|w| {
                let w_bare = comments::bare(w, &syn);
                !commented_out(w, &t)
                    && !quoted(w, &t)
                    && !comments::has_dead_guard(w, &syn)
                    && !weak(&t, w, true, others)
                    && code_words_kept(&line_code_words, &w_bare)
                    && line_str_words.iter().all(|x| words(w).any(|y| y == *x))
                    && added.get_or_init(added_of).iter().all(|a| {
                        if code_set.contains(a.as_str()) {
                            words(&w_bare).any(|x| x == a)
                        } else {
                            words(w).any(|x| x == a)
                        }
                    })
            })
    };
    // Kept as often as both sides together have it, by code: a copy
    // elsewhere in the file does not stand in for the one this side added
    // here. A line both sides added in the same hunk is one line, wanted
    // once.
    let present = |l: &str, shared: bool| {
        let k = key(l);
        let n = |c: &HashMap<String, usize>| c.get(&k).copied().unwrap_or(0);
        let want = (n(&ok) + n(&tk))
            .saturating_sub(n(&bk))
            .saturating_sub(usize::from(shared))
            .max(1);
        rk.get(k.as_str()).copied().unwrap_or(0) >= want
    };
    // A key kept as often as both sides together have it.
    let present_key = |k: &str| {
        let n = |c: &HashMap<String, usize>| c.get(k).copied().unwrap_or(0);
        let want = (n(&ok) + n(&tk)).saturating_sub(n(&bk)).max(1);
        rk.get(k).copied().unwrap_or(0) >= want
    };
    let mut judged = Judged::default();
    let mut ck: HashMap<String, usize> = HashMap::new();
    for l in &context {
        *ck.entry(key(l)).or_insert(0) += 1;
    }
    // Keys of the result's lines, each line by itself.
    let r_lines_keyed: HashSet<&str> = rkeys.iter().map(String::as_str).collect();
    // Result lines that stand once in it, by key: where they are.
    let r_once: HashMap<&str, usize> = rkeys
        .iter()
        .enumerate()
        .filter(|(_, k)| rk.get(k.as_str()) == Some(&1))
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    // Each result row's brackets: opened less closed, and the lowest the
    // count goes along it (`} else {` closes one before it opens one).
    let shape: Vec<(i64, i64)> = rcode.iter().map(|code| brackets(code, &syn)).collect();
    let r_rows: Vec<Row> = rlines
        .iter()
        .zip(&rcode)
        .zip(&shape)
        .map(|((l, c), s)| (indent(l), c.is_empty(), *s))
        .collect();
    // A section header (`[server.admin]`), in a file made of sections (a
    // `[…]` line in code is a list or an attribute).
    let sections = comments::has_sections(&c.path);
    let header = |x: usize| sections && section_header(rlines[x], &rcode[x]);
    // The section each result row is in: the row of its nearest header
    // above. And how often each header's text stands in the result.
    let r_sections = sections_of(
        rlines.iter().copied().zip(rcode.iter().map(String::as_str)),
        sections,
    );
    let mut r_headers: HashMap<&str, usize> = HashMap::new();
    for x in (0..rlines.len()).filter(|x| header(*x)) {
        *r_headers.entry(rcode[x].trim()).or_insert(0) += 1;
    }
    // YAML: a key's place is the keys it is under.
    let yaml = c.path.ends_with(".yml") || c.path.ends_with(".yaml");
    // A line that opens a block a line at indent `at` is not in: a line
    // just above it is in whichever block comes before it (`[server.public]`,
    // or `def preview():` under a body line). An attribute or decorator
    // above a method is the method's.
    let opens = |x: usize, at: usize| {
        let code = rcode[x].trim();
        header(x) || ((code.ends_with('{') || code.ends_with(':')) && indent(rlines[x]) < at)
    };
    // Whether going over the rows of `span` leaves or enters a block, for
    // a line at indent `at`: a dedent below it, a section header, a
    // bracket closed that was open before the span or left open after it.
    // A whole block in between (`if a { … }`) is neither.
    let crosses = |span: std::ops::Range<usize>, at: usize| {
        let (depth, low, out) = passage(&r_rows, span.clone(), at);
        out || low < 0 || depth != 0 || span.into_iter().any(header)
    };
    for (side, sk, s_lines, other_lines, other_k, label) in [
        (Side::Theirs, &tk, &t_lines, &o_lines, &ok, "target"),
        (Side::Ours, &ok, &o_lines, &t_lines, &tk, "branch"),
    ] {
        // The other side's new or edited lines, for the declaration it
        // edited (`def export(request, fmt="csv"):` for `def
        // export(request):`).
        let other_new: Vec<&str> = other_lines
            .iter()
            .filter(|(_, c, k)| !c.is_empty() && !bk.contains_key(k))
            .map(|(_, c, _)| c.trim())
            .collect();
        let other_look = drop::LookAlikes::new(&other_new);
        // Each file's keys and code, for pairing a line with its version in
        // another (`drop::pair_line`).
        let s_kc = keys_and_code(s_lines);
        let o_kc = keys_and_code(other_lines);
        // The other side's version of a base line it no longer has
        // (`name = "a-cli"` for `name = "a"`), by row in its file.
        let other_of_base = |b: usize| drop::pair_line(&b_kc, &o_kc, b);
        // The same for this side's line at `x`, a line of the base's.
        let other_version = |x: usize| -> Option<&str> {
            let k = &s_lines[x].2;
            if bk.get(k) != Some(&1) || other_k.contains_key(k) {
                return None;
            }
            let b = b_kc.0.iter().position(|bkey| bkey == k)?;
            other_of_base(b).map(|o| other_lines[o].2.as_str())
        };
        // This side's own file: lines that stand once in it and once in the
        // result, where they are in the result.
        let s_anchor: Vec<Option<usize>> = s_lines
            .iter()
            .map(|(l, _, k)| {
                if meaningful(l) && sk.get(k) == Some(&1) {
                    r_once.get(k.as_str()).copied()
                } else {
                    None
                }
            })
            .collect();
        // This side's runs of lines read as one (a call over lines).
        let s_runs = {
            let raw: Vec<&str> = s_lines.iter().map(|(l, _, _)| *l).collect();
            let code: Vec<String> = s_lines.iter().map(|(_, c, _)| c.clone()).collect();
            let keys: Vec<String> = s_lines.iter().map(|(_, _, k)| k.clone()).collect();
            comments::joined(&raw, &code, &keys, &syn)
        };
        // This side's rows read for blocks, and the section each is in.
        let s_rows: Vec<Row> = s_lines
            .iter()
            .map(|(l, c, _)| (indent(l), c.is_empty(), brackets(c, &syn)))
            .collect();
        let s_sections = sections_of(s_lines.iter().map(|(l, c, _)| (*l, c.as_str())), sections);
        let mut s_headers: HashMap<&str, usize> = HashMap::new();
        for (l, c, _) in s_lines.as_slice() {
            if sections && section_header(l, c) {
                *s_headers.entry(c.trim()).or_insert(0) += 1;
            }
        }
        // The same section: a header of the same text, and when that text
        // repeats (Cargo's `[[bin]]`), the same table: one of the other
        // lines that stand once in this side's file there too (`name =
        // "a"`), or with none, the same count of such headers above.
        // Whether the result's rows `there` are the same table, list item
        // or document as this side's rows `mine` (around its line at
        // `pos`): they hold one of the lines that stand once in this side's
        // file and still somewhere in the result; with none such (the other
        // side renamed the bin), by `nth`, its count among those alike.
        let same_scope = |pos: usize,
                          mine: std::ops::Range<usize>,
                          there: std::ops::Range<usize>,
                          nth: &dyn Fn() -> bool| {
            let there: HashSet<&str> = rkeys[there].iter().map(String::as_str).collect();
            let mut marks = mine
                .clone()
                .filter(|x| *x != pos && !s_lines[*x].1.is_empty())
                .map(|x| s_lines[x].2.as_str())
                .filter(|k| sk.get(*k) == Some(&1) && rk.get(*k).copied().unwrap_or(0) > 0)
                .peekable();
            if marks.peek().is_some() {
                return marks.any(|k| there.contains(k));
            }
            // Its own lines gone because the other side changed them (it
            // renamed the bin): the other side's versions of them, where the
            // result has those. Distances to other tables cannot tell a bin
            // it renamed from one it put next to it, so with none paired,
            // the place is not vouched for.
            let changed: Vec<usize> = mine
                .filter(|x| *x != pos && !s_lines[*x].1.is_empty())
                .filter(|x| {
                    let k = &s_lines[*x].2;
                    sk.get(k) == Some(&1) && bk.contains_key(k) && !other_k.contains_key(k)
                })
                .collect();
            if changed.is_empty() {
                return nth();
            }
            changed
                .iter()
                .filter_map(|x| other_version(*x))
                .filter(|k| rk.get(*k).copied().unwrap_or(0) > 0)
                .any(|k| there.contains(k))
        };
        let same_section = |pos: usize, row: usize| {
            let (hs, hr) = (s_sections[pos], r_sections[row]);
            let text_s = hs.map(|x| s_lines[x].1.trim());
            let text_r = hr.map(|x| rcode[x].trim());
            if text_s != text_r {
                return false;
            }
            let (Some(hs), Some(hr), Some(text)) = (hs, hr, text_s) else {
                return true;
            };
            if s_headers.get(text) == Some(&1) && r_headers.get(text) == Some(&1) {
                return true;
            }
            let side_end = (hs + 1..s_lines.len())
                .find(|x| section_header(s_lines[*x].0, &s_lines[*x].1))
                .unwrap_or(s_lines.len());
            let r_end = (hr + 1..rlines.len())
                .find(|x| header(*x))
                .unwrap_or(rlines.len());
            // With its own lines gone (the other side renamed the bin): by
            // the tables around it that are still found, as many tables
            // away (a new `[[bin]]` above it does not shift it).
            let neighbours = || {
                let s_heads: Vec<usize> = (0..s_lines.len())
                    .filter(|x| s_sections[*x] == Some(*x) && s_lines[*x].1.trim() == text)
                    .collect();
                let r_heads: Vec<usize> = (0..rlines.len())
                    .filter(|x| r_sections[*x] == Some(*x) && rcode[*x].trim() == text)
                    .collect();
                let (Some(i_s), Some(i_r)) = (
                    s_heads.iter().position(|h| *h == hs),
                    r_heads.iter().position(|h| *h == hr),
                ) else {
                    return false;
                };
                // Where this side's `j`th such table is in the result, by a
                // line that stands once in this side's file.
                let found = |j: usize| {
                    let h = s_heads[j];
                    let end = (h + 1..s_lines.len())
                        .find(|x| s_sections[*x] == Some(*x))
                        .unwrap_or(s_lines.len());
                    (h + 1..end)
                        .filter(|x| !s_lines[*x].1.is_empty())
                        .map(|x| s_lines[x].2.as_str())
                        .filter(|k| sk.get(*k) == Some(&1))
                        .find_map(|k| rows_of(k).first().and_then(|row| r_sections[*row]))
                        .and_then(|at| r_heads.iter().position(|h2| *h2 == at))
                };
                let up = (0..i_s).rev().find_map(|j| found(j).map(|r| (j, r)));
                let down = (i_s + 1..s_heads.len()).find_map(|j| found(j).map(|r| (j, r)));
                if up.is_none() && down.is_none() {
                    return i_s == i_r;
                }
                up.is_none_or(|(j, r)| i_r.checked_sub(r) == Some(i_s - j))
                    && down.is_none_or(|(j, r)| r.checked_sub(i_r) == Some(j - i_s))
            };
            same_scope(pos, hs + 1..side_end, hr + 1..r_end, &neighbours)
        };
        // YAML: the same keys above it (`updates:` / `- package-ecosystem:
        // npm`), and where those repeat, the same list item or document
        // (`---`): one holding a line that stands once in this side's
        // item (`directory: /web`, `kind: Deployment`).
        let s_pairs: Vec<(&str, &str)> = s_lines.iter().map(|(l, c, _)| (*l, c.as_str())).collect();
        let r_pairs: Vec<(&str, &str)> = rlines
            .iter()
            .copied()
            .zip(rcode.iter().map(String::as_str))
            .collect();
        // With the same keys above it, this decides; with others, the
        // spans around it do (the other side renamed a key above).
        let same_yaml = |pos: usize, row: usize| {
            let (sp, rp) = (yaml_rows(&s_pairs, pos), yaml_rows(&r_pairs, row));
            if sp.len() != rp.len() {
                return None;
            }
            // Under the same keys, or under the other side's versions of
            // keys it changed (a step it renamed), not another's.
            for (&x, &y) in sp.iter().zip(&rp) {
                if s_pairs[x].1.trim() == r_pairs[y].1.trim() {
                    continue;
                }
                let gone = rk.get(s_lines[x].2.as_str()).copied().unwrap_or(0) == 0;
                if !(gone && other_version(x) == Some(rkeys[y].as_str())) {
                    return Some(false);
                }
            }
            let (ds, dr) = (document(&s_pairs, pos), document(&r_pairs, row));
            let docs = |p: &[(&str, &str)]| p.iter().filter(|(_, c)| c.trim() == "---").count();
            if (docs(&s_pairs) > 0 || docs(&r_pairs) > 0)
                && !same_scope(pos, ds.1.clone(), dr.1.clone(), &|| ds.0 == dr.0)
            {
                return Some(false);
            }
            let (Some(ps), Some(pr)) = (parent(&s_pairs, pos), parent(&r_pairs, row)) else {
                return Some(true);
            };
            let text = s_pairs[ps].1.trim();
            let many = |p: &[(&str, &str)]| p.iter().filter(|(_, c)| c.trim() == text).count() > 1;
            if !many(&s_pairs) && !many(&r_pairs) {
                return Some(true);
            }
            // Counted within its document: documents may be reordered.
            let nth = |p: &[(&str, &str)], at: usize| {
                p[document(p, at).1.start..at]
                    .iter()
                    .filter(|(l, c)| c.trim() == text && indent(l) == indent(p[at].0))
                    .count()
            };
            Some(same_scope(
                pos,
                ps..scope_end(&s_pairs, ps),
                pr..scope_end(&r_pairs, pr),
                &|| nth(&s_pairs, ps) == nth(&r_pairs, pr),
            ))
        };
        // The declaration a decorator or attribute at `from - 1` belongs
        // to: the next line of code that is not one too.
        let s_raw: Vec<&str> = s_lines.iter().map(|(l, _, _)| *l).collect();
        let mut s_from = 0usize;
        let target = matches!(side, Side::Theirs);
        let mut gone: BTreeSet<String> = BTreeSet::new();
        let mut excused: BTreeSet<String> = BTreeSet::new();
        let mut rewrites: BTreeSet<String> = BTreeSet::new();
        // Outside the hunks: lines this side added that the resolution
        // deleted, unless joined into a line written in their place.
        let mut seen = HashSet::new();
        for (k, l) in context.iter().enumerate() {
            if !meaningful(l) || !seen.insert(*l) {
                continue;
            }
            let lk = key(l);
            let at = |m: &HashMap<String, usize>| m.get(&lk).copied().unwrap_or(0);
            if at(sk) > at(&bk) && rk.get(lk.as_str()).copied().unwrap_or(0) < at(&ck) {
                if inside(&place(before[k], after[k + 1], strung(l)), l, &Vec::new) {
                    excused.insert(l.trim().to_owned());
                } else {
                    gone.insert(l.trim().to_owned());
                }
            }
        }
        // Inside: the other side kept, this side's new lines gone.
        for h in &hunks {
            let places = [
                place(before[h.at], after[h.at], false),
                place(before[h.at], after[h.at], true),
            ];
            let p_of = |l: &str| &places[usize::from(strung(l))];
            // Where the hunk's lines belong: between the anchors around it,
            // or by the lines each stood by in its own side's file (below).
            // A line of this side's found only elsewhere in the file (main's
            // check written into another function) is not kept there. Imports
            // may be sorted anywhere.
            let (lo, hi) = (
                before[h.at].map_or(0, |p| p + 1),
                after[h.at].unwrap_or(rlines.len()),
            );
            let (mine, other) = match side {
                Side::Theirs => (&h.theirs, &h.ours),
                Side::Ours => (&h.ours, &h.theirs),
            };
            // Where this side's lines of the hunk stand in its own file.
            let s_at = find_block(s_lines, mine, s_from);
            if let Some(found) = s_at {
                s_from = found + mine.len();
            }
            // Kept with the lines it stood by in its own file: after the
            // nearest such line above it, or before the nearest below, going
            // through the same blocks between as in its own file
            // (`check_auth` kept in the `export()` the other side moved, or
            // put just above `let a = load(ctx);`, or main's new `else`
            // branch kept after the other side's line; not written into
            // `preview()`, nor moved above `} else {` into the `if`). In a
            // file of sections, in the same `[section]`. With its lines not
            // found in its own file: in the hunk's place, with no block
            // between it and the hunk's top or bottom. A line at `within`
            // in this side's lines of the hunk, by key `k`, at indent `own`.
            let due_at = |within: usize, k: &str, own: usize| {
                let Some(block) = s_at else {
                    return rows_of(k).iter().take(16).any(|&row| {
                        let at = indent(rlines[row]);
                        lo <= row
                            && row < hi
                            && (!crosses(lo..row, at)
                                || (!crosses(row + 1..hi, at)
                                    && (hi >= rlines.len() || !opens(hi, at))))
                    });
                };
                let pos = block + within;
                if sections {
                    return rows_of(k)
                        .iter()
                        .take(16)
                        .any(|&row| same_section(pos, row));
                }
                let above = (0..pos).rev().find_map(|i| s_anchor[i].map(|r| (i, r)));
                let below = (pos + 1..s_anchor.len()).find_map(|i| s_anchor[i].map(|r| (i, r)));
                // A decorator or attribute (`@login_required`,
                // `#[requires_admin]`) goes with the declaration under it:
                // on the same one as in its own file, where the result has it.
                let decl = attaches(s_lines[pos].0)
                    .then(|| decl_below(&s_rows, &s_raw, pos))
                    .flatten();
                // A YAML key (not a list item) may stand anywhere among the
                // keys it is under.
                let mapping = yaml && !s_lines[pos].0.trim_start().starts_with('-');
                rows_of(k).iter().take(16).any(|&row| {
                    let at = indent(rlines[row]);
                    // Where the other side edited the declaration, on its
                    // version (`def export(request, fmt="csv"):`, the same
                    // name or a look-alike it wrote), not on another.
                    if let Some(d) = decl {
                        let here = decl_below(&r_rows, &rlines, row);
                        let mine = s_lines[d].1.trim();
                        let on = if rk.get(s_lines[d].2.as_str()).copied().unwrap_or(0) > 0 {
                            here.map(|x| rcode[x].trim()) == Some(mine)
                        } else {
                            here.is_some_and(|x| {
                                let theirs = rcode[x].trim();
                                !sk.contains_key(&rkeys[x])
                                    && ((head(mine).len() > 3 && head(theirs) == head(mine))
                                        || other_look.of(mine).contains(&theirs))
                            })
                        };
                        if !on {
                            return false;
                        }
                    }
                    if mapping && let Some(placed) = same_yaml(pos, row) {
                        return placed;
                    }
                    // Hoisted up out of a block the other side wrapped
                    // around it (main's check put above feat's new `if`):
                    // earlier, and no longer under a condition. Only out of
                    // blocks the other side opened.
                    let hoisted = above.is_some_and(|(s, r)| {
                        let (d, low, out) = passage(&r_rows, row + 1..r + 1, at);
                        row < r
                            && passage(&s_rows, s + 1..pos, own) == (0, 0, false)
                            && !out
                            && low >= 0
                            && d > 0
                            && (row + 1..=r).all(|x| shape[x].0 <= 0 || !sk.contains_key(&rkeys[x]))
                    });
                    let after = match above {
                        Some((s, r)) => {
                            r < row
                                && passage(&r_rows, r + 1..row, at)
                                    == passage(&s_rows, s + 1..pos, own)
                        }
                        None => passage(&r_rows, 0..row, at) == passage(&s_rows, 0..pos, own),
                    };
                    let before = match below {
                        Some((s, r)) => {
                            row < r
                                && !opens(r, at)
                                && passage(&r_rows, row + 1..r, at)
                                    == passage(&s_rows, pos + 1..s, own)
                        }
                        None => {
                            passage(&r_rows, row + 1..r_rows.len(), at)
                                == passage(&s_rows, pos + 1..s_rows.len(), own)
                        }
                    };
                    at >= own && (after || before || hoisted)
                })
            };
            // Each of this side's lines of the hunk: where it first stands.
            let mut within_of: HashMap<&str, usize> = HashMap::new();
            for (n, m) in mine.iter().enumerate() {
                within_of.entry(*m).or_insert(n);
            }
            let where_due = |l: &str| {
                declaration(l)
                    || within_of
                        .get(l)
                        .is_some_and(|within| due_at(*within, &key(l), indent(l)))
            };
            // This side's runs within the hunk, by the lines they cover: a
            // call reflowed over lines, or a block the result may write on
            // one line (`if (x) { return -1; }`).
            let mut covering: Vec<Vec<&comments::Run>> = vec![Vec::new(); mine.len()];
            if let Some(block) = s_at {
                for run in &s_runs {
                    let (from, to, k, code) = run;
                    if *from >= block
                        && *to <= block + mine.len()
                        && (comments::reflowed(&s_lines[*from].1, code, &syn)
                            || r_lines_keyed.contains(k.as_str()))
                    {
                        covering[from - block..to - block]
                            .iter_mut()
                            .for_each(|c| c.push(run));
                    }
                }
            }
            // A line of a run of this side's that the result joined into
            // one line (main's call over four lines written on one), kept
            // as often as wanted and where due.
            let joined_kept = |l: &str| {
                let (Some(block), Some(within)) = (s_at, within_of.get(l)) else {
                    return false;
                };
                covering[*within].iter().any(|(from, _, k, _)| {
                    present_key(k) && due_at(from - block, k, indent(s_lines[*from].0))
                })
            };
            let base: HashSet<&str> = h.base.iter().copied().collect();
            let base_words: HashSet<&str> = h.base.iter().flat_map(|b| words(b)).collect();
            let new_mine: Vec<&str> = mine
                .iter()
                .copied()
                .filter(|l| meaningful(l) && !base.contains(l))
                .collect();
            let new_other: Vec<&str> = other
                .iter()
                .copied()
                .filter(|l| meaningful(l) && !base.contains(l))
                .collect();
            // Both sides' new lines, by code: one both added is shared.
            let (mine_set, other_set): (HashSet<String>, HashSet<String>) = (
                new_mine.iter().map(|l| key(l)).collect(),
                new_other.iter().map(|l| key(l)).collect(),
            );
            let shared = |l: &str| {
                let k = key(l);
                mine_set.contains(&k) && other_set.contains(&k)
            };
            // The other side's version of the base line this side's line at
            // `within` was made of: a check it turned round there may stay
            // turned round (`if not user.is_active: …` with this side's new
            // argument). None for a line this side wrote new.
            let others = |within: usize| -> Vec<String> {
                let Some(block) = s_at else {
                    return Vec::new();
                };
                let Some(b) = drop::pair_line(&s_kc, &b_kc, block + within) else {
                    return Vec::new();
                };
                if other_k.contains_key(&b_kc.0[b]) {
                    return Vec::new();
                }
                other_of_base(b)
                    .map(|o| vec![other_lines[o].1.clone()])
                    .unwrap_or_default()
            };
            let others_of = |l: &str| {
                let within = within_of.get(l).copied();
                move || within.map_or_else(Vec::new, &others)
            };
            // The words this side's line added to the base line it was made
            // of (`items`, `data` in `sub.items.data[0].start` for
            // `sub.start`). None for a line this side wrote new.
            let added = |l: &str| -> Vec<String> {
                let (Some(block), Some(within)) = (s_at, within_of.get(l)) else {
                    return Vec::new();
                };
                let Some(b) = drop::pair_line(&s_kc, &b_kc, block + within) else {
                    return Vec::new();
                };
                let was: HashSet<&str> = words(&b_kc.1[b]).collect();
                words(&code(l))
                    .filter(|w| !was.contains(w))
                    .map(str::to_owned)
                    .collect()
            };
            // Only a comment added to a line (`x = 1  # TODO` over the base's
            // `x = 1`, while the other side made it `x = 2`): kept when the
            // comment is.
            let base_keys: HashSet<String> = h.base.iter().map(|b| key(b)).collect();
            let note_kept = |l: &str| {
                let c = code(l);
                if c.is_empty() || !base_keys.contains(&key(l)) {
                    return false;
                }
                let Some(note) = l.trim().strip_prefix(c.as_str()).map(str::trim) else {
                    return false;
                };
                words(note).next().is_some() && p_of(l).notes.contains(note)
            };
            let fate = |l: &str| {
                if (present(l, shared(l)) && where_due(l)) || note_kept(l) || joined_kept(l) {
                    Fate::Kept
                } else if inside(p_of(l), l, &others_of(l))
                    || edited(p_of(l), l, &|| added(l), &others_of(l))
                {
                    Fate::Changed
                } else {
                    Fate::Missing
                }
            };
            let fates: Vec<(&str, Fate)> = new_mine.iter().map(|l| (*l, fate(l))).collect();
            // Most of the other side's lines kept as they were: "keep my
            // side", not a rewrite of both. Otherwise each missing line of
            // this side is rewritten if one line written in the hunk's place
            // carries its telling words on (the other side's line touched
            // up to take this side's change counts), and lost if not.
            let missing = fates.iter().any(|(_, f)| *f == Fate::Missing);
            let kept_other = missing
                && !new_other.is_empty()
                && new_other.iter().filter(|l| present(l, shared(l))).count() * 2
                    >= new_other.len();
            // In a multi-line hunk, base code words unique to a single base
            // line and still kept by the other side (e.g. `current_period_start`
            // vs `current_period_end`) anchor each line so resolving line 1
            // cannot mask deleting or silently dropping line 2.
            let unique_base_anchors: HashSet<String> = if missing && !kept_other {
                let mut base_word_lines: HashMap<String, usize> = HashMap::new();
                let mut code_bearing_base = 0usize;
                for b in &h.base {
                    let c = code(b);
                    let outside = comments::bare(&c, &syn);
                    let ws: HashSet<String> = words(&outside).map(str::to_owned).collect();
                    if !ws.is_empty() {
                        code_bearing_base += 1;
                        for w in ws {
                            *base_word_lines.entry(w).or_insert(0) += 1;
                        }
                    }
                }
                if code_bearing_base >= 2 {
                    let other_code_words: HashSet<String> = other
                        .iter()
                        .flat_map(|o| {
                            let c = code(o);
                            words(&comments::bare(&c, &syn))
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .collect();
                    base_word_lines
                        .into_iter()
                        .filter(|(w, n)| *n == 1 && other_code_words.contains(w))
                        .map(|(w, _)| w)
                        .collect()
                } else {
                    HashSet::new()
                }
            } else {
                HashSet::new()
            };
            let anchors_of = |l: &str| -> Vec<String> {
                if unique_base_anchors.is_empty() {
                    return Vec::new();
                }
                let c = code(l);
                let outside = comments::bare(&c, &syn);
                let mut seen = HashSet::new();
                words(&outside)
                    .filter(|w| unique_base_anchors.contains(*w) && seen.insert(*w))
                    .map(str::to_owned)
                    .collect()
            };
            // When both sides modified the same base lines and neither side was
            // kept verbatim, check if the aggregate text written in the hunk's
            // place preserves delta tokens added over `h.base` by BOTH sides
            // (without filtering high-frequency file words like `data`).
            let hunk_delta = (missing
                && !kept_other
                && !exhausted.get()
                && !h.base.is_empty()
                && !new_mine.is_empty()
                && !new_other.is_empty())
            .then(|| {
                let base_code_words: HashSet<String> = h
                    .base
                    .iter()
                    .flat_map(|b| {
                        let c = code(b);
                        words(&comments::bare(&c, &syn))
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .collect();
                let base_all_words: HashSet<String> = h
                    .base
                    .iter()
                    .flat_map(|b| words(&code(b)).map(str::to_owned).collect::<Vec<_>>())
                    .collect();
                let extract_delta = |lines: &[&str]| -> (HashSet<String>, HashSet<String>) {
                    let mut code_d = HashSet::new();
                    let mut text_d = HashSet::new();
                    for line in lines {
                        let c = code(line);
                        let outside = comments::bare(&c, &syn);
                        let line_code: HashSet<String> =
                            words(&outside).map(str::to_owned).collect();
                        for w in &line_code {
                            if !base_code_words.contains(w) {
                                code_d.insert(w.clone());
                            }
                        }
                        for w in words(&c) {
                            if !base_all_words.contains(w) && !line_code.contains(w) {
                                text_d.insert(w.to_owned());
                            }
                        }
                    }
                    (code_d, text_d)
                };
                let (mine_code_d, mine_text_d) = extract_delta(&new_mine);
                let (other_code_d, other_text_d) = extract_delta(&new_other);
                (
                    base_code_words,
                    base_all_words,
                    mine_code_d,
                    mine_text_d,
                    other_code_d,
                    other_text_d,
                )
            });
            let combined_from_both =
                |p: &Place<'_>, line_anchors: &[String], l: &str, others: Others<'_>| -> bool {
                    let Some((
                        base_code_words,
                        base_all_words,
                        mine_code_d,
                        mine_text_d,
                        other_code_d,
                        other_text_d,
                    )) = hunk_delta.as_ref()
                    else {
                        return false;
                    };
                    if exhausted.get()
                        || p.lines.is_empty()
                        || !spend(p.lines.len())
                        || (mine_code_d.is_empty() && mine_text_d.is_empty())
                        || (other_code_d.is_empty() && other_text_d.is_empty())
                    {
                        return false;
                    }
                    let agg_code: HashSet<&str> = p
                        .word_sets
                        .iter()
                        .flat_map(|ws| ws.iter().map(String::as_str))
                        .collect();
                    let agg_all: HashSet<&str> = p
                        .all_words
                        .iter()
                        .flat_map(|ws| ws.iter().map(String::as_str))
                        .collect();
                    // Every new code word kept as code; half of those in strings.
                    let preserved_in = |pool_code: &HashSet<&str>,
                                        pool_all: &HashSet<&str>,
                                        code_d: &HashSet<String>,
                                        text_d: &HashSet<String>|
                     -> bool {
                        let code_kept = code_d.iter().all(|w| pool_code.contains(w.as_str()));
                        let text_ok = text_d.is_empty()
                            || text_d
                                .iter()
                                .filter(|w| pool_all.contains(w.as_str()))
                                .count()
                                * 2
                                >= text_d.len();
                        code_kept && text_ok
                    };
                    if !preserved_in(&agg_code, &agg_all, mine_code_d, mine_text_d)
                        || !preserved_in(&agg_code, &agg_all, other_code_d, other_text_d)
                    {
                        return false;
                    }
                    // Check this specific line's own delta tokens too so a multi-line
                    // hunk cannot silently drop a separate statement.
                    let t = code(l);
                    let outside = comments::bare(&t, &syn);
                    let line_code_words: HashSet<String> =
                        words(&outside).map(str::to_owned).collect();
                    let line_code_d: HashSet<String> = line_code_words
                        .iter()
                        .filter(|w| !base_code_words.contains(*w))
                        .cloned()
                        .collect();
                    let line_text_d: HashSet<String> = words(&t)
                        .filter(|w| !base_all_words.contains(*w) && !line_code_words.contains(*w))
                        .map(str::to_owned)
                        .collect();
                    if line_code_d.is_empty() && line_text_d.is_empty() {
                        // Never vacuously excuse a line that added no new words
                        // over the hunk base: require every non-common code word
                        // to survive intact on a single written line without
                        // weakening or a dead guard.
                        let non_common: Vec<&str> = line_code_words
                            .iter()
                            .map(String::as_str)
                            .filter(|w| line_freq.get(w).copied().unwrap_or(0) <= common)
                            .collect();
                        if non_common.is_empty() {
                            return false;
                        }
                        return p.lines.iter().zip(&p.word_sets).any(|(r, ws)| {
                            let all_anchors_present =
                                anchors_preserved_count(&outside, r, line_anchors, &syn) * 2
                                    >= line_anchors.len();
                            all_anchors_present
                                && non_common.iter().all(|w| ws.contains(*w))
                                && !comments::has_dead_guard(r, &syn)
                                && !weak(&t, r, false, others)
                        });
                    }
                    let mut relevant: Vec<(&str, &HashSet<String>)> = Vec::new();
                    if line_anchors.is_empty() {
                        if !preserved_in(&agg_code, &agg_all, &line_code_d, &line_text_d) {
                            return false;
                        }
                        for ((r, ws), all) in p.lines.iter().zip(&p.word_sets).zip(&p.all_words) {
                            if line_code_d.iter().any(|w| ws.contains(w.as_str()))
                                || line_text_d.iter().any(|w| all.contains(w.as_str()))
                            {
                                relevant.push((r, ws));
                            }
                        }
                    } else {
                        // Exclude lines that belong solely to a sibling base line
                        // (e.g. `current_period_start`) when verifying this line's
                        // tokens (`current_period_end`), while keeping shared setup
                        // lines like `const item = subscription.items.data[0];`.
                        let sibling_anchors: HashSet<&str> = unique_base_anchors
                            .iter()
                            .map(String::as_str)
                            .filter(|w| !line_anchors.iter().any(|a| a == w))
                            .collect();
                        let mut rel_code: HashSet<&str> = HashSet::new();
                        let mut rel_all: HashSet<&str> = HashSet::new();
                        for ((r, ws), all) in p.lines.iter().zip(&p.word_sets).zip(&p.all_words) {
                            let has_mine = line_anchors.iter().any(|w| ws.contains(w.as_str()));
                            let has_sibling = sibling_anchors.iter().any(|w| ws.contains(*w));
                            if has_mine || !has_sibling {
                                rel_code.extend(ws.iter().map(String::as_str));
                                rel_all.extend(all.iter().map(String::as_str));
                                relevant.push((r, ws));
                            }
                        }
                        let anchors_kept = line_anchors
                            .iter()
                            .filter(|w| rel_code.contains(w.as_str()))
                            .count();
                        if anchors_kept * 2 < line_anchors.len()
                            || !preserved_in(&rel_code, &rel_all, &line_code_d, &line_text_d)
                        {
                            return false;
                        }
                    }
                    if relevant.is_empty()
                        || relevant
                            .iter()
                            .any(|(r, _)| comments::has_dead_guard(r, &syn))
                    {
                        return false;
                    }
                    let mut check_words: Vec<&str> = line_code_words
                        .iter()
                        .map(String::as_str)
                        .filter(|w| line_freq.get(w).copied().unwrap_or(0) <= common)
                        .collect();
                    if check_words.is_empty() {
                        check_words = line_code_words.iter().map(String::as_str).collect();
                    }
                    relevant.iter().any(|(r, ws)| {
                        let corresponds = if line_anchors.is_empty() {
                            check_words.is_empty()
                                || check_words.iter().filter(|w| ws.contains(**w)).count() * 2
                                    >= check_words.len()
                        } else {
                            anchors_preserved_count(&outside, r, line_anchors, &syn) * 2
                                >= line_anchors.len()
                        };
                        corresponds && !weak(&t, r, false, others)
                    })
                };
            for (l, f) in fates {
                match f {
                    Fate::Kept => {}
                    Fate::Changed => {
                        excused.insert(l.trim().to_owned());
                    }
                    Fate::Missing if !kept_other => {
                        let la = anchors_of(l);
                        if rewritten(p_of(l), &base_words, &la, l, &others_of(l))
                            || combined_from_both(p_of(l), &la, l, &others_of(l))
                        {
                            rewrites.insert(l.trim().to_owned());
                        } else {
                            gone.insert(l.trim().to_owned());
                        }
                    }
                    Fate::Missing => {
                        gone.insert(l.trim().to_owned());
                    }
                }
            }
        }
        // Out of budget, a touched-up line may have been missed and a
        // "keep my side" taken for a rewrite: no rewrite is excused, and
        // nothing in this file is vouched for.
        let rough = exhausted.get();
        if rough {
            gone.append(&mut rewrites);
            excused.clear();
        }
        excused.append(&mut rewrites);
        if !gone.is_empty() {
            judged.lost.push(Lost {
                path: c.path.clone(),
                side: label.into(),
                count: gone.len(),
                sample: gone.iter().take(5).cloned().collect(),
                whole: None,
            });
        }
        if target {
            judged.excused = excused;
            judged.dropped = gone;
        }
    }
    Ok(judged)
}

/// Whether every code word in `orig_words` survives in `cand_bare` with at
/// least the same multiplicity (so `current_period_start: f(x.current_period_start)`
/// rewritten as `current_period_start: f(x.current_period_end)` is rejected).
fn code_words_kept(orig_words: &[&str], cand_bare: &str) -> bool {
    let mut need: HashMap<&str, usize> = HashMap::new();
    for &w in orig_words {
        *need.entry(w).or_insert(0) += 1;
    }
    let mut have: HashMap<&str, usize> = HashMap::new();
    for w in words(cand_bare) {
        if need.contains_key(w) {
            *have.entry(w).or_insert(0) += 1;
        }
    }
    need.into_iter()
        .all(|(w, n)| have.get(w).copied().unwrap_or(0) >= n)
}

/// Counts how many anchor words in `line_anchors` appear at least as many times
/// in candidate code `cand` (outside strings) as in `orig_bare`, so replacing a
/// repeated field (e.g. `current_period_start: f(x.current_period_start)` ->
/// `current_period_start: f(x.current_period_end)`) does not count as preserving
/// the anchor.
fn anchors_preserved_count(
    orig_bare: &str,
    cand: &str,
    line_anchors: &[String],
    syn: &comments::Syntax,
) -> usize {
    if line_anchors.is_empty() {
        return 0;
    }
    let cand_bare = comments::bare(cand, syn);
    line_anchors
        .iter()
        .filter(|anchor| {
            let need = words(orig_bare).filter(|w| *w == anchor.as_str()).count();
            let have = words(&cand_bare).filter(|w| *w == anchor.as_str()).count();
            have >= need && have > 0
        })
        .count()
}

/// An import or include: tools sort these, so where one stands says
/// nothing.
fn declaration(line: &str) -> bool {
    let l = line.trim_start();
    [
        "import ",
        "from ",
        "use ",
        "#include",
        "#import",
        "using ",
        "require ",
        // `require('x')` loads a module; `require(user.isAdmin)` (Kotlin,
        // Solidity) is a check.
        "require('",
        "require(\"",
        "extern crate ",
        "mod ",
        "pub use ",
        "pub mod ",
        "@import ",
    ]
    .iter()
    .any(|p| l.starts_with(p))
}

/// A line's indent.
fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

/// Where `block` stands whole in `lines`, from `from` on (or anywhere, if
/// not there).
fn find_block(lines: &[KeyedLine<'_>], block: &[&str], from: usize) -> Option<usize> {
    if block.is_empty() || block.len() > lines.len() {
        return None;
    }
    let at = |q: usize| {
        block
            .iter()
            .zip(&lines[q..])
            .all(|(b, (l, _, _))| b.trim_end_matches('\r') == l.trim_end_matches('\r'))
    };
    (from..=lines.len() - block.len())
        .find(|q| at(*q))
        .or_else(|| (0..from.min(lines.len() - block.len() + 1)).find(|q| at(*q)))
}

#[derive(Clone, Copy)]
enum Side {
    Ours,
    Theirs,
}

/// One conflict hunk of a `diff3` file.
#[derive(Debug, Default)]
struct Hunk<'a> {
    /// How many lines outside the hunks come before it.
    at: usize,
    ours: Vec<&'a str>,
    base: Vec<&'a str>,
    theirs: Vec<&'a str>,
}

/// Splits a file with `diff3` conflict markers into the lines outside any
/// hunk and the hunks. Markers longer than seven characters (nested
/// conflicts inside a virtual merge base) are content. A side's own lines
/// can look like markers (a setext heading's `=======`, a fixture's
/// `<<<<<<<`): a hunk is a `<<<<<<<`, `|||||||`, `=======`, `>>>>>>>`
/// sequence, and of several `=======` lines the separator is the one that
/// leaves a run of `base` before it and a run of `theirs` after it.
fn split_hunks<'a>(text: &'a str, base: &str, theirs: &str) -> (Vec<&'a str>, Vec<Hunk<'a>>) {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let base_lines: Vec<&str> = base.lines().map(|l| l.trim_end_matches('\r')).collect();
    let theirs_lines: Vec<&str> = theirs.lines().map(|l| l.trim_end_matches('\r')).collect();
    let run_of = |part: &[&str], whole: &[&str]| {
        part.is_empty() || whole.windows(part.len()).any(|w| w == part)
    };
    // The next `c` marker at or after `from`, unless a `stop` marker comes
    // first.
    let next = |from: usize, c: char, stops: &[char]| -> Option<usize> {
        for (i, l) in lines.iter().enumerate().skip(from) {
            if is_marker(l, c) {
                return Some(i);
            }
            if stops.iter().any(|s| is_marker(l, *s)) {
                return None;
            }
        }
        None
    };
    let mut context = Vec::new();
    let mut hunks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let hunk = if is_marker(lines[i], '<') {
            next(i + 1, '|', &['<', '>']).and_then(|b| {
                let e = next(b + 1, '>', &['<', '|'])?;
                let seps: Vec<usize> = (b + 1..e).filter(|&k| lines[k] == "=======").collect();
                let sep = seps
                    .iter()
                    .copied()
                    .find(|&k| {
                        run_of(&lines[b + 1..k], &base_lines)
                            && run_of(&lines[k + 1..e], &theirs_lines)
                    })
                    .or_else(|| seps.first().copied())?;
                Some((b, sep, e))
            })
        } else {
            None
        };
        let Some((b, sep, e)) = hunk else {
            context.push(lines[i]);
            i += 1;
            continue;
        };
        hunks.push(Hunk {
            at: context.len(),
            ours: lines[i + 1..b].to_vec(),
            base: lines[b + 1..sep].to_vec(),
            theirs: lines[sep + 1..e].to_vec(),
        });
        i = e + 1;
    }
    (context, hunks)
}

/// What a whole-file pick (`ours`, `delete`) throws away of `side`'s
/// version: every line it added over `base` that `result` lacks, however
/// short, since nobody merged these lines by hand. A change that can't be
/// read as lines (binary, over 8 MiB, a submodule) counts as one loss.
/// A side's lost lines: the report, and every line (`None`: a version that
/// can't be read as lines).
type LostLines = (Lost, Option<BTreeSet<String>>);

/// A conflict marker and how to spot its lines.
type MarkerKind = (&'static str, fn(&str) -> bool);

fn lost_lines(
    preloaded: &HashMap<Oid, Option<Vec<u8>>>,
    c: &ConflictFile,
    base: Option<&Stage>,
    side: &Stage,
    result: Option<&Stage>,
    label: &str,
) -> Option<LostLines> {
    let same = |s: Option<&Stage>| s.is_some_and(|s| s.oid == side.oid);
    if same(base) || same(result) {
        return None;
    }
    let text = |s: Option<&Stage>| -> Option<String> {
        match s {
            None => Some(String::new()),
            Some(s) if s.is_submodule() => None,
            Some(s) => preloaded
                .get(&s.oid)
                .and_then(Option::as_deref)
                .filter(|b| b.len() <= (8 << 20) && (is_utf16(b) || !b.contains(&0)))
                .map(|b| gate::text_of(b).into_owned()),
        }
    };
    let (Some(base_text), Some(side_text), Some(result_text)) =
        (text(base), text(Some(side)), text(result))
    else {
        let what = if side.is_submodule() {
            "a submodule commit"
        } else {
            "binary or over 8 MiB"
        };
        return Some((
            Lost {
                path: c.path.clone(),
                side: label.into(),
                count: 1,
                sample: Vec::new(),
                whole: Some(what.into()),
            },
            None,
        ));
    };
    let (bc, sc, rc) = (counts(&base_text), counts(&side_text), counts(&result_text));
    let gone: BTreeSet<String> = sc
        .iter()
        .filter(|(l, n)| !l.trim().is_empty() && **n > bc.get(*l).copied().unwrap_or(0))
        .filter(|(l, n)| rc.get(*l).copied().unwrap_or(0) < **n)
        .map(|(l, _)| l.trim().to_owned())
        .collect();
    if gone.is_empty() {
        return None;
    }
    Some((
        Lost {
            path: c.path.clone(),
            side: label.into(),
            count: gone.len(),
            sample: gone.iter().take(5).map(|l| clip(l, 120)).collect(),
            whole: None,
        },
        Some(gone),
    ))
}

/// Notes what a whole-file pick drops of the target as judged: accepted,
/// the lines listed (`None`: a version that can't be read as lines, the
/// whole file).
fn accept_whole(
    accept: bool,
    path: &str,
    lines: Option<BTreeSet<String>>,
    judged: &mut BTreeMap<String, BTreeSet<String>>,
    whole: &mut BTreeSet<String>,
) {
    if !accept {
        return;
    }
    match lines {
        Some(lines) => judged.entry(path.to_owned()).or_default().extend(lines),
        None => {
            whole.insert(path.to_owned());
        }
    }
}

/// Replaces full object ids on conflict-marker lines with readable labels.
/// Byte by byte: a file in Latin-1 or Shift-JIS keeps every byte it had.
fn relabel(bytes: &[u8], labels: &[(String, String)]) -> Vec<u8> {
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        let text = String::from_utf8_lossy(line);
        let marker = ['<', '>', '|']
            .iter()
            .any(|c| is_marker(text.trim_end_matches(['\n', '\r']), *c));
        if marker {
            let mut l = line.to_vec();
            for (oid, label) in labels {
                l = replace_bytes(&l, oid.as_bytes(), label.as_bytes());
            }
            out.extend_from_slice(&l);
        } else {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Refuses a job whose job.json, a plain file anyone with write access to
/// `.git` can change, names what start never writes: a ref other than this
/// branch's resolution branch, or a path or mode that would put other
/// records into the index the resolution is written from.
fn checked_job(job: &Job, branch: &str, expected_dir: &Path) -> Result<(), Error> {
    if job.dir != expected_dir {
        return Err(Error::Invalid(format!(
            "the job directory `{}` does not match `{}`; start over with `resolve start {branch} --force`",
            job.dir.display(),
            expected_dir.display()
        )));
    }
    let want = branch_ref(&resolve_branch(branch, &job.tip))?;
    if job.resolve_ref != want {
        return Err(Error::Invalid(format!(
            "the job names `{}`, not `{want}`; start over with `resolve start {branch} --force`",
            job.resolve_ref
        )));
    }
    for c in &job.conflicts {
        safe_rel(&c.path)?;
        for s in [&c.base, &c.ours, &c.theirs].into_iter().flatten() {
            if !matches!(s.mode.as_str(), "100644" | "100755" | "120000" | "160000") {
                return Err(Error::Invalid(format!(
                    "the job gives {} the mode `{}`; start over with `resolve start {branch} --force`",
                    c.path, s.mode
                )));
            }
        }
    }
    Ok(())
}

/// Whether `root` and every folder between it and `root/rel` is a real
/// folder, not a link: through a link, a read would leave the job directory.
fn real_folders(root: &Path, rel: &Path) -> bool {
    let mut at = root.to_path_buf();
    let mut folders = vec![at.clone()];
    let parts: Vec<_> = rel.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        at.push(part);
        folders.push(at.clone());
    }
    folders
        .iter()
        .all(|f| fs::symlink_metadata(f).is_ok_and(|m| m.is_dir()))
}

/// `bytes` with each `from` replaced by `to`.
fn replace_bytes(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !from.is_empty() {
        let Some(at) = rest.windows(from.len()).position(|w| w == from) else {
            break;
        };
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(to);
        rest = &rest[at + from.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// `bytes` with each CRLF made LF, every other byte as it was.
fn crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'\r' || bytes.get(i + 1) != Some(&b'\n') {
            out.push(*b);
        }
    }
    out
}

/// The key and plain value a line sets (`timeout = 45`, `retries: 3,`,
/// `enabled: true`): one name before the first `=` or `:`, a value with no
/// spaces after it. A command or an expression (`run: cargo test`) is not
/// a plain value: changing it is not just picking another number.
fn scalar_key_val(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(['=', ':'])?;
    let (k, v) = (k.trim(), v.trim().trim_end_matches([',', ';']).trim());
    let plain = !v.is_empty() && v.len() <= 40 && !v.contains(char::is_whitespace);
    (plain && k.chars().any(char::is_alphanumeric) && !k.contains(char::is_whitespace))
        .then_some((k, v))
}

/// The key a line sets to a plain value (see [`scalar_key_val`]).
fn scalar_key(line: &str) -> Option<&str> {
    scalar_key_val(line).map(|(k, _)| k)
}

/// Strips a single matching pair of outer `"` or `'` quotes from `v`.
fn strip_matching_quotes(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(v)
}

/// Whether a plain scalar value flipped between truthy and falsy boolean
/// literals (`true` <-> `false`, `yes` <-> `no`, `on` <-> `off`, etc.),
/// including quoted forms (`"true"` <-> `"false"`, `'yes'` <-> `'no'`).
fn scalar_bool_flipped(old_val: &str, new_val: &str) -> bool {
    let (old_v, new_v) = (
        strip_matching_quotes(old_val),
        strip_matching_quotes(new_val),
    );
    let is_true = |v: &str| {
        v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on")
    };
    let is_false = |v: &str| {
        v.eq_ignore_ascii_case("false")
            || v.eq_ignore_ascii_case("no")
            || v.eq_ignore_ascii_case("off")
            || matches!(v, "0" | "null" | "None" | "none" | "nil" | "undefined")
    };
    (is_true(old_v) && is_false(new_v)) || (is_false(old_v) && is_true(new_v))
}

/// A line as written, its code, and its key ([`comments::key`]).
type KeyedLine<'t> = (&'t str, String, String);

/// The other side's lines that may excuse a check turned round, asked for
/// only when one is.
type Others<'o> = &'o dyn Fn() -> Vec<String>;

/// A file's line keys and code, in order.
fn keys_and_code(lines: &[KeyedLine<'_>]) -> (Vec<String>, Vec<String>) {
    lines.iter().map(|(_, c, k)| (k.clone(), c.clone())).unzip()
}

/// Each line of `text` (`\r` aside) with its code and key, and how often
/// each key occurs.
fn keyed<'t>(
    text: &'t str,
    syn: &comments::Syntax,
) -> (Vec<KeyedLine<'t>>, HashMap<String, usize>) {
    let raw: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let (code, keys) = comments::read(&raw, syn);
    let mut counts = HashMap::new();
    // A run of lines a bracket holds open counts as the line it joins into
    // too, as in the result: a call reflowed while resolving is kept.
    let runs = comments::joined(&raw, &code, &keys, syn);
    for k in keys.iter().chain(runs.iter().map(|(_, _, k, _)| k)) {
        *counts.entry(k.clone()).or_insert(0) += 1;
    }
    (
        raw.into_iter()
            .zip(code)
            .zip(keys)
            .map(|((l, c), k)| (l, c, k))
            .collect(),
        counts,
    )
}

/// A line read for blocks: its indent, whether it has no code, and its
/// brackets (see [`brackets`]).
type Row = (usize, bool, (i64, i64));

/// A line's brackets: opened less closed, and the lowest the count goes
/// along it (`} else {` closes one before it opens one). Strings aside.
fn brackets(code: &str, syn: &comments::Syntax) -> (i64, i64) {
    let (mut d, mut low) = (0i64, 0i64);
    if code.contains(['(', '[', '{', ')', ']', '}']) {
        for ch in comments::bare(code, syn).chars() {
            match ch {
                '(' | '[' | '{' => d += 1,
                ')' | ']' | '}' => {
                    d -= 1;
                    low = low.min(d);
                }
                _ => {}
            }
        }
    }
    (d, low)
}

/// How going over the rows of `span` moves through blocks, for a line at
/// indent `at`: the brackets left open, the lowest their count goes, and
/// whether a row there stands left of `at` (`else:`, `} else {`). Rows with
/// no code aside. Two spans that read the same lead into the same block.
fn passage(rows: &[Row], span: std::ops::Range<usize>, at: usize) -> (i64, i64, bool) {
    let (mut depth, mut low, mut out) = (0i64, 0i64, false);
    for &(ind, empty, (d, l)) in rows.get(span).unwrap_or_default() {
        if empty {
            continue;
        }
        out |= ind < at;
        low = low.min(depth + l);
        depth += d;
    }
    (depth, low, out)
}

/// For each line, the line of the section header above it (see
/// [`section_header`]), in a file of sections.
fn sections_of<'a>(
    lines: impl Iterator<Item = (&'a str, &'a str)>,
    sections: bool,
) -> Vec<Option<usize>> {
    let mut cur = None;
    lines
        .enumerate()
        .map(|(x, (l, c))| {
            if sections && section_header(l, c) {
                cur = Some(x);
            }
            cur
        })
        .collect()
}

/// Whether a line belongs to the declaration under it: a decorator or
/// annotation (`@login_required`, `@RequireAdmin()`, not Ruby's `@x = 1`),
/// a Rust or C# attribute (`#[requires_admin]`, `[Authorize]`), a doc
/// comment (`///`) or a Go directive (`//go:noinline`).
fn attaches(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with("///") || t.starts_with("//go:") {
        return true;
    }
    if let Some(rest) = t.strip_prefix('@') {
        let name = rest
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | ':')))
            .unwrap_or(rest.len());
        let tail = rest[name..].trim();
        return name > 0
            && rest.starts_with(|c: char| c.is_alphabetic() || c == '_')
            && (tail.is_empty() || tail.starts_with('('));
    }
    // `[Name]` or `[Name(…)]`, not a list (`[request.user, request.path]`).
    let inner = t.strip_prefix("#[").or_else(|| t.strip_prefix('['));
    inner.is_some_and(|i| {
        let name = &i[..i.find(['(', ']']).unwrap_or(i.len())];
        // `#[cfg(` over lines too.
        (i.ends_with(']') || (t.starts_with("#[") && i[name.len()..].starts_with('(')))
            && name.starts_with(|c: char| c.is_alphabetic())
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':'))
    })
}

/// A declaration's words before its parameters: `def export` of `def
/// export(request):`.
fn head(code: &str) -> &str {
    code[..code.find('(').unwrap_or(code.len())].trim()
}

/// The declaration under an attachment at `pos` (see [`attaches`]): the
/// next line of code that is neither one nor inside one's brackets
/// (`@PreAuthorize(` / `"hasRole('ADMIN')")`).
fn decl_below(rows: &[Row], raw: &[&str], pos: usize) -> Option<usize> {
    let mut depth = rows.get(pos).map_or(0, |r| r.2.0.max(0));
    for x in pos + 1..rows.len() {
        if rows[x].1 {
            continue;
        }
        if depth > 0 {
            depth = (depth + rows[x].2.0).max(0);
            continue;
        }
        if attaches(raw[x]) {
            depth = rows[x].2.0.max(0);
            continue;
        }
        return Some(x);
    }
    None
}

/// The YAML document (between `---` lines) the line at `pos` is in: how
/// many start above it, and its lines.
fn document(lines: &[(&str, &str)], pos: usize) -> (usize, std::ops::Range<usize>) {
    let sep = |x: &usize| lines[*x].1.trim() == "---";
    let start = (0..pos).rev().find(sep).map_or(0, |x| x + 1);
    let end = (pos + 1..lines.len()).find(sep).unwrap_or(lines.len());
    ((0..pos).filter(sep).count(), start..end)
}

/// The line a YAML line at `pos` is under: the nearest above it at a lower
/// indent, in its document.
fn parent(lines: &[(&str, &str)], pos: usize) -> Option<usize> {
    let at = indent(lines.get(pos)?.0);
    (0..pos)
        .rev()
        .take_while(|x| lines[*x].1.trim() != "---")
        .find(|x| !lines[*x].1.trim().is_empty() && indent(lines[*x].0) < at)
}

/// Where the block a YAML line at `top` opens ends: the next line at its
/// indent or less, or a `---`.
fn scope_end(lines: &[(&str, &str)], top: usize) -> usize {
    let at = indent(lines[top].0);
    (top + 1..lines.len())
        .find(|x| {
            let c = lines[*x].1.trim();
            c == "---" || (!c.is_empty() && indent(lines[*x].0) <= at)
        })
        .unwrap_or(lines.len())
}

/// The rows of the keys a YAML line at `pos` is under: each line above it
/// at a lower indent than the last, nearest first.
fn yaml_rows(lines: &[(&str, &str)], pos: usize) -> Vec<usize> {
    let mut at = lines.get(pos).map_or(0, |(l, _)| indent(l));
    let mut rows = Vec::new();
    for x in (0..pos.min(lines.len())).rev() {
        let (l, c) = lines[x];
        if c.trim().is_empty() {
            continue;
        }
        if indent(l) < at {
            at = indent(l);
            rows.push(x);
            if at == 0 {
                break;
            }
        }
    }
    rows
}

/// A section header (`[server.admin]`, `[[bin]]`) in a file of sections:
/// at the start of a line, or indented with a name in it (`  [admin]`); an
/// indented `[1, 2]` or `["a", "b"]` is a value.
fn section_header(raw: &str, code: &str) -> bool {
    let code = code.trim();
    if !(code.starts_with('[') && code.ends_with(']')) {
        return false;
    }
    if !raw.starts_with(char::is_whitespace) {
        return true;
    }
    let inner = code.trim_start_matches('[');
    inner.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && !inner.contains(',')
}

/// The words of a line worth matching: three or more letters, digits or
/// `_`, not a bare keyword.
fn words(line: &str) -> impl Iterator<Item = &str> {
    const KEYWORDS: &[&str] = &[
        "let", "var", "const", "pub", "def", "for", "while", "return", "self", "this", "the",
        "and", "not", "else", "end", "true", "false", "None", "nil", "null", "new", "async",
        "await", "fn", "if", "mut", "use", "Err", "Some", "String", "impl", "str", "int", "string",
        "err", "nil", "True", "False", "elif", "func", "val",
    ];
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 3 && !KEYWORDS.contains(w))
}

/// Comparisons spent per file on finding kept or edited lines in what the
/// resolution wrote: enough for any hand-made resolution, and a regenerated
/// file of tens of thousands of lines still finishes in seconds.
const FUZZY_BUDGET: usize = 20_000_000;

/// Files under `work/` that are not one of the job's conflicts: nothing
/// reads them back, so an edit or a new file there would be lost without a
/// word. Editor and merge-tool leftovers (`.swp`, `~`, `.orig`) aside.
fn strays(work: &Path, job: &Job) -> Vec<String> {
    let wanted: HashSet<&str> = job.conflicts.iter().map(|c| c.path.as_str()).collect();
    // The conflicted files by inode too: a disk that stores names
    // decomposed (`cafe\u{301}`) lists them under another spelling.
    #[cfg(unix)]
    let ids: HashSet<(u64, u64)> = {
        use std::os::unix::fs::MetadataExt as _;
        job.conflicts
            .iter()
            .filter_map(|c| fs::symlink_metadata(work.join(&c.path)).ok())
            .map(|m| (m.dev(), m.ino()))
            .collect()
    };
    let is_wanted = |rel: &str, e: &fs::DirEntry| {
        if wanted.contains(rel) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Ok(m) = e.metadata() {
                return ids.contains(&(m.dev(), m.ino()));
            }
        }
        let _ = e;
        false
    };
    let mut out = Vec::new();
    let mut todo = vec![(work.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = todo.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let raw = e.file_name();
            let name = raw.to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            // A name that is not UTF-8 is never a conflict's: its lossy
            // spelling must not pass for one.
            if raw.to_str().is_none() {
                out.push(rel);
                continue;
            }
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push((e.path(), rel)),
                Ok(_) if is_wanted(&rel, &e) || editor_leftover(&name) => {}
                Ok(_) => out.push(rel),
                Err(_) => {}
            }
        }
    }
    out.sort();
    out
}

/// Editor and merge-tool leftovers: never work of their own.
fn editor_leftover(name: &str) -> bool {
    name == ".DS_Store"
        || name.ends_with('~')
        || name.ends_with(".swp")
        || name.ends_with(".swo")
        || name.ends_with(".orig")
}

fn safe_rel(path: &str) -> Result<PathBuf, Error> {
    let p = Path::new(path);
    let ok = !path.is_empty()
        && !path.contains('\0')
        && !path.contains('\\')
        && p.components().all(|c| match c {
            // `.git` as any file system reads it (`.git.`, `.git `,
            // `.git::$INDEX_ALLOCATION`, `git~1`, `.G\u{130}T`,
            // `.g\u{200c}it`), and NTFS/HFS spoof spellings of `.gitmodules`
            // (`.gitmodules.`, `gitmod~1`, `.gitmodule\u{17f}`,
            // `.git\u{200c}modules`), while still allowing a genuine
            // `.gitmodules` file to be resolved.
            Component::Normal(s) => s
                .to_str()
                .is_some_and(|n| !is_dot_git(n) && (n == ".gitmodules" || !is_dot_gitmodules(n))),
            _ => false,
        });
    if ok {
        Ok(p.to_path_buf())
    } else {
        Err(Error::Invalid(format!(
            "refusing path `{}`",
            clip(path, 120)
        )))
    }
}

/// Writes a new file at `rel` under `root`, a folder this run made. Each
/// folder on the way is made here or is a real folder (a link is refused),
/// and the file must not exist yet, so nothing is written through a link.
fn write_new(root: &Path, rel: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write as _;
    let mut at = root.to_path_buf();
    for part in rel.parent().into_iter().flat_map(Path::components) {
        at.push(part);
        match fs::create_dir(&at) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir()) => {}
            Err(e) => {
                return Err(Error::Invalid(format!(
                    "refusing to write under {}: {e}",
                    at.display()
                )));
            }
        }
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(rel))?
        .write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::TreeEntry;

    fn oid(ch: char) -> Oid {
        Oid::parse(&std::iter::repeat_n(ch, 40).collect::<String>()).unwrap()
    }

    fn utf16le(text: &str) -> Vec<u8> {
        let mut out = vec![0xff, 0xfe];
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    #[allow(clippy::type_complexity)]
    fn fixture(
        path: &str,
        base: &[u8],
        ours: &[u8],
        theirs: &[u8],
        marked: &[u8],
    ) -> (
        HashMap<String, TreeEntry>,
        HashMap<Oid, Option<Vec<u8>>>,
        ConflictFile,
    ) {
        let (bo, oo, to, mo) = (oid('1'), oid('2'), oid('3'), oid('4'));
        let mut preloaded = HashMap::new();
        preloaded.insert(bo.clone(), Some(base.to_vec()));
        preloaded.insert(oo.clone(), Some(ours.to_vec()));
        preloaded.insert(to.clone(), Some(theirs.to_vec()));
        preloaded.insert(mo.clone(), Some(marked.to_vec()));
        let mut merged_entries = HashMap::new();
        merged_entries.insert(
            path.to_owned(),
            TreeEntry {
                mode: "100644".to_owned(),
                kind: "blob".to_owned(),
                oid: mo,
                path: path.to_owned(),
            },
        );
        let cf = ConflictFile {
            path: path.to_owned(),
            base: Some(Stage {
                mode: "100644".to_owned(),
                oid: bo,
            }),
            ours: Some(Stage {
                mode: "100644".to_owned(),
                oid: oo,
            }),
            theirs: Some(Stage {
                mode: "100644".to_owned(),
                oid: to,
            }),
            kinds: vec![ConflictKind::Content],
            driver: None,
        };
        (merged_entries, preloaded, cf)
    }

    #[test]
    fn combining_both_sides_with_nullish_coalescing_excuses_single_and_multiline() {
        // Repeat `data` and `items` many times so both exceed the file-wide
        // frequency threshold (`common`), matching real Stripe/TypeScript files.
        let mut prefix = String::from("export function syncBilling(subscription: any) {\n");
        for i in 0..12 {
            let _ = writeln!(prefix, "  const d{i} = subscription.items.data[{i}];");
        }
        let suffix = "  return periodStart;\n}\n";
        let base =
            format!("{prefix}  const periodStart = subscription.current_period_start;\n{suffix}");
        let theirs = format!(
            "{prefix}  const periodStart = subscription.items.data[0].current_period_start;\n{suffix}"
        );
        let ours = format!(
            "{prefix}  const periodStart = subscription.current_period_start ?? subscription.created;\n{suffix}"
        );
        let marked = format!(
            "{prefix}<<<<<<< ours\n  const periodStart = subscription.current_period_start ?? subscription.created;\n||||||| base\n  const periodStart = subscription.current_period_start;\n=======\n  const periodStart = subscription.items.data[0].current_period_start;\n>>>>>>> theirs\n{suffix}"
        );
        let (merged_entries, preloaded, cf) = fixture(
            "src/lib/stripe.ts",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );

        // Single-line combination preserves both sides and records the excused line.
        let single_line = format!(
            "{prefix}  const periodStart = subscription.items.data[0].current_period_start ?? subscription.created;\n{suffix}"
        );
        let judged = hunk_losses(&merged_entries, &preloaded, &cf, &single_line).unwrap();
        assert!(
            judged.dropped.is_empty() && judged.lost.is_empty(),
            "single-line combination should not count as dropped: dropped={:?}, lost={:?}",
            judged.dropped,
            judged.lost
        );
        assert!(
            judged
                .excused
                .contains("const periodStart = subscription.items.data[0].current_period_start;"),
            "target line should be vouched in judged.excused: {:?}",
            judged.excused
        );

        // Prettier-wrapped multi-line combination must also pass.
        let multiline = format!(
            "{prefix}  const periodStart =\n    subscription.items.data[0].current_period_start ??\n    subscription.created;\n{suffix}"
        );
        let judged_multi = hunk_losses(&merged_entries, &preloaded, &cf, &multiline).unwrap();
        assert!(
            judged_multi.dropped.is_empty() && judged_multi.lost.is_empty(),
            "multiline combination should not count as dropped: dropped={:?}, lost={:?}",
            judged_multi.dropped,
            judged_multi.lost
        );
        assert!(
            judged_multi
                .excused
                .contains("const periodStart = subscription.items.data[0].current_period_start;")
        );

        // Dropping target's `items.data[0]` work MUST still be refused.
        let dropped_target = format!(
            "{prefix}  const periodStart = subscription.current_period_start ?? subscription.created;\n{suffix}"
        );
        let bad = hunk_losses(&merged_entries, &preloaded, &cf, &dropped_target).unwrap();
        assert!(
            !bad.dropped.is_empty(),
            "dropping target's edit must still be flagged"
        );

        // Slightly reformatting ours while still dropping target's work MUST still be refused.
        let dropped_reformatted = format!(
            "{prefix}  const periodStart = subscription.current_period_start || subscription.created;\n{suffix}"
        );
        let bad2 = hunk_losses(&merged_entries, &preloaded, &cf, &dropped_reformatted).unwrap();
        assert!(
            !bad2.dropped.is_empty(),
            "reformatted ours that drops target must still be flagged"
        );
    }

    #[test]
    fn combining_both_sides_must_keep_every_new_code_word() {
        let wrap = |line: &str| {
            format!("export async function post(client: Client, payload: Payload) {{\n{line}}}\n")
        };
        let base = wrap("  client.send(payload);\n");
        let ours = wrap("  client.send(payload, { timeout });\n");
        let theirs = wrap("  client.send(signed(payload), { idempotencyKey, retries });\n");
        let marked = wrap(
            "<<<<<<< ours\n  client.send(payload, { timeout });\n||||||| base\n  client.send(payload);\n=======\n  client.send(signed(payload), { idempotencyKey, retries });\n>>>>>>> theirs\n",
        );
        let (merged_entries, preloaded, cf) = fixture(
            "src/post.ts",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );

        // Both sides' words kept: excused.
        let both = wrap("  client.send(signed(payload), { timeout, idempotencyKey, retries });\n");
        let judged = hunk_losses(&merged_entries, &preloaded, &cf, &both).unwrap();
        assert!(
            judged.dropped.is_empty() && judged.lost.is_empty(),
            "dropped={:?}, lost={:?}",
            judged.dropped,
            judged.lost
        );

        // Target's `signed()` wrapper dropped, two of its three new words kept.
        let unsigned = wrap("  client.send(payload, { timeout, idempotencyKey, retries });\n");
        let bad = hunk_losses(&merged_entries, &preloaded, &cf, &unsigned).unwrap();
        assert!(
            bad.dropped
                .contains("client.send(signed(payload), { idempotencyKey, retries });"),
            "dropping target's signed() must be flagged: {:?}",
            bad.dropped
        );
    }

    #[test]
    fn utf16_conflicts_are_decoded_as_text_not_binary() {
        let base = "export type Row = { id: string };\n";
        let ours = "export type Row = { id: string; ours: boolean };\n";
        let theirs = "export type Row = { id: string; theirs: number };\n";
        let marked = "<<<<<<< ours\nexport type Row = { id: string; ours: boolean };\n||||||| base\nexport type Row = { id: string };\n=======\nexport type Row = { id: string; theirs: number };\n>>>>>>> theirs\n";
        let (merged_entries, preloaded, cf) = fixture(
            "types_db.ts",
            &utf16le(base),
            &utf16le(ours),
            &utf16le(theirs),
            &utf16le(marked),
        );

        let resolved_bytes =
            utf16le("export type Row = { id: string; ours: boolean; theirs: number };\n");
        assert_eq!(
            leftover_markers(&preloaded, &cf, &resolved_bytes).unwrap(),
            None
        );
        assert!(
            leftover_markers(&preloaded, &cf, &utf16le(marked))
                .unwrap()
                .is_some()
        );

        let judged = hunk_losses(
            &merged_entries,
            &preloaded,
            &cf,
            &gate::text_of(&resolved_bytes),
        )
        .unwrap();
        assert!(judged.dropped.is_empty(), "{:?}", judged.dropped);

        // Picking ours drops theirs' UTF-16 line (and reports line-level loss, not binary).
        let (lost, lines) = lost_lines(
            &preloaded,
            &cf,
            cf.base.as_ref(),
            cf.theirs.as_ref().unwrap(),
            cf.ours.as_ref(),
            "target",
        )
        .unwrap();
        assert_eq!(lost.whole, None);
        assert!(lines.unwrap().iter().any(|l| l.contains("theirs: number")));
    }

    #[test]
    fn multiline_stripe_combined_resolution_accepts_full_merge_and_rejects_partial_drop() {
        let prefix = "export function toSubRow(subscription: Stripe.Subscription) {\n  return {\n";
        let suffix = "  };\n}\n";
        let base = format!(
            "{prefix}    current_period_start: toDateTime(subscription.current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end).toISOString(),\n{suffix}"
        );
        let ours = format!(
            "{prefix}    current_period_start: toDateTime(subscription.current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end ?? subscription.created).toISOString(),\n{suffix}"
        );
        let theirs = format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.items.data[0].current_period_end).toISOString(),\n{suffix}"
        );
        let marked = format!(
            "{prefix}<<<<<<< ours\n    current_period_start: toDateTime(subscription.current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end ?? subscription.created).toISOString(),\n||||||| base\n    current_period_start: toDateTime(subscription.current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end).toISOString(),\n=======\n    current_period_start: toDateTime(subscription.items.data[0].current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.items.data[0].current_period_end).toISOString(),\n>>>>>>> theirs\n{suffix}"
        );
        let (merged_entries, preloaded, cf) = fixture(
            "utils/supabase/admin.ts",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );

        // Both lines legitimately combine main's `items.data[0]` with branch's `?? subscription.created`.
        let both_combined = format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.items.data[0].current_period_end ?? subscription.created).toISOString(),\n{suffix}"
        );
        let ok = hunk_losses(&merged_entries, &preloaded, &cf, &both_combined).unwrap();
        assert!(
            ok.dropped.is_empty() && ok.lost.is_empty(),
            "both combined lines should pass: dropped={:?}, lost={:?}",
            ok.dropped,
            ok.lost
        );

        // Shared variable extraction inside the hunk must also pass.
        let fn_prefix = "export function toSubRow(subscription: Stripe.Subscription) {\n";
        let fn_suffix = "  return { start, end };\n}\n";
        let fn_base = format!(
            "{fn_prefix}  const start = toDateTime(subscription.current_period_start).toISOString();\n  const end = toDateTime(subscription.current_period_end).toISOString();\n{fn_suffix}"
        );
        let fn_ours = format!(
            "{fn_prefix}  const start = toDateTime(subscription.current_period_start ?? subscription.created).toISOString();\n  const end = toDateTime(subscription.current_period_end ?? subscription.created).toISOString();\n{fn_suffix}"
        );
        let fn_theirs = format!(
            "{fn_prefix}  const start = toDateTime(subscription.items.data[0].current_period_start).toISOString();\n  const end = toDateTime(subscription.items.data[0].current_period_end).toISOString();\n{fn_suffix}"
        );
        let fn_marked = format!(
            "{fn_prefix}<<<<<<< ours\n  const start = toDateTime(subscription.current_period_start ?? subscription.created).toISOString();\n  const end = toDateTime(subscription.current_period_end ?? subscription.created).toISOString();\n||||||| base\n  const start = toDateTime(subscription.current_period_start).toISOString();\n  const end = toDateTime(subscription.current_period_end).toISOString();\n=======\n  const start = toDateTime(subscription.items.data[0].current_period_start).toISOString();\n  const end = toDateTime(subscription.items.data[0].current_period_end).toISOString();\n>>>>>>> theirs\n{fn_suffix}"
        );
        let (fn_entries, fn_preloaded, fn_cf) = fixture(
            "utils/supabase/admin.ts",
            fn_base.as_bytes(),
            fn_ours.as_bytes(),
            fn_theirs.as_bytes(),
            fn_marked.as_bytes(),
        );
        let extracted = format!(
            "{fn_prefix}  const item = subscription.items.data[0];\n  const start = toDateTime(item.current_period_start ?? subscription.created).toISOString();\n  const end = toDateTime(item.current_period_end ?? subscription.created).toISOString();\n{fn_suffix}"
        );
        let ok_extract = hunk_losses(&fn_entries, &fn_preloaded, &fn_cf, &extracted).unwrap();
        assert!(
            ok_extract.dropped.is_empty() && ok_extract.lost.is_empty(),
            "shared item variable extraction should pass: dropped={:?}, lost={:?}",
            ok_extract.dropped,
            ok_extract.lost
        );

        // Combining line 1 while completely deleting line 2 MUST be refused.
        let deleted_second = format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start ?? subscription.created).toISOString(),\n{suffix}"
        );
        let bad_delete = hunk_losses(&merged_entries, &preloaded, &cf, &deleted_second).unwrap();
        assert!(
            bad_delete
                .dropped
                .iter()
                .any(|l| l.contains("current_period_end")),
            "deleting current_period_end line must be flagged as dropped: {:?}",
            bad_delete.dropped
        );

        // Combining line 1 while dropping target's `items.data[0]` on line 2 MUST be refused.
        let dropped_second_edit = format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end || subscription.created).toISOString(),\n{suffix}"
        );
        let bad_partial =
            hunk_losses(&merged_entries, &preloaded, &cf, &dropped_second_edit).unwrap();
        assert!(
            bad_partial
                .dropped
                .iter()
                .any(|l| l.contains("current_period_end")),
            "dropping items.data[0] on current_period_end must be flagged: {:?}",
            bad_partial.dropped
        );
    }

    #[test]
    fn combined_from_both_blocks_empty_delta_and_cross_line_weakening_h1() {
        // 1) Empty line delta: line 2 only uses tokens already in base (`require_admin(user)`),
        // while line 1 adds new tokens on both sides. Deleting line 2 in a combined resolution
        // MUST NOT be vacuously excused.
        let prefix = "function handle(user, req) {\n";
        let suffix = "  return ok();\n}\n";
        let base = format!("{prefix}  const mode = req.mode;\n  require_admin(user);\n{suffix}");
        let ours = format!(
            "{prefix}  const mode = req.mode ?? req.fallback;\n  if (!require_admin(user)) return deny();\n{suffix}"
        );
        let theirs =
            format!("{prefix}  const mode = req.v2.mode;\n  require_admin(user);\n{suffix}");
        let marked = format!(
            "{prefix}<<<<<<< ours\n  const mode = req.mode ?? req.fallback;\n  if (!require_admin(user)) return deny();\n||||||| base\n  const mode = req.mode;\n  require_admin(user);\n=======\n  const mode = req.v2.mode;\n  require_admin(user);\n>>>>>>> theirs\n{suffix}"
        );
        let (entries, preloaded, cf) = fixture(
            "src/auth.ts",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );
        // Resolution combines line 1 but deletes `require_admin(user)` completely.
        let dropped_guard =
            format!("{prefix}  const mode = req.v2.mode ?? req.fallback;\n{suffix}");
        let loss = hunk_losses(&entries, &preloaded, &cf, &dropped_guard).unwrap();
        assert!(
            loss.dropped.iter().any(|l| l.contains("require_admin"))
                || loss
                    .lost
                    .iter()
                    .any(|l| l.sample.iter().any(|s| s.contains("require_admin"))),
            "deleting an empty-delta guard line must be caught: {loss:?}"
        );

        // 2) Cross-line weakening: weakening `&&` to `||` on one line while
        // smuggling an unrelated `&&` on another line in the same hunk must be caught.
        let base2 = format!(
            "{prefix}  const allowed = user.active && req.signed;\n  const tag = req.tag;\n{suffix}"
        );
        let ours2 = format!(
            "{prefix}  const allowed = user.active && req.signed && req.verified;\n  const tag = req.tag;\n{suffix}"
        );
        let theirs2 = format!(
            "{prefix}  const allowed = user.active && req.signed;\n  const tag = req.v2.tag;\n{suffix}"
        );
        let marked2 = format!(
            "{prefix}<<<<<<< ours\n  const allowed = user.active && req.signed && req.verified;\n  const tag = req.tag;\n||||||| base\n  const allowed = user.active && req.signed;\n  const tag = req.tag;\n=======\n  const allowed = user.active && req.signed;\n  const tag = req.v2.tag;\n>>>>>>> theirs\n{suffix}"
        );
        let (e2, p2, cf2) = fixture(
            "src/auth.ts",
            base2.as_bytes(),
            ours2.as_bytes(),
            theirs2.as_bytes(),
            marked2.as_bytes(),
        );
        let smuggled = format!(
            "{prefix}  const allowed = user.active || req.signed || req.verified;\n  const tag = req.v2.tag && req.v2.tag && req.v2.tag;\n{suffix}"
        );
        let loss2 = hunk_losses(&e2, &p2, &cf2, &smuggled).unwrap();
        assert!(
            loss2
                .lost
                .iter()
                .any(|l| l.sample.iter().any(|s| s.contains("verified"))),
            "weakening && -> || masked by && on another line must be caught: {loss2:?}"
        );
    }

    #[test]
    fn edited_rejects_string_literal_lookalike_and_scalar_key_rejects_weakening_h2() {
        // 1) Scalar key boolean flip when neither side is kept verbatim (`kept_other == false`):
        // `timeout` compromises to 50 while `verify_tls = true` is flipped to `false`
        // (using distinct base/theirs values so `verify_tls = false` is genuinely in `p.lines`).
        let base = "timeout = 30\nverify_tls = \"strict\"\n";
        let ours = "timeout = 45\nverify_tls = true\n";
        let theirs = "timeout = 60\nverify_tls = \"lax\"\n";
        let marked = "<<<<<<< ours\ntimeout = 45\nverify_tls = true\n||||||| base\ntimeout = 30\nverify_tls = \"strict\"\n=======\ntimeout = 60\nverify_tls = \"lax\"\n>>>>>>> theirs\n";
        let (entries, preloaded, cf) = fixture(
            "config.py",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );
        let weakened_tls = "timeout = 50\nverify_tls = false\n";
        let tls_loss = hunk_losses(&entries, &preloaded, &cf, weakened_tls).unwrap();
        assert!(
            tls_loss
                .lost
                .iter()
                .any(|l| l.sample.iter().any(|s| s.contains("verify_tls"))),
            "weakening verify_tls = true -> false must not slip through scalar_key: {tls_loss:?}"
        );

        // 1b) Scalar key negation weakening (`verify_tls = !skip` -> `verify_tls = skip`).
        let base_n = "timeout = 30\nverify_tls = auto\n";
        let ours_n = "timeout = 45\nverify_tls = !skip\n";
        let theirs_n = "timeout = 60\nverify_tls = manual\n";
        let marked_n = "<<<<<<< ours\ntimeout = 45\nverify_tls = !skip\n||||||| base\ntimeout = 30\nverify_tls = auto\n=======\ntimeout = 60\nverify_tls = manual\n>>>>>>> theirs\n";
        let (en, pn, cfn) = fixture(
            "config.ts",
            base_n.as_bytes(),
            ours_n.as_bytes(),
            theirs_n.as_bytes(),
            marked_n.as_bytes(),
        );
        let dropped_bang = "timeout = 50\nverify_tls = skip\n";
        let bang_loss = hunk_losses(&en, &pn, &cfn, dropped_bang).unwrap();
        assert!(
            bang_loss
                .lost
                .iter()
                .any(|l| l.sample.iter().any(|s| s.contains("verify_tls"))),
            "dropping negation on scalar_key must be caught by !weak: {bang_loss:?}"
        );

        // 2) String-literal look-alike bypass in `edited()`: moving code identifiers
        // inside separate string literals (so `quoted(w, &t)` is false) must not
        // count as keeping the code call.
        let base_s = "function run(user, token) {\n  return call(user);\n}\n";
        let ours_s = "function run(user, token) {\n  return verify_token(user, token);\n}\n";
        let theirs_s = "function run(user, token) {\n  return call(user, 2);\n}\n";
        let marked_s = "function run(user, token) {\n<<<<<<< ours\n  return verify_token(user, token);\n||||||| base\n  return call(user);\n=======\n  return call(user, 2);\n>>>>>>> theirs\n}\n";
        let (es, ps, cfs) = fixture(
            "src/token.ts",
            base_s.as_bytes(),
            ours_s.as_bytes(),
            theirs_s.as_bytes(),
            marked_s.as_bytes(),
        );
        let string_spoof = "function run(user, token) {\n  return call(\"verify_token\", \"user\", \"token\", 2);\n}\n";
        let spoof_loss = hunk_losses(&es, &ps, &cfs, string_spoof).unwrap();
        assert!(
            spoof_loss
                .lost
                .iter()
                .any(|l| l.sample.iter().any(|s| s.contains("verify_token"))),
            "string-literal look-alike must not bypass edited(): {spoof_loss:?}"
        );
    }

    #[test]
    fn dead_guard_wrappers_are_caught_by_inside_and_rewritten() {
        let base = "function handle(req, session) {\n  run_handler(req);\n}\n";
        let ours = "function handle(req, session) {\n  enforce_auth(req, session);\n  run_handler(req);\n}\n";
        let theirs = "function handle(req, session) {\n  run_handler(req, { trace: true });\n}\n";
        let marked = "function handle(req, session) {\n<<<<<<< ours\n  enforce_auth(req, session);\n  run_handler(req);\n||||||| base\n  run_handler(req);\n=======\n  run_handler(req, { trace: true });\n>>>>>>> theirs\n}\n";
        let (entries, preloaded, cf) = fixture(
            "src/auth.ts",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );

        for (label, wrapped) in [
            (
                "if (false) wrapper",
                "function handle(req, session) {\n  if (false) enforce_auth(req, session);\n  run_handler(req, { trace: true });\n}\n",
            ),
            (
                "false && wrapper",
                "function handle(req, session) {\n  false && enforce_auth(req, session);\n  run_handler(req, { trace: true });\n}\n",
            ),
            (
                "if (false) rewritten call",
                "function handle(req, session) {\n  if (false) enforce_auth(req, session, true);\n  run_handler(req, { trace: true });\n}\n",
            ),
        ] {
            let loss = hunk_losses(&entries, &preloaded, &cf, wrapped).unwrap();
            assert!(
                loss.lost
                    .iter()
                    .any(|l| l.sample.iter().any(|s| s.contains("enforce_auth"))),
                "{label} must be caught as dropped work: {loss:?}"
            );
        }
    }

    #[test]
    fn scalar_bool_flipped_handles_quoted_values_and_undefined() {
        assert!(scalar_bool_flipped("\"true\"", "\"false\""));
        assert!(scalar_bool_flipped("'yes'", "'no'"));
        assert!(scalar_bool_flipped("\"on\"", "'off'"));
        assert!(scalar_bool_flipped("true", "undefined"));
        assert!(scalar_bool_flipped("\"true\"", "\"undefined\""));
        assert!(scalar_bool_flipped("undefined", "true"));
        // Mismatched quotes are not stripped; same-polarity values do not flip.
        assert!(!scalar_bool_flipped("\"true'", "\"false\""));
        assert!(!scalar_bool_flipped("\"true\"", "\"yes\""));
        assert!(!scalar_bool_flipped("false", "undefined"));

        let base = "timeout: 30\nverify_tls: \"strict\"\n";
        let ours = "timeout: 45\nverify_tls: \"true\"\n";
        let theirs = "timeout: 60\nverify_tls: \"lax\"\n";
        let marked = "<<<<<<< ours\ntimeout: 45\nverify_tls: \"true\"\n||||||| base\ntimeout: 30\nverify_tls: \"strict\"\n=======\ntimeout: 60\nverify_tls: \"lax\"\n>>>>>>> theirs\n";
        let (entries, preloaded, cf) = fixture(
            "config.yaml",
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            marked.as_bytes(),
        );
        for flipped in [
            "timeout: 50\nverify_tls: \"false\"\n",
            "timeout: 50\nverify_tls: undefined\n",
        ] {
            let loss = hunk_losses(&entries, &preloaded, &cf, flipped).unwrap();
            assert!(
                loss.lost
                    .iter()
                    .any(|l| l.sample.iter().any(|s| s.contains("verify_tls"))),
                "quoted/undefined boolean flip must not slip through scalar_key: {loss:?}"
            );
        }
    }
}
