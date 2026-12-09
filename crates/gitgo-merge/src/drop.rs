//! Lines a merge removes from the target that the branch never meant to
//! remove.
//!
//! The way work gets lost without a conflict: a branch merges the target in,
//! the conflict is "resolved" by keeping the branch's side, and the merge
//! commit silently drops lines another branch had landed. From then on the
//! branch's tree simply lacks those lines, so merging it into the target is
//! clean, and git deletes them again, now on the target. `merge-tree` and
//! ancestry cannot see it: every commit is accounted for, only lines are
//! missing.
//!
//! [`check`] finds lines the merge removes from the target that no ordinary
//! (non-merge) commit on the branch removed and that do not survive anywhere
//! else in the merged tree (moved code is not dropped code).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::checked::Checked;
use crate::comments::{self, commented_out};
use crate::git::{Change, Opts};
use crate::{Error, Oid, Repo};

/// Shorter lines (after trimming) are too common to say anything.
const MIN_LEN: usize = 12;
/// Longer lines are not compared as look-alikes (an edit of another line);
/// lost, they are still reported ([`meaningful`]).
const MAX_LEN: usize = 300;
/// Files larger than this are not read; they are listed as unchecked, never
/// skipped silently.
const MAX_FILE: u64 = 64 << 20;
/// Lines sampled per file in the report.
const SAMPLE: usize = 5;
/// Lines kept per file for accepting a drop line by line.
const KEEP: usize = 500;
/// Files a dropped line may turn up in before it is counted as text, not
/// read as code: past this many it is boilerplate.
const MAX_HIT_FILES: usize = 2000;
/// Distinct dropped lines looked for elsewhere in the tree; past this many
/// every one is reported (searching for them all once outran git's
/// timeout).
const MAX_WANTED: usize = 1000;
/// Merge commits on the branch whose first parent is read for old lines.
const OLD_VERSIONS: usize = 10;
/// Rebased commits read for removals they could not have meant; past this
/// many the files are reported as unchecked (an unread one would still
/// excuse what it removed).
const REBASED: usize = 100;

/// Lines one file loses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedFile {
    pub path: String,
    /// How many distinct significant lines are lost.
    pub count: usize,
    /// A few of them.
    pub sample: Vec<String>,
    /// All of them (up to a limit), for accepting a drop line by line.
    #[serde(skip)]
    pub lines: Vec<String>,
}

/// What [`check`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropReport {
    pub files: Vec<DroppedFile>,
    /// Merge commits on the branch, newest first: where the lines went.
    pub suspects: Vec<Oid>,
    /// The time budget ran out before every file was read.
    pub partial: bool,
    /// Files not read for dropped lines (too big, or binary): nothing is
    /// known about them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<String>,
}

impl DropReport {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn total(&self) -> usize {
        self.files.iter().map(|f| f.count).sum()
    }

    /// The report without lines a person already accepted losing.
    #[must_use]
    pub fn without(mut self, accepted: &BTreeMap<String, BTreeSet<String>>) -> Self {
        for f in &mut self.files {
            if let Some(ok) = accepted.get(&f.path) {
                let listed = f.lines.len();
                f.lines.retain(|l| !ok.contains(l));
                f.sample.retain(|l| !ok.contains(l));
                // Lines past the listing limit were never seen, so never
                // accepted: they still count.
                f.count -= listed - f.lines.len();
            }
        }
        self.files.retain(|f| f.count > 0);
        self
    }

    /// Every lost line, by path.
    pub fn by_path(&self) -> BTreeMap<String, BTreeSet<String>> {
        self.files
            .iter()
            .map(|f| (f.path.clone(), f.lines.iter().cloned().collect()))
            .collect()
    }
}

/// A lost line a look-alike in the merge may stand in for.
struct Rescue {
    key: String,
    line: Lost,
    look_alikes: Vec<String>,
    /// The look-alikes turn its check round: they save it only where the
    /// branch's own commits turned it that way.
    turned: bool,
    /// The syntax of the code the line is in.
    syn: comments::Syntax,
}

/// Lines `merged` (a tree or commit) removes from `target` that `branch` did
/// not remove on purpose.
#[allow(
    clippy::too_many_lines,
    reason = "collect removals, subtract own removals, then survivors and twins"
)]
pub fn check(
    repo: &Repo,
    target: &Oid,
    branch: &Oid,
    merged: &Oid,
    budget: Duration,
) -> Result<DropReport, Error> {
    let started = Instant::now();
    let Some(base) = repo.merge_bases(target, branch)?.into_iter().next() else {
        return Ok(DropReport::default());
    };
    // Without a merge commit on the branch, every deletion is one of its own
    // commits: deliberate. Unless a commit was rewritten (rebased) after
    // the target gained the line it removes: that is a conflict settled
    // while rebasing.
    let suspects = repo.rev_list(branch, &[&base], &["--merges"])?;
    // What a reset may have left staged could not be read (a file over the
    // cap, a HEAD log too long, a read budget spent): nothing is known about
    // the branch's commits, so it is held as unchecked, never read as made
    // by hand.
    let (rebased, rebased_more) = match rebased_commits(repo, &base, branch)? {
        Checked::Checked(r) => r,
        Checked::NotChecked(why) => {
            return Ok(DropReport {
                unchecked: vec![why],
                ..DropReport::default()
            });
        }
    };
    if suspects.is_empty() && rebased.is_empty() {
        return Ok(DropReport::default());
    }
    let changes = repo.diff_tree(target, merged)?;
    // Lines lost, by file and key (their code where they stood: a line in
    // a docstring is a comment there, wherever else it turns up as code).
    let mut removed: BTreeMap<String, BTreeMap<String, Lost>> = BTreeMap::new();
    // Lines saved only by a look-alike in the merge: key, line, look-alikes.
    // `turned`: look-alikes that turn the check round (`if not x:` for `if
    // x:`), which save it only where the branch's own commits turned it.
    let mut rescued: BTreeMap<String, Vec<Rescue>> = BTreeMap::new();
    // The result's lines (trimmed), by file, where a line may be rescued.
    let mut results: HashMap<String, HashSet<String>> = HashMap::new();
    let mut partial = false;
    let mut unchecked = Vec::new();
    // Files read as UTF-16: `git grep` takes them as binary and finds no
    // copy in them, so their lost lines are never counted as moved.
    let mut wide: HashSet<String> = HashSet::new();
    // Read in batches: two git calls per file took most of an hour over
    // thousands of files.
    let todo: Vec<&Change> = changes
        .iter()
        // `T`: a file turned into a symlink or submodule loses every line.
        .filter(|c| matches!(c.status, 'M' | 'D' | 'R' | 'T'))
        .filter(|c| {
            c.old_path.as_deref().is_some_and(|p| !skip_path(p)) && c.old_mode.starts_with("100")
        })
        .collect();
    // A deleted file, or one that became a submodule, keeps nothing.
    let reads_new = |c: &Change| {
        c.status != 'D' && (c.new_mode.starts_with("100") || c.new_mode.starts_with("120"))
    };
    'files: for group in todo.chunks(32) {
        if started.elapsed() > budget {
            partial = true;
            break;
        }
        let mut oids: Vec<&Oid> = Vec::new();
        for c in group {
            oids.push(&c.old_oid);
            if reads_new(c) {
                oids.push(&c.new_oid);
            }
        }
        let mut bodies = repo.blobs(&oids, MAX_FILE)?.into_iter();
        for c in group {
            let old_path = c.old_path.as_deref().unwrap_or_default();
            let old = bodies.next().flatten();
            let new = if reads_new(c) {
                bodies.next().flatten()
            } else {
                Some(Vec::new())
            };
            // Too big to read (or unreadable): nothing is known about it.
            let (Some(old), Some(new)) = (old, new) else {
                unchecked.push(old_path.to_owned());
                continue;
            };
            // UTF-16 text (`.ps1`, `.resx`) is read as text. Other bytes
            // with a NUL early on have no lines to compare: nothing is
            // known about them.
            let has_nul = old.iter().take(8000).any(|b| *b == 0);
            let Some(old) = as_text(&old) else {
                unchecked.push(old_path.to_owned());
                continue;
            };
            if has_nul {
                wide.insert(old_path.to_owned());
            }
            let new = as_text(&new).unwrap_or_else(|| String::from_utf8_lossy(&new));
            // Lines are compared by their code, spaces aside: a line kept
            // only in a comment (`// audit();`, a `/* */` or docstring
            // around it, or after code as a trailing comment) is not kept;
            // one re-indented or re-spaced is.
            let syn = comments::syntax(old_path);
            let old_lines: Vec<&str> = old.lines().collect();
            let new_lines: Vec<&str> = new.lines().collect();
            let (old_code, old_k) = comments::read(&old_lines, &syn);
            let (new_code, new_k) = comments::read(&new_lines, &syn);
            let mut old_keys: HashMap<&str, usize> = HashMap::new();
            // Each key's first line, as written and as code, and the syntax
            // of the code it is in (a markup file's `<script>`).
            let old_regions = comments::regions(old_path, &old_lines);
            let mut first: HashMap<&str, (&str, &str, comments::Syntax)> = HashMap::new();
            for (i, ((l, c), k)) in old_lines.iter().zip(&old_code).zip(&old_k).enumerate() {
                *old_keys.entry(k).or_insert(0) += 1;
                first
                    .entry(k)
                    .or_insert((l.trim(), c.as_str(), old_regions[i].unwrap_or(syn)));
            }
            let mut new_keys: HashMap<&str, usize> = HashMap::new();
            for k in &new_k {
                *new_keys.entry(k).or_insert(0) += 1;
            }
            // A line reflowed over lines (`check_auth(` / `ctx,` / `)?;`) is
            // the line, and lines joined into one are the lines: each run a
            // bracket holds open counts as its joined line too, on both
            // sides (a run alike on both sides stands in for no other line).
            let old_runs = comments::joined(&old_lines, &old_code, &old_k, &syn);
            let new_runs = comments::joined(&new_lines, &new_code, &new_k, &syn);
            // Runs of old lines the merge wrote as one line (main's call
            // over four lines joined onto one, its `if (x) {` block put on
            // one line): their lines are kept. As many runs as one-line
            // copies the merge added; a run kept as it was keeps nothing
            // more (its lines are there).
            let mut joins: HashMap<&str, usize> = HashMap::new();
            for (_, _, k, _) in &old_runs {
                let more = new_keys
                    .get(k.as_str())
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(old_keys.get(k.as_str()).copied().unwrap_or(0));
                joins.insert(k, more);
            }
            let mut in_kept = vec![false; old_lines.len()];
            for (from, to, k, _) in &old_runs {
                if let Some(n) = joins.get_mut(k.as_str())
                    && *n > 0
                {
                    *n -= 1;
                    in_kept[*from..*to].iter_mut().for_each(|x| *x = true);
                }
            }
            let mut joined_kept: HashMap<&str, usize> = HashMap::new();
            for (k, kept) in old_k.iter().zip(&in_kept) {
                if *kept {
                    *joined_kept.entry(k).or_insert(0) += 1;
                }
            }
            for (_, _, k, _) in &old_runs {
                *old_keys.entry(k).or_insert(0) += 1;
            }
            for (_, _, k, _) in &new_runs {
                *new_keys.entry(k).or_insert(0) += 1;
            }
            // A twin must be a line the merge added: an edit of the dropped
            // line, not a similar line that was already there (`.route("/a")`
            // next to `.route("/b")`). Of the same kind: code for code, a
            // comment (an edited note) for a comment, a line of a long
            // string for one (code wrapped in a string is not kept).
            // A line that opens a run (`audit_export_event(`) is no line by
            // itself: the run, joined, is the look-alike.
            let mut kinds: [Added<'_>; 2] = Default::default();
            let mut notes: Vec<&str> = Vec::new();
            let mut seen: HashSet<&str> = HashSet::new();
            let reflows: Vec<&comments::Run> = new_runs
                .iter()
                .filter(|(from, _, _, code)| comments::reflowed(&new_code[*from], code, &syn))
                .collect();
            let opens: HashSet<usize> = reflows.iter().map(|r| r.0).collect();
            let lines_and_runs = new_lines
                .iter()
                .zip(&new_code)
                .zip(&new_k)
                .enumerate()
                .filter(|(i, _)| !opens.contains(i))
                .map(|(_, ((l, c), k))| (*l, c.as_str(), k.as_str()))
                .chain(
                    reflows
                        .iter()
                        .map(|(from, _, k, c)| (new_lines[*from], c.as_str(), k.as_str())),
                );
            for (l, c, k) in lines_and_runs {
                let added =
                    new_keys.get(k).copied().unwrap_or(0) > old_keys.get(k).copied().unwrap_or(0);
                if !added || !seen.insert(k) {
                    continue;
                }
                if k.starts_with('#') {
                    if significant(l) {
                        notes.push(l.trim());
                    }
                } else {
                    kinds[usize::from(k.starts_with('"'))]
                        .raw_of
                        .entry(c)
                        .or_default()
                        .push(l.trim());
                }
            }
            let kinds = kinds.map(|a| a.indexed(&syn));
            let block_ends = comments::last_in_block(&new_code);
            let note_look = LookAlikes::new(&notes);
            let mut gone: BTreeMap<String, Lost> = BTreeMap::new();
            let mut saved = Vec::new();
            for (k, (key, n)) in old_keys.iter().enumerate() {
                // One big file can take the whole budget.
                if k % 256 == 255 && started.elapsed() > budget {
                    partial = true;
                    break 'files;
                }
                let lost = n
                    .saturating_sub(new_keys.get(key).copied().unwrap_or(0))
                    .saturating_sub(joined_kept.get(key).copied().unwrap_or(0));
                let Some(&(text, code, line_syn)) = first.get(key) else {
                    continue;
                };
                if lost == 0 || !meaningful(text) {
                    continue;
                }
                let mut twins: BTreeSet<String> = BTreeSet::new();
                let mut turned: BTreeSet<String> = BTreeSet::new();
                if key.starts_with('#') {
                    twins.extend(
                        note_look
                            .of(text)
                            .into_iter()
                            .filter(|w| !commented_out(w, text))
                            .map(str::to_owned),
                    );
                } else {
                    let a = &kinds[usize::from(key.starts_with('"'))];
                    let code_words = comments::bare(code, &syn);
                    let holders = words(&code_words)
                        .max_by_key(|w| w.len())
                        .and_then(|w| a.by_token.get(w))
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|c| comments::holds_as_code(c, code, &syn));
                    let raw = |c: &str| -> Vec<String> {
                        a.raw_of
                            .get(c)
                            .into_iter()
                            .flatten()
                            .filter(|r| !commented_out(r, text))
                            .map(|r| (*r).to_owned())
                            .collect()
                    };
                    let (alike, flipped): (Vec<&str>, Vec<&str>) = a
                        .look
                        .of(code)
                        .into_iter()
                        .filter(|c| !quoted(c, code, &syn) && !comments::has_dead_guard(c, &syn))
                        .filter(|c| {
                            !comments::weakened(
                                code,
                                c,
                                &line_syn,
                                true,
                                block_ends.contains(c.trim()),
                            ) || comments::only_turned(
                                code,
                                c,
                                &line_syn,
                                true,
                                block_ends.contains(c.trim()),
                            )
                        })
                        .partition(|c| {
                            !comments::weakened(
                                code,
                                c,
                                &line_syn,
                                true,
                                block_ends.contains(c.trim()),
                            )
                        });
                    for c in alike.into_iter().chain(holders) {
                        twins.extend(raw(c));
                    }
                    for c in flipped {
                        turned.extend(raw(c));
                    }
                }
                let line = Lost {
                    raw: text.to_owned(),
                    code: code.trim().to_owned(),
                    n: lost,
                };
                let flipped = twins.is_empty();
                if flipped {
                    twins = turned;
                }
                // With none, a merge may still have written one that a
                // later commit of the branch edited (below).
                if twins.is_empty() && (suspects.is_empty() || key.starts_with('#')) {
                    gone.insert((*key).to_owned(), line);
                } else {
                    saved.push(Rescue {
                        key: (*key).to_owned(),
                        line,
                        look_alikes: twins.into_iter().collect(),
                        turned: flipped,
                        syn: line_syn,
                    });
                }
            }
            if !gone.is_empty() {
                removed.insert(old_path.to_owned(), gone);
            }
            if !saved.is_empty() {
                results.insert(
                    old_path.to_owned(),
                    new_lines.iter().map(|l| l.trim().to_owned()).collect(),
                );
                rescued.insert(old_path.to_owned(), saved);
            }
        }
    }
    // A look-alike saves a line only when a merge on the branch wrote it:
    // an edit made while resolving. The branch's old version coming back
    // (`retries(5)` over the target's `retries(10)`), or a similar line an
    // ordinary commit wrote, is no edit of the target's line.
    if !rescued.is_empty() {
        let written = if started.elapsed() > budget {
            partial = true;
            BTreeMap::new()
        } else {
            written_by_merges(repo, &suspects, rescued.keys())?
        };
        // Turned round: only as the branch itself turned that line round
        // (`if not user.is_active: notify(user)`, joined with the target's
        // new argument), in its version the merge took (the merge's first
        // parent), not by the merge alone.
        for (path, saved) in rescued {
            let by_merge = written.get(&path);
            for r in saved {
                let wrote = |t: &String| by_merge.is_some_and(|w| w.contains_key(t));
                let kept = if r.turned {
                    // Each twin with the merges that wrote it: the excuse
                    // comes only from the merge that wrote the look-alike.
                    let twins: Vec<(&String, &Vec<Oid>)> = r
                        .look_alikes
                        .iter()
                        .filter_map(|t| Some((t, &by_merge?.get(t)?.merges)))
                        .collect();
                    !twins.is_empty()
                        && started.elapsed() <= budget
                        && branch_turned(repo, target, &path, &r, &twins)?
                } else {
                    r.look_alikes.iter().any(wrote)
                };
                // A look-alike a merge wrote, edited again by a later commit
                // of the branch (`retries=3` added to the joined line): the
                // merge took the target's line in, and the branch changed it
                // after, on purpose.
                let kept = kept
                    || match by_merge {
                        Some(w) if !r.key.starts_with('#') && started.elapsed() <= budget => {
                            merge_took_in(
                                repo,
                                target,
                                &path,
                                &r,
                                (w, results.get(&path).unwrap_or(&HashSet::new())),
                            )?
                        }
                        _ => false,
                    };
                if !kept {
                    removed
                        .entry(path.clone())
                        .or_default()
                        .insert(r.key, r.line);
                }
            }
        }
    }
    if removed.is_empty() {
        return Ok(DropReport {
            partial,
            unchecked,
            ..DropReport::default()
        });
    }
    // Copies the branch's own commits removed, by file: as many copies as
    // it removed, no more (a branch that took a check out of `legacy()`
    // did not take out the one the target added to `charge()`).
    if rebased_more {
        // More rebased commits than are read: an unread one would excuse a
        // line it could not have meant to remove.
        unchecked.extend(removed.into_keys());
        return Ok(DropReport {
            partial,
            unchecked,
            ..DropReport::default()
        });
    }
    let paths: Vec<&str> = removed.keys().map(String::as_str).collect();
    let mut own = own_changes(repo, &base, branch, &paths)?;
    let (late, unsure) = late_removals(repo, target, &rebased, &paths)?;
    for path in unsure {
        // When the target gained the line is past what is read.
        if removed.remove(&path).is_some() {
            unchecked.push(path);
        }
    }
    for (path, late) in late {
        let syn = comments::syntax(&path);
        if let Some(mine) = own.get_mut(&path) {
            for l in late {
                for k in patch_keys(&l, &syn) {
                    if let Some(n) = mine.get_mut(&k) {
                        *n = (*n).max(0);
                    }
                }
            }
        }
    }
    // Copies excused tree-wide, by key.
    let mut excused: HashMap<String, usize> = HashMap::new();
    for (path, lines) in &mut removed {
        let mine = own.get(path);
        lines.retain(|k, l| {
            let removed_own = mine
                .and_then(|m| m.get(k))
                .map_or(0, |net| usize::try_from(-*net).unwrap_or(0));
            let ok = removed_own.min(l.n);
            *excused.entry(k.clone()).or_insert(0) += ok;
            l.n -= ok;
            l.n > 0
        });
    }
    removed.retain(|_, l| !l.is_empty());
    if removed.is_empty() {
        return Ok(DropReport {
            partial,
            unchecked,
            ..DropReport::default()
        });
    }
    // A line that occurs as often in the merged tree as the target and the
    // branch together have it moved; it was not lost. Counted, not just
    // found: a dropped check survives in name only when another handler has
    // the same line, and a copy the branch added (`require_admin` in its
    // new `admin.rs`) does not stand in for the target's.
    let mut want: Want = BTreeMap::new();
    for (path, lines) in &removed {
        let prose = comments::is_prose(path);
        for (k, l) in lines {
            want.entry(k.clone())
                .or_default()
                .add(l, prose, comments::syntax(path));
        }
    }
    // Past this many lines, or out of time, no line is looked for
    // elsewhere: every one is lost (one grep over thousands of lines ran
    // past git's timeout and stopped the whole train).
    let counted = want.len() <= MAX_WANTED && started.elapsed() <= budget;
    partial |= want.len() <= MAX_WANTED && !counted;
    let (after, before, added, uncounted) = if counted {
        // The tree-wide search gets the drop budget, at least git's usual
        // timeout: a bigger budget lets a big tree be searched.
        let timeout = budget.max(crate::git::DEFAULT_TIMEOUT);
        let (both, mut uncounted) = count_keys(repo, &[merged, target], &want, None, timeout)?;
        let (after, before) = (totals(&both[0]), totals(&both[1]));
        let moved: Want = want
            .iter()
            .filter(|(k, _)| !uncounted.contains(*k))
            .filter(|(k, _)| at(&after, k) >= at(&before, k).saturating_sub(at(&excused, k)))
            .map(|(k, w)| (k.clone(), w.clone()))
            .collect();
        let (added, more) = branch_copies(repo, &base, target, branch, &moved, timeout)?;
        uncounted.extend(more);
        (after, before, added, uncounted)
    } else {
        Default::default()
    };
    let expected = |k: &str| at(&before, k).saturating_sub(at(&excused, k));
    let mut files = Vec::new();
    for (path, lines) in removed {
        let lost: Vec<String> = lines
            .into_iter()
            .filter(|(k, _)| {
                !counted
                    || wide.contains(&path)
                    || uncounted.contains(k)
                    || at(&after, k) < expected(k) + at(&added, k)
            })
            .map(|(_, l)| l.raw)
            .collect();
        if !lost.is_empty() {
            files.push(DroppedFile {
                path,
                count: lost.len(),
                sample: lost.iter().take(SAMPLE).cloned().collect(),
                lines: lost.into_iter().take(KEEP).collect(),
            });
        }
    }
    let mut suspects = suspects;
    suspects.extend(rebased.into_iter().map(|(c, _)| c));
    Ok(DropReport {
        files,
        suspects,
        partial,
        unchecked,
    })
}

/// A file's bytes as text: UTF-16 decoded; `None` for other bytes with a NUL
/// in the first 8000 (binary, as git judges it).
fn as_text(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if !bytes.iter().take(8000).any(|b| *b == 0) {
        return Some(String::from_utf8_lossy(bytes));
    }
    // Decoded UTF-16 holds a NUL only where the file has U+0000; bytes
    // that are not UTF-16 keep theirs.
    let text = crate::gate::text_of(bytes);
    (!text.chars().take(8000).any(|c| c == '\0')).then_some(text)
}

/// Lines a merge added, of one kind (code, or lines of long strings), for
/// finding the edit of a dropped line among them.
#[derive(Default)]
struct Added<'a> {
    /// Each added line's code, with the lines (as written) that have it.
    raw_of: HashMap<&'a str, Vec<&'a str>>,
}

/// [`Added`], indexed for look-alikes and by word.
struct Indexed<'a> {
    raw_of: HashMap<&'a str, Vec<&'a str>>,
    look: LookAlikes<'a>,
    /// Added code by the words of its code outside strings: a dropped line
    /// kept inside a longer one the merge wrote (`MAIN` in `MAIN and
    /// BRANCH`) holds its longest word too.
    by_token: HashMap<String, Vec<&'a str>>,
}

impl<'a> Added<'a> {
    fn indexed(self, syn: &comments::Syntax) -> Indexed<'a> {
        let codes: Vec<&'a str> = self.raw_of.keys().copied().collect();
        let look = LookAlikes::new(
            &codes
                .iter()
                .copied()
                .filter(|c| significant(c))
                .collect::<Vec<_>>(),
        );
        let mut by_token: HashMap<String, Vec<&'a str>> = HashMap::new();
        for c in &codes {
            for t in words(&comments::bare(c, syn)) {
                by_token.entry(t.to_owned()).or_default().push(c);
            }
        }
        Indexed {
            raw_of: self.raw_of,
            look,
            by_token,
        }
    }
}

/// Whether `holder` has `part` only inside a string: a message about the
/// line, not the line.
fn quoted(holder: &str, part: &str, syn: &comments::Syntax) -> bool {
    holder.contains(part) && !comments::holds_as_code(holder, part, syn)
}

/// Every key a line from a patch may have in its file: as code, as a
/// comment, or as a line of a long string (out of the patch's sight).
fn patch_keys(raw: &str, syn: &comments::Syntax) -> Vec<String> {
    let mut keys = vec![
        comments::key_alone(raw, syn),
        format!("#{}", raw.trim()),
        format!("\"{}", raw.trim()),
    ];
    keys.dedup();
    keys
}

/// Runs a `git log` or `git show` limited to `paths`:
/// `git <args> --end-of-options <rev> -- <paths>`. Paths go on stdin
/// (`--stdin`) so that many never pass the argument-size limit. git reads
/// stdin a line at a time and drops a trailing `\r`, so a path holding `\n`
/// or `\r` goes on the command line; over 128 KiB of those is an error.
fn with_paths(
    repo: &Repo,
    args: &[&str],
    rev: &str,
    paths: &[&str],
    opts: Opts<'_>,
) -> Result<Vec<u8>, Error> {
    const MAX_ARGV: usize = 128 << 10;
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let (odd, plain): (Vec<&str>, Vec<&str>) = paths.iter().partition(|p| p.contains(['\n', '\r']));
    if odd.iter().map(|p| p.len() + 1).sum::<usize>() > MAX_ARGV {
        return Err(Error::Invalid(
            "too many paths with a line break in their names to pass to git".into(),
        ));
    }
    let mut args = args.to_vec();
    if !plain.is_empty() {
        args.push("--stdin");
    }
    args.extend(["--end-of-options", rev, "--"]);
    args.extend(&odd);
    if plain.is_empty() {
        return repo.ok_with(&args, &opts);
    }
    let stdin = format!("--\n{}\n", plain.join("\n"));
    repo.ok_with(
        &args,
        &Opts {
            stdin: Some(stdin.as_bytes()),
            ..opts
        },
    )
}

/// Commit and path pairs past which the branch's own changes are not read
/// file by file.
const MAX_OWN_PAIRS: usize = 1000;

/// The branch's own (not merge) commits' net change to each line, by file
/// and key: copies added less copies removed. Each line keyed where it
/// stands, in the file before and after each commit: a line removed from
/// inside a docstring is a comment there, whatever it reads as alone, and
/// excuses no live copy.
/// Whether the branch turned round the target's lost line `r` itself, the
/// way its look-alikes `twins` in the merge do: in the branch's version a
/// merge took (its first parent), the line the branch made of the base
/// line (where the merge's two sides parted) that the target's line was
/// made of (see [`pair_line`]). A line the target wrote new, or a base line
/// the branch kept, is no one's but the merge's to turn.
/// Whether a merge on the branch wrote a look-alike of `r`'s line (in
/// `written`, with the merges that wrote each line and its code there)
/// that a later commit edited again (not in the result, `now`): not
/// weakened, or turned round as the branch itself turned it
/// ([`branch_turned`]).
fn merge_took_in(
    repo: &Repo,
    target: &Oid,
    path: &str,
    r: &Rescue,
    (written, now): (&BTreeMap<String, Wrote>, &HashSet<String>),
) -> Result<bool, Error> {
    let syn = r.syn;
    let code = r.line.code.as_str();
    let codes: Vec<(&str, &String, &Vec<Oid>)> = written
        .iter()
        .filter(|(l, w)| !w.code.is_empty() && !now.contains(l.as_str()))
        .map(|(l, w)| (w.code.as_str(), l, &w.merges))
        .collect();
    let refs: Vec<&str> = codes.iter().map(|(c, _, _)| *c).collect();
    let alike: HashSet<&str> = LookAlikes::new(&refs).of(code).into_iter().collect();
    // Only a merge that took the line itself in: its target-side parent
    // has it. An older merge's look-alike of an older version is stale.
    let mut merges: Vec<&Oid> = Vec::new();
    for (_, _, ms) in codes.iter().filter(|(c, _, _)| alike.contains(c)) {
        for m in *ms {
            if !merges.contains(&m) {
                merges.push(m);
            }
        }
    }
    let mut specs = Vec::new();
    let mut asked = Vec::new();
    for m in merges.into_iter().take(OLD_VERSIONS) {
        if let Ok(theirs) = repo.commit(&format!("{m}^2")) {
            specs.push((theirs, path.to_owned()));
            asked.push(m);
        }
    }
    let mut took: HashSet<&Oid> = HashSet::new();
    for (m, body) in asked.into_iter().zip(repo.files_at(&specs, MAX_FILE)?) {
        let Some(body) = body else {
            continue;
        };
        let text = String::from_utf8_lossy(&body);
        let lines: Vec<&str> = text.lines().collect();
        if comments::read(&lines, &syn).1.contains(&r.key) {
            took.insert(m);
        }
    }
    let mut turned: Vec<(&String, Vec<Oid>)> = Vec::new();
    for (c, l, ms) in codes {
        let ms: Vec<Oid> = ms.iter().filter(|m| took.contains(m)).cloned().collect();
        if ms.is_empty() {
            continue;
        }
        if !alike.contains(c) || quoted(c, code, &syn) || comments::has_dead_guard(c, &syn) {
            continue;
        }
        if !comments::weakened(code, c, &syn, true, false) {
            return Ok(true);
        }
        if comments::only_turned(code, c, &syn, true, false) {
            turned.push((l, ms));
        }
    }
    let turned: Vec<(&String, &Vec<Oid>)> = turned.iter().map(|(l, ms)| (*l, ms)).collect();
    Ok(!turned.is_empty() && branch_turned(repo, target, path, r, &turned)?)
}

fn branch_turned(
    repo: &Repo,
    target: &Oid,
    path: &str,
    r: &Rescue,
    twins: &[(&String, &Vec<Oid>)],
) -> Result<bool, Error> {
    let syn = comments::syntax(path);
    let mut merges: Vec<&Oid> = Vec::new();
    for m in twins.iter().flat_map(|(_, ms)| ms.iter()) {
        if !merges.contains(&m) {
            merges.push(m);
        }
    }
    let mut specs = vec![(target.clone(), path.to_owned())];
    let mut used = Vec::new();
    for m in merges.into_iter().take(OLD_VERSIONS) {
        let (Ok(mine), Ok(theirs)) = (
            repo.commit(&format!("{m}^1")),
            repo.commit(&format!("{m}^2")),
        ) else {
            continue;
        };
        if let Some(parted) = repo.merge_bases(&mine, &theirs)?.into_iter().next() {
            specs.push((parted, path.to_owned()));
            specs.push((mine, path.to_owned()));
            used.push(m);
        }
    }
    let bodies = repo.files_at(&specs, MAX_FILE)?;
    let read = |body: &Option<Vec<u8>>| -> Option<(Vec<String>, Vec<String>)> {
        let text = String::from_utf8_lossy(body.as_ref()?);
        let lines: Vec<&str> = text.lines().collect();
        let (code, keys) = comments::read(&lines, &syn);
        Some((keys, code))
    };
    let Some(t) = bodies.first().and_then(read) else {
        return Ok(false);
    };
    let Some(at) = t.0.iter().position(|k| *k == r.key) else {
        return Ok(false);
    };
    // The syntax of the code the line is in (a markup file's `<script>`).
    let line_syn = bodies
        .first()
        .and_then(Option::as_ref)
        .and_then(|b| {
            let text = String::from_utf8_lossy(b);
            let lines: Vec<&str> = text.lines().collect();
            comments::regions(path, &lines).get(at).copied().flatten()
        })
        .unwrap_or(syn);
    let code_of = |l: &str| {
        comments::read(&[l], &syn)
            .0
            .into_iter()
            .next()
            .unwrap_or_default()
    };
    for (m, pair) in used.into_iter().zip(bodies[1..].chunks(2)) {
        let [base, mine] = pair else {
            continue;
        };
        let (Some(base), Some(mine)) = (read(base), read(mine)) else {
            continue;
        };
        let Some(made_of) = pair_line(&t, &base, at) else {
            continue;
        };
        if mine.0.contains(&base.0[made_of]) {
            continue;
        }
        let Some(o) = pair_line(&base, &mine, made_of) else {
            continue;
        };
        if twins
            .iter()
            .filter(|(_, ms)| ms.contains(m))
            .any(|(tw, _)| comments::turned_by(&mine.1[o], &code_of(tw), &r.line.code, &line_syn))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn own_changes(
    repo: &Repo,
    base: &Oid,
    branch: &Oid,
    paths: &[&str],
) -> Result<HashMap<String, HashMap<String, i64>>, Error> {
    if paths.is_empty() {
        return Ok(HashMap::new());
    }
    let range = format!("{base}..{branch}");
    let args = vec![
        "log",
        "--no-merges",
        "--full-history",
        "--no-renames",
        "--format=@@gitgo %H %P",
        "--name-status",
    ];
    let log = String::from_utf8_lossy(&with_paths(repo, &args, &range, paths, Opts::default())?)
        .into_owned();
    let wanted: HashSet<&str> = paths.iter().copied().collect();
    // Commit, its parent, the path, and whether the file is there before
    // and after the commit.
    let mut pairs: Vec<(Oid, Option<Oid>, String, bool, bool)> = Vec::new();
    let mut current: Option<(Oid, Option<Oid>)> = None;
    for line in log.lines() {
        if let Some(rest) = line.strip_prefix("@@gitgo ") {
            let mut it = rest.split_whitespace();
            current = match it.next() {
                Some(c) => Some((Oid::parse(c)?, it.next().map(Oid::parse).transpose()?)),
                None => None,
            };
        } else if let Some((status, path)) = line.split_once('\t')
            && let Some((c, p)) = &current
        {
            // `src/caf\303\251.rs`, quoted: decoded.
            let path = if path.starts_with('"') {
                unquote_c(path).unwrap_or_else(|| path.to_owned())
            } else {
                path.to_owned()
            };
            if !wanted.contains(path.as_str()) {
                continue;
            }
            pairs.push((
                c.clone(),
                p.clone(),
                path,
                !status.starts_with('A'),
                !status.starts_with('D'),
            ));
        }
    }
    if pairs.len() > MAX_OWN_PAIRS {
        return own_additions(repo, base, branch, paths);
    }
    let mut specs = Vec::new();
    for (c, p, path, before, after) in &pairs {
        if *before {
            let Some(p) = p else {
                return own_additions(repo, base, branch, paths);
            };
            specs.push((p.clone(), path.clone()));
        }
        if *after {
            specs.push((c.clone(), path.clone()));
        }
    }
    let mut bodies = repo.files_at(&specs, MAX_FILE)?.into_iter();
    let mut net: HashMap<String, HashMap<String, i64>> = HashMap::new();
    for (_, _, path, before, after) in &pairs {
        let syn = comments::syntax(path);
        // A file that should be there and cannot be read (too big): no
        // removal of the branch's is trusted.
        let mut side = |there: bool| -> Option<Vec<String>> {
            if !there {
                return Some(Vec::new());
            }
            let body = bodies.next().flatten()?;
            if body.iter().take(8000).any(|b| *b == 0) {
                return Some(Vec::new());
            }
            let text = String::from_utf8_lossy(&body);
            let lines: Vec<&str> = text.lines().collect();
            Some(comments::read(&lines, &syn).1)
        };
        let old = side(*before);
        let new = side(*after);
        let (Some(old), Some(new)) = (old, new) else {
            return own_additions(repo, base, branch, paths);
        };
        let file = net.entry(path.clone()).or_default();
        for k in old {
            *file.entry(k).or_insert(0) -= 1;
        }
        for k in new {
            *file.entry(k).or_insert(0) += 1;
        }
    }
    for file in net.values_mut() {
        file.retain(|_, n| *n != 0);
    }
    Ok(net)
}

/// Lines the branch's own commits added, under every key each may have
/// where it stands, and no removals: what is known when the commits cannot
/// be read file by file. More copies added and none removed: nothing is
/// excused that should not be.
fn own_additions(
    repo: &Repo,
    base: &Oid,
    branch: &Oid,
    paths: &[&str],
) -> Result<HashMap<String, HashMap<String, i64>>, Error> {
    let mut net: HashMap<String, HashMap<String, i64>> = HashMap::new();
    for (path, lines) in own_added_lines(repo, base, branch, paths)? {
        let syn = comments::syntax(&path);
        let file = net.entry(path).or_default();
        for (l, n) in lines {
            let n = i64::try_from(n).unwrap_or(i64::MAX);
            for k in patch_keys(&l, &syn) {
                *file.entry(k).or_insert(0) += n;
            }
        }
    }
    Ok(net)
}

/// The lines the branch's own commits added (not its merges), as written,
/// by file, with how often.
fn own_added_lines(
    repo: &Repo,
    base: &Oid,
    branch: &Oid,
    paths: &[&str],
) -> Result<HashMap<String, HashMap<String, usize>>, Error> {
    let range = format!("{base}..{branch}");
    let args = vec![
        "log",
        "--no-merges",
        "--full-history",
        "--format=",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
    ];
    let out = with_paths(
        repo,
        &args,
        &range,
        paths,
        Opts {
            no_attributes: true,
            ..Opts::default()
        },
    )?;
    Ok(parse_counts(&String::from_utf8_lossy(&out), '+'))
}

/// Copies of the wanted lines the branch's own commits added, by key, past
/// those the target added to the same file (two sides adding one line in
/// one file merge into one copy): copies the merged tree has on top of the
/// target's.
fn branch_copies(
    repo: &Repo,
    base: &Oid,
    target: &Oid,
    branch: &Oid,
    want: &Want,
    timeout: Duration,
) -> Result<(HashMap<String, usize>, BTreeSet<String>), Error> {
    let mut out = HashMap::new();
    if want.is_empty() {
        return Ok((out, BTreeSet::new()));
    }
    // Only files the branch's own commits changed can hold a copy it added:
    // counting the rest (thousands of handlers the target touched) only
    // risks leaving the key uncounted.
    let touched = own_touched(repo, base, branch, timeout)?;
    let (counts, uncounted) =
        count_keys(repo, &[branch, target, base], want, Some(&touched), timeout)?;
    let [on_branch, on_target, on_base]: [Counts; 3] = counts.try_into().unwrap_or_default();
    let paths: BTreeSet<&str> = on_branch
        .values()
        .flat_map(|f| f.keys().map(String::as_str))
        .collect();
    let paths: Vec<&str> = paths.into_iter().collect();
    if paths.is_empty() {
        return Ok((out, uncounted));
    }
    let own = own_changes(repo, base, branch, &paths)?;
    let at = |m: &Counts, k: &str, p: &str| m.get(k).and_then(|f| f.get(p)).copied().unwrap_or(0);
    for k in want.keys() {
        let mut n = 0;
        for p in &paths {
            let mine = own
                .get(*p)
                .and_then(|f| f.get(k))
                .map_or(0, |net| usize::try_from(*net).unwrap_or(0));
            let theirs = at(&on_target, k, p).saturating_sub(at(&on_base, k, p));
            n += mine.saturating_sub(theirs);
        }
        if n > 0 {
            out.insert(k.clone(), n);
        }
    }
    Ok((out, uncounted))
}

/// Rebased commits (commit id and earliest written timestamp) and whether
/// more than [`REBASED`] existed.
type RebasedCommits = (Vec<(Oid, i64)>, bool);

/// Commits rewritten after they were written, with when they were
/// written. Read from the branch's reflog where it shows a rebase or a
/// cherry-pick (dates cannot tell `git rebase --ignore-date` from an edit):
/// every commit but those made on the branch by hand since, as written when
/// the branch was created. Otherwise from dates: a committer date over a
/// minute past the author date (a rebase, a cherry-pick), or an author date
/// over a minute before a commit it stands on (a rebase that kept the old
/// dates, `--committer-date-is-author-date`). At most [`REBASED`] of them,
/// and whether there were more. Not checked when what a reset left staged
/// could not be read, in a reflog or a HEAD log: why, by file.
fn rebased_commits(
    repo: &Repo,
    base: &Oid,
    branch: &Oid,
) -> Result<Checked<RebasedCommits>, Error> {
    let rewritten = rewrites(repo, branch)?;
    let out = repo.text(&[
        "log",
        "--boundary",
        "--topo-order",
        "--reverse",
        "--format=%m %H %at %ct %P",
        &format!("{base}..{branch}"),
    ])?;
    // The latest committer date each commit stands on, its own included.
    let mut latest: HashMap<&str, i64> = HashMap::new();
    let mut v = Vec::new();
    // Those read as rebased from the reflog: written when the branch was
    // created, unless the same change was made on it by hand later.
    let mut by_reflog: Vec<usize> = Vec::new();
    // The branch's own commits, for the worktrees' HEAD logs.
    let mut own: HashSet<&str> = HashSet::new();
    for l in out.lines() {
        let mut it = l.split(' ');
        let (Some(mark), Some(h), Some(at), Some(ct)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let (Ok(at), Ok(ct)) = (at.parse::<i64>(), ct.parse::<i64>()) else {
            continue;
        };
        let parents: Vec<&str> = it.filter(|p| !p.is_empty()).collect();
        let under = parents
            .iter()
            .filter_map(|p| latest.get(p).copied())
            .max()
            .unwrap_or(i64::MIN);
        latest.insert(h, ct.max(under));
        if mark == "-" || parents.len() > 1 {
            // A boundary commit (on the target), or a merge.
            continue;
        }
        own.insert(h);
        if let Some(r) = rewritten.as_ref().filter(|r| !r.fresh.contains_key(h)) {
            v.push((Oid::parse(h)?, at.min(r.created)));
            by_reflog.push(v.len() - 1);
        } else if ct - at > 60 || at.saturating_add(60) < under {
            // Made on the branch by hand, or no reflog: read from its dates.
            v.push((Oid::parse(h)?, at));
        }
    }
    let mut more = v.len() > REBASED;
    v.truncate(REBASED);
    by_reflog.retain(|&i| i < v.len());
    if let Some(r) = &rewritten
        && !by_reflog.is_empty()
        && !r.fresh.is_empty()
    {
        // A rebase that only moved a commit made by hand (the same patch)
        // keeps when it was made: a line it removes it removed on purpose.
        let mut hand: Vec<(&String, &i64)> = r.fresh.iter().collect();
        hand.sort_by_key(|(_, t)| std::cmp::Reverse(**t));
        hand.truncate(HAND_COMMITS);
        let hand_ids = patch_ids(
            repo,
            &hand.iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(),
        )?;
        let mut made: HashMap<&str, i64> = HashMap::new();
        for (h, t) in &hand {
            if let Some(id) = hand_ids.get(h.as_str()) {
                let e = made.entry(id.as_str()).or_insert(**t);
                *e = (*e).min(**t);
            }
        }
        let moved: Vec<String> = by_reflog
            .iter()
            .map(|&i| v[i].0.as_str().to_owned())
            .collect();
        let moved_ids = patch_ids(repo, &moved.iter().map(String::as_str).collect::<Vec<_>>())?;
        for &i in &by_reflog {
            if let Some(t) = moved_ids
                .get(v[i].0.as_str())
                .and_then(|id| made.get(id.as_str()))
            {
                v[i].1 = *t;
            }
        }
    }
    // Content a reset left staged, committed later, maybe on another branch.
    let mut unread: Vec<String> = rewritten
        .as_ref()
        .map(|r| r.unread.clone())
        .unwrap_or_default();
    match carried_in_worktrees(repo, &own)? {
        Checked::Checked(carried) => {
            for (h, t) in carried {
                if let Some(e) = v.iter_mut().find(|(o, _)| o.as_str() == h) {
                    e.1 = e.1.min(t);
                } else {
                    v.push((Oid::parse(&h)?, t));
                }
            }
        }
        Checked::NotChecked(why) => unread.push(why),
    }
    if !unread.is_empty() {
        unread.sort();
        unread.dedup();
        return Ok(Checked::NotChecked(unread.join(", ")));
    }
    more |= v.len() > REBASED;
    v.truncate(REBASED);
    Ok(Checked::Checked((v, more)))
}

/// Commits made by hand read from a reflog for [`patch_ids`], newest first.
const HAND_COMMITS: usize = 500;

/// The stable patch id of each of `commits` (merges and commits this clone
/// does not have left out), by commit.
fn patch_ids(repo: &Repo, commits: &[&str]) -> Result<HashMap<String, String>, Error> {
    let mut have: Vec<Oid> = Vec::new();
    for c in commits {
        if let Ok(oid) = Oid::parse(c) {
            have.push(oid);
        }
    }
    let kinds = repo.object_sizes(&have.iter().collect::<Vec<_>>())?;
    let have: Vec<&str> = have
        .iter()
        .zip(kinds)
        .filter(|(_, k)| k.as_ref().is_some_and(|(kind, _)| kind == "commit"))
        .map(|(o, _)| o.as_str())
        .collect();
    if have.is_empty() {
        return Ok(HashMap::new());
    }
    let mut args = vec![
        "log",
        "--no-walk=unsorted",
        "--no-merges",
        "-p",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--format=commit %H",
    ];
    args.extend(have);
    let patch = repo.ok_with(
        &args,
        &Opts {
            no_attributes: true,
            ..Opts::default()
        },
    )?;
    let out = repo.ok_with(
        &["patch-id", "--stable"],
        &Opts {
            stdin: Some(&patch),
            ..Opts::default()
        },
    )?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(id, c)| (c.trim().to_owned(), id.to_owned()))
        .collect())
}

/// How much of an untrusted run is read line by line: commits made on an
/// untrusted tip that take out a suspect line (one a stale tip lacked too),
/// and commits read at all. Past either, they count as rewritten.
#[derive(Clone)]
struct Budget {
    suspect: usize,
    reads: usize,
    /// Whether a stale tip is behind its reset's target, by `(tip, base)`:
    /// read once however many commits follow the reset.
    ahead: BTreeMap<(String, String), bool>,
}

/// A tip a reset (or a move the log does not name) left at `base`: the
/// index, or the files, may still hold `base..tip`'s change, and carry it
/// across checkouts (`checkout -m` merges it into files the checkout
/// changes).
#[derive(Clone)]
struct Stale {
    tip: Oid,
    base: Oid,
}

impl Stale {
    fn new(tip: &Oid, base: &Oid) -> Self {
        Self {
            tip: tip.clone(),
            base: base.clone(),
        }
    }
}

const STALE_READS: Budget = Budget {
    suspect: 200,
    reads: 2000,
    ahead: BTreeMap::new(),
};

/// Whether `commit`, made on `parent` after a reset, may hold a removal a
/// tip the reset left (`stale`) made: a `reset --soft` or `--mixed` leaves
/// that tip's change from the reset's base staged or in the files. A line
/// the commit takes out is suspect when that change took it out too (the
/// base has more copies of it than the stale tip); a line the stale change
/// never touched is the commit's own, however long ago the reset was, and
/// after a reset that moved the branch forward, so are all its removals
/// from a file where it keeps most of what the change took out (it does
/// not hold the stale file: `reset --hard origin/<branch>`, then an edit). A
/// suspect removal is the commit's own only when the commits that made it,
/// between the base and the stale tip, were all made by hand (`fresh`):
/// undoing a commit to redo or squash it.
///
/// `None` when every removal is the commit's own; otherwise when the
/// carried content was written: the earliest author date of the commits
/// that took a suspect line out, or the earliest possible time when the
/// stale tip never had the line (a merge dropped it, or the tip is older
/// than it). Binary files are read as text. Not checked, with the file or
/// the limit, when anything could not be read: a file over [`STALE_FILE`],
/// a commit that removes lines from more than
/// [`STALE_PATHS`] files, a read budget spent, or git failing. Never "made
/// by hand" for what was not read.
#[allow(
    clippy::too_many_lines,
    reason = "read the commit, the files, the suspects, then when they were written"
)]
fn carries_stale(
    repo: &Repo,
    parent: &Oid,
    commit: &Oid,
    stale: &[Stale],
    fresh: &HashMap<String, i64>,
    budget: &mut Budget,
) -> Checked<Option<i64>> {
    let not = |what: &str, why: &str| {
        Checked::not_checked(format!(
            "{} ({why}, in {} after a reset)",
            clip_reason(what),
            commit.short()
        ))
    };
    // `--text`: a file git would diff as binary (UTF-16 text too) shows no
    // lines, so what the commit took out of it went unseen. Read as text
    // here and in [`stale_removal`], its "lines" are compared like any.
    let patch = match repo.ok_with(
        &[
            "diff",
            "-U0",
            "--text",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--end-of-options",
            parent.as_str(),
            commit.as_str(),
        ],
        &Opts {
            no_attributes: true,
            ..Opts::default()
        },
    ) {
        Ok(p) => p,
        Err(e) => return not(commit.short(), &format!("git diff failed: {e}")),
    };
    let patch = String::from_utf8_lossy(&patch);
    let mut removed = parse_removals(&patch);
    removed.retain(|_, lines| !lines.is_empty());
    if removed.is_empty() {
        return Checked::Checked(None);
    }
    if budget.reads == 0 {
        return not(
            commit.short(),
            &format!("over {} commits after resets read", STALE_READS.reads),
        );
    }
    if removed.len() > STALE_PATHS {
        return not(
            commit.short(),
            &format!("removes lines from over {STALE_PATHS} files"),
        );
    }
    budget.reads -= 1;
    let revs: Vec<Oid> = [parent, commit]
        .into_iter()
        .chain(stale.iter().map(|s| &s.tip))
        .chain(stale.iter().map(|s| &s.base))
        .cloned()
        .collect();
    let paths: Vec<&String> = removed.keys().collect();
    let specs: Vec<(Oid, String)> = paths
        .iter()
        .flat_map(|p| revs.iter().map(|r| (r.clone(), (*p).clone())))
        .collect();
    let files = match repo.files_at(&specs, STALE_FILE) {
        Ok(f) => f,
        Err(e) => return not(commit.short(), &format!("git cat-file failed: {e}")),
    };
    // `files_at` gives no bytes both for a file that is not there (no
    // lines: right) and for one over the cap (not read: unknown). Which
    // one is asked again.
    let unread: Vec<&(Oid, String)> = specs
        .iter()
        .zip(&files)
        .filter(|(_, f)| f.is_none())
        .map(|(s, _)| s)
        .collect();
    if !unread.is_empty() {
        let blobs = match blobs_at(repo, &unread) {
            Ok(b) => b,
            Err(e) => return not(commit.short(), &format!("git cat-file failed: {e}")),
        };
        let mut big: Vec<&str> = unread
            .iter()
            .zip(blobs)
            .filter(|(_, blob)| *blob)
            .map(|((_, p), _)| p.as_str())
            .collect();
        if !big.is_empty() {
            big.sort_unstable();
            big.dedup();
            return not(&big.join(", "), &format!("over {} MiB", STALE_FILE >> 20));
        }
    }
    // Whether each stale tip is behind its reset's target (a forward sync),
    // read only when needed and once per reset; unreadable reads as not
    // (more lines stay suspect).
    let ahead = &mut budget.ahead;
    let mut forward = |j: usize| {
        let (tip, base) = (&revs[2 + j], &revs[2 + stale.len() + j]);
        *ahead
            .entry((tip.as_str().to_owned(), base.as_str().to_owned()))
            .or_insert_with(|| repo.is_ancestor(tip, base).unwrap_or(false))
    };
    let suspect = suspect_lines(&paths, &files, &removed, stale.len(), &mut forward);
    if suspect.iter().all(Vec::is_empty) {
        return Checked::Checked(None);
    }
    // Only commits with a suspect line count against this.
    if budget.suspect == 0 {
        return not(
            commit.short(),
            &format!(
                "over {} commits with a suspect line after resets",
                STALE_READS.suspect
            ),
        );
    }
    budget.suspect -= 1;
    let mut written: Option<i64> = None;
    for (pairs, s) in suspect.iter().zip(stale) {
        if pairs.is_empty() {
            continue;
        }
        match stale_removal(repo, &s.base, &s.tip, pairs, fresh) {
            Checked::Checked(Some(t)) => written = Some(written.map_or(t, |w| w.min(t))),
            Checked::Checked(None) => {}
            Checked::NotChecked(why) => return not(commit.short(), &why),
        }
    }
    Checked::Checked(written)
}

/// Files read by [`carries_stale`] past this are not read: the commit is
/// not checked (never read as having no lines there).
const STALE_FILE: u64 = 8 << 20;
/// Files one commit after a reset may take lines out of before it is not
/// checked.
const STALE_PATHS: usize = 200;

/// A reason for a person, kept to one short line.
fn clip_reason(s: &str) -> String {
    const MAX: usize = 200;
    let s = crate::one_line(s);
    if s.len() <= MAX {
        return s.into_owned();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Whether each `rev:path` is a blob (`false`: not there, a folder or a
/// submodule), read in one `cat-file --batch-check`. A name holding a line
/// break is looked up in its tree instead (git's answer for a missing one
/// would split). An answer that does not read is an error.
fn blobs_at(repo: &Repo, specs: &[&(Oid, String)]) -> Result<Vec<bool>, Error> {
    let mut out = vec![false; specs.len()];
    let mut input = Vec::new();
    let mut batched = Vec::new();
    for (i, (rev, path)) in specs.iter().enumerate() {
        if path.contains('\n') {
            out[i] = repo.file_at(rev, path)?.is_some_and(|e| e.kind == "blob");
        } else {
            input.extend_from_slice(format!("{rev}:{path}").as_bytes());
            input.push(0);
            batched.push(i);
        }
    }
    if batched.is_empty() {
        return Ok(out);
    }
    let raw = repo.ok_with(
        &["cat-file", "-z", "--batch-check=%(objecttype)"],
        &Opts {
            stdin: Some(&input),
            ..Opts::default()
        },
    )?;
    let text = String::from_utf8_lossy(&raw);
    let answers: Vec<&str> = text.lines().collect();
    if answers.len() != batched.len() {
        return Err(Error::Git(
            "git cat-file --batch-check: short output".into(),
        ));
    }
    for (i, a) in batched.into_iter().zip(answers) {
        let other = matches!(a, "tree" | "commit" | "tag") || a.ends_with(" missing");
        if a != "blob" && !other {
            return Err(Error::Git(format!(
                "git cat-file --batch-check: `{}`",
                clip_reason(a)
            )));
        }
        out[i] = a == "blob";
    }
    Ok(out)
}

/// The `(path, line)` pairs `carries_stale` reads as suspect, by stale tip:
/// `files` holds, per path, the parent's, the commit's, then the `n` stale
/// tips' and the `n` bases' copies; `forward(j)` is whether stale tip `j`
/// is behind its reset's target. `None` is a file that is not there (no
/// lines): the caller never passes one it could not read.
fn suspect_lines<'p>(
    paths: &[&'p String],
    files: &[Option<Vec<u8>>],
    removed: &Removals,
    n: usize,
    forward: &mut impl FnMut(usize) -> bool,
) -> Vec<Vec<(&'p str, String)>> {
    let width = 2 + 2 * n;
    // Lines by count, as matched whatever the indent.
    let counts = |file: &Option<Vec<u8>>| -> HashMap<String, usize> {
        let mut m = HashMap::new();
        if let Some(b) = file {
            for l in String::from_utf8_lossy(b).lines() {
                *m.entry(l.trim().to_owned()).or_insert(0) += 1;
            }
        }
        m
    };
    let get = |m: &HashMap<String, usize>, k: &str| m.get(k).copied().unwrap_or(0);
    // Suspect `(path, line)` pairs, by stale tip.
    let mut suspect: Vec<Vec<(&str, String)>> = vec![Vec::new(); n];
    for (i, p) in paths.iter().enumerate() {
        let c: Vec<HashMap<String, usize>> = files[i * width..(i + 1) * width]
            .iter()
            .map(counts)
            .collect();
        let (was, now) = (&c[0], &c[1]);
        for j in 0..n {
            let (tip, base) = (&c[2 + j], &c[2 + n + j]);
            // After a forward sync (the stale tip is behind the target, as
            // with `reset --hard origin/<branch>`), a commit that keeps most
            // of what the undone change took out of this file (copies of
            // lines with a letter or digit in them) does not hold the stale
            // file, so its removals here are its own. Most, not some: a
            // re-commit of the old file with new code that happens to repeat
            // one such line is still read as one. Only forward: undoing a
            // rebase and committing its content again with new code that
            // copies the stripped lines elsewhere keeps their count too.
            let (mut kept, mut lost) = (0usize, 0usize);
            for (k, b) in base {
                let gone = b.saturating_sub(get(tip, k));
                if gone == 0 || !k.chars().any(char::is_alphanumeric) {
                    continue;
                }
                let back = get(now, k).saturating_sub(get(tip, k)).min(gone);
                kept += back;
                lost += gone - back;
            }
            if kept > lost && forward(j) {
                continue;
            }
            for l in &removed[*p] {
                let key = l.trim();
                if get(now, key) < get(was, key) && get(base, key) > get(tip, key) {
                    suspect[j].push((p.as_str(), key.to_owned()));
                }
            }
        }
    }
    suspect
}

/// How the stale `tip` lost each `(path, line)` in `pairs` since `base`:
/// `None` when commits made by hand (`fresh`), and only they, took each
/// out. Otherwise when the content was written: the earliest author date
/// of a commit not made by hand that took one out, or the earliest
/// possible time when nothing did. A tip that never had the line (a merge
/// on it dropped the line, or it is older than the line) did not take it
/// out on any date: a line the target had before the tip was written is
/// lost all the same. Not checked when git fails, a header does not read,
/// or over [`STALE_BETWEEN`] commits lie between.
fn stale_removal(
    repo: &Repo,
    base: &Oid,
    tip: &Oid,
    pairs: &[(&str, String)],
    fresh: &HashMap<String, i64>,
) -> Checked<Option<i64>> {
    let range = format!("{base}..{tip}");
    let limit = format!("--max-count={}", STALE_BETWEEN + 1);
    let marker = log_marker();
    let format = format!("--format={marker} %H %at");
    let args = [
        "log",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--text",
        "--diff-merges=first-parent",
        format.as_str(),
        limit.as_str(),
    ];
    let mut wanted: Vec<&str> = pairs.iter().map(|(p, _)| *p).collect();
    wanted.sort_unstable();
    wanted.dedup();
    let log = match with_paths(
        repo,
        &args,
        &range,
        &wanted,
        Opts {
            no_attributes: true,
            ..Opts::default()
        },
    ) {
        Ok(log) => log,
        Err(e) => return Checked::not_checked(format!("git log {}: {e}", tip.short())),
    };
    let log = String::from_utf8_lossy(&log);
    let mut between: Vec<(&str, i64, Removals)> = Vec::new();
    for (head, patch) in log_commits(&log, &marker) {
        // A header that does not read is read as nothing known.
        let parsed = head
            .trim()
            .split_once(' ')
            .and_then(|(h, at)| Some((h, at.parse::<i64>().ok()?)));
        let Some((h, at)) = parsed else {
            return Checked::not_checked(format!(
                "git log {}: a header that does not read",
                tip.short()
            ));
        };
        between.push((h, at, parse_removals(patch)));
    }
    if between.len() > STALE_BETWEEN {
        return Checked::not_checked(format!(
            "over {STALE_BETWEEN} commits between {} and the reset's target",
            tip.short()
        ));
    }
    let mut carried: Option<i64> = None;
    for (path, key) in pairs {
        let makers: Vec<(&str, i64)> = between
            .iter()
            .filter(|(_, _, r)| {
                r.get(*path)
                    .is_some_and(|ls| ls.iter().any(|l| l.trim() == key))
            })
            .map(|(h, at, _)| (*h, *at))
            .collect();
        let earliest = makers
            .iter()
            .filter(|(h, _)| !fresh.contains_key(*h))
            .map(|(_, at)| *at)
            .min();
        let at = if makers.is_empty() {
            Some(i64::MIN)
        } else {
            earliest
        };
        if let Some(at) = at {
            carried = Some(carried.map_or(at, |c| c.min(at)));
        }
    }
    Checked::Checked(carried)
}

/// Commits read between a stale tip and its reset's target; past this the
/// commit after the reset is not checked.
const STALE_BETWEEN: usize = 200;

/// Removed lines by file, as [`parse_removals`] reads them.
type Removals = HashMap<String, BTreeSet<String>>;

/// HEAD logs over this are not read: what a reset before the part read
/// left staged is unknown, so the branch is not checked (it was the last
/// 16 MiB, read as if the index was in step where the cut fell).
const HEAD_LOG: u64 = 64 << 20;

/// The HEAD log of every worktree (the train's own check worktrees left
/// out), read whole from its file: each `old new identity time zone\tmessage`,
/// oldest first; a link is not followed. A log over `max` bytes is not
/// checked, with its path: a reset in a part not read may have left
/// content staged that a commit in the part read carries, and no line of
/// the log says what the index held. A log that is there but cannot be
/// read is an error, never "no evidence".
fn head_logs(repo: &Repo, max: u64) -> Result<Vec<Checked<String>>, Error> {
    use std::io::{ErrorKind, Read};
    let common = repo.common_dir();
    let mut files = vec![common.join("logs").join("HEAD")];
    match std::fs::read_dir(common.join("worktrees")) {
        Ok(dir) => {
            for e in dir {
                let e = e?;
                let locked = std::fs::read_to_string(e.path().join("locked")).unwrap_or_default();
                if !locked.contains(crate::train::CHECK_LOCK) {
                    files.push(e.path().join("logs").join("HEAD"));
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut logs = Vec::new();
    for f in &files {
        let meta = match std::fs::symlink_metadata(f) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() {
            continue;
        }
        let too_long = || {
            let name = f.strip_prefix(common).unwrap_or(f);
            Checked::not_checked(format!(
                "{} (HEAD log over {} MiB, not read for what a reset left staged; `git reflog expire` shortens it)",
                clip_reason(&name.display().to_string()),
                max >> 20
            ))
        };
        if meta.len() > max {
            logs.push(too_long());
            continue;
        }
        // One byte past the cap tells a log that grew since from one
        // that fits: `take` alone would cut it without a word.
        let mut bytes = Vec::new();
        std::fs::File::open(f)?
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            logs.push(too_long());
            continue;
        }
        logs.push(Checked::Checked(
            String::from_utf8_lossy(&bytes).into_owned(),
        ));
    }
    Ok(logs)
}

/// Commits in `wanted` that a worktree's HEAD log shows were made while
/// the index might still hold what a reset (or a move the log does not
/// name) left staged, with when that content was written: the same reading
/// as [`read_reflog`], but across branches, so content staged on one
/// branch and committed on another (`reset --soft`, `checkout -b`, commit)
/// is caught. A checkout, fast-forward or pull keeps the index as it is;
/// a rebase, cherry-pick, `am`, revert or amend runs only on an index in
/// step. A gap in the log (entries expired) is unknown, not suspect. Not
/// checked when a log is over [`HEAD_LOG`] or a commit after a reset could
/// not be read ([`carries_stale`]): why, for each.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over each log, entry by entry"
)]
fn carried_in_worktrees(
    repo: &Repo,
    wanted: &HashSet<&str>,
) -> Result<Checked<HashMap<String, i64>>, Error> {
    let mut out: HashMap<String, i64> = HashMap::new();
    if wanted.is_empty() {
        return Ok(Checked::Checked(out));
    }
    let mut unread: Vec<String> = Vec::new();
    for log in head_logs(repo, HEAD_LOG)? {
        let log = match log {
            Checked::Checked(log) => log,
            Checked::NotChecked(why) => {
                unread.push(why);
                continue;
            }
        };
        let mut fresh: HashMap<String, i64> = HashMap::new();
        let mut tip: Option<(Oid, bool)> = None;
        let mut stale: Vec<Stale> = Vec::new();
        let mut budget = STALE_READS;
        for line in log.lines() {
            let Some((old, new, t, msg)) = head_entry(line) else {
                continue;
            };
            if tip.as_ref().is_some_and(|(at, _)| *at != old) {
                tip = None;
                stale.clear();
            }
            let starts = |w: &[&str]| w.iter().any(|w| msg.starts_with(w));
            let kept = tip.as_ref().is_none_or(|(_, ok)| *ok);
            let carries_index = starts(&["checkout:", "merge", "pull"]);
            let moved = starts(&["reset", "branch: Reset"]);
            let in_step = if moved {
                false
            } else if starts(&[
                "commit (amend)",
                "rebase",
                "pull --rebase",
                "cherry-pick",
                "am:",
                "clone:",
                "revert:",
            ]) {
                if msg.starts_with("revert:") {
                    fresh.insert(new.as_str().to_owned(), t);
                }
                true
            } else if msg.starts_with("commit") {
                let judged = !kept && !stale.is_empty() && wanted.contains(new.as_str());
                let written = if judged {
                    carries_stale(repo, &old, &new, &stale, &fresh, &mut budget)
                } else {
                    Checked::Checked(None)
                };
                match written {
                    Checked::Checked(Some(w)) => {
                        let e = out.entry(new.as_str().to_owned()).or_insert(w);
                        *e = (*e).min(w);
                    }
                    Checked::Checked(None) if kept || judged => {
                        fresh.insert(new.as_str().to_owned(), t);
                    }
                    Checked::Checked(None) => {}
                    // Never made by hand: nothing is known about it.
                    Checked::NotChecked(why) => unread.push(why),
                }
                kept
            } else if carries_index {
                kept
            } else {
                false
            };
            match &tip {
                _ if in_step => stale.clear(),
                Some((at, true)) => {
                    stale = vec![Stale::new(at, &new)];
                    budget = STALE_READS;
                }
                Some((at, false)) => {
                    let unnamed = !moved && !carries_index && !msg.starts_with("commit");
                    if (moved || unnamed) && !stale.iter().any(|s| s.tip == *at) {
                        stale.push(Stale::new(at, &new));
                    }
                }
                None => {}
            }
            tip = Some((new, in_step));
        }
    }
    if unread.is_empty() {
        Ok(Checked::Checked(out))
    } else {
        unread.sort();
        unread.dedup();
        Ok(Checked::NotChecked(unread.join(", ")))
    }
}

/// One HEAD log line: `(old, new, time, message)`. The file is plain text
/// in `.git` and its ids go to git as arguments, so a line whose ids are not
/// full hex ids is skipped (a gap: unknown, not evidence).
fn head_entry(line: &str) -> Option<(Oid, Oid, i64, &str)> {
    let (head, msg) = line.split_once('\t').unwrap_or((line, ""));
    let mut ids = head.split(' ');
    let (old, new) = (Oid::parse(ids.next()?).ok()?, Oid::parse(ids.next()?).ok()?);
    let t = head.rsplit(' ').nth(1)?.parse::<i64>().ok()?;
    Some((old, new, t, msg))
}

/// What a branch's reflog says about rewrites: when the branch was created
/// (its oldest entry), and the commits made on it by hand, which were not
/// rewritten. `None` without a reflog, or with one that shows no rewrite.
struct Rewrites {
    created: i64,
    /// Commits made by hand, with when.
    fresh: HashMap<String, i64>,
    /// Why a commit after a reset could not be read ([`carries_stale`]):
    /// the branch is not checked.
    unread: Vec<String>,
}

/// Reads each local branch at `branch` from its reflog, oldest entry first.
/// A `commit:` entry is made by hand when it was built on the tip the entry
/// before it left, and that tip came from something that leaves the index
/// in step with it (creating the branch, a commit made by hand, a rebase,
/// cherry-pick, amend, merge or pull). A `reset` (or a move the reflog does
/// not name) may have left the old tip's content staged (`--soft`) or not
/// (`--hard`): the reflog does not say which. Until the index is known to be
/// in step again, each commit is read against the tips the resets left: one
/// that removes a line those tips lacked too may be their content committed
/// again, and counts as rewritten; splitting it in two, or committing
/// something empty first, changes nothing. Entries older than the reflog
/// keeps are unknown, not suspect. A commit after a reset that cannot be
/// read is never made by hand, and the branch is not checked (why, in
/// `unread`). A reflog git cannot read is an error,
/// never "no rewrite".
fn rewrites(repo: &Repo, branch: &Oid) -> Result<Option<Rewrites>, Error> {
    let refs = repo.text(&[
        "for-each-ref",
        "--points-at",
        branch.as_str(),
        "--format=%(refname)",
        "refs/heads/",
    ])?;
    let mut found: Option<Rewrites> = None;
    for name in refs.lines().filter(|l| !l.is_empty()) {
        let log = repo.text(&[
            "log",
            "-g",
            "--date=unix",
            "--format=%H%x09%P%x09%gd%x09%gs",
            "--end-of-options",
            name,
        ])?;
        if let Some(one) = read_reflog(repo, &log) {
            let r = found.get_or_insert(Rewrites {
                created: one.created,
                fresh: HashMap::new(),
                unread: Vec::new(),
            });
            r.created = r.created.min(one.created);
            r.fresh.extend(one.fresh);
            r.unread.extend(one.unread);
        }
    }
    Ok(found)
}

/// One branch reflog's entries (`log -g` with `%H %P %gd %gs`), newest
/// first: `(commit, first parent, time, subject)`.
fn reflog_entries(log: &str) -> Vec<(&str, &str, i64, &str)> {
    log.lines()
        .filter_map(|l| {
            let mut it = l.splitn(4, '\t');
            let (h, parents, selector, subject) = (it.next()?, it.next()?, it.next()?, it.next()?);
            let t = selector
                .rsplit_once("@{")
                .and_then(|(_, t)| t.strip_suffix('}'))
                .and_then(|t| t.parse::<i64>().ok())?;
            Some((h, parents.split(' ').next().unwrap_or(""), t, subject))
        })
        .collect()
}

/// [`rewrites`] for one reflog: `None` when it shows no rewrite.
fn read_reflog(repo: &Repo, log: &str) -> Option<Rewrites> {
    let mut rewritten = false;
    let mut created = i64::MAX;
    let mut fresh: HashMap<String, i64> = HashMap::new();
    // The tip the last entry left, and whether the index was in step
    // with it. `None` before the oldest entry kept.
    let mut tip: Option<(Oid, bool)> = None;
    // The tips resets left since the index was last in step with the
    // tip, and how many commits on them were read.
    let mut stale: Vec<Stale> = Vec::new();
    let mut budget = STALE_READS;
    let mut unread: Vec<String> = Vec::new();
    let entries = reflog_entries(log);
    for &(h, parent, t, subject) in entries.iter().rev() {
        created = created.min(t);
        // git prints `%H` as a full id; anything else reads as a rewrite.
        let Ok(hid) = Oid::parse(h) else {
            rewritten = true;
            continue;
        };
        let starts = |w: &[&str]| w.iter().any(|w| subject.starts_with(w));
        let in_step = if starts(&["reset", "branch: Reset"]) {
            // `checkout -B` to the same commit keeps the index as it is.
            rewritten = true;
            false
        } else if starts(&[
            "commit (amend)",
            "rebase",
            "pull --rebase",
            "cherry-pick",
            "am:",
        ]) {
            rewritten = true;
            true
        } else if subject.starts_with("revert:") {
            // git reverts only with the index in step with the tip, so
            // a revert is worked out on the tip: made by hand.
            let by_hand = tip.as_ref().is_none_or(|(at, _)| at.as_str() == parent);
            if by_hand {
                fresh.insert(h.to_owned(), t);
            } else {
                rewritten = true;
            }
            true
        } else if starts(&["fetch", "push", "update by push"]) {
            // From another repository: no index here was involved.
            rewritten |= subject.contains("forced-update");
            true
        } else if subject.starts_with("commit") {
            // `commit:`, `commit (initial):`, `commit (merge):`.
            let by_hand = match &tip {
                None => true,
                Some((at, true)) => at.as_str() == parent,
                Some((at, false)) => {
                    at.as_str() == parent
                        && !stale.is_empty()
                        && match carries_stale(repo, at, &hid, &stale, &fresh, &mut budget) {
                            Checked::Checked(written) => written.is_none(),
                            // Not read: never made by hand.
                            Checked::NotChecked(why) => {
                                unread.push(why);
                                false
                            }
                        }
                }
            };
            if by_hand {
                fresh.insert(h.to_owned(), t);
            } else {
                rewritten = true;
            }
            // Made by hand on an untrusted tip: the rest of the stale
            // content may still be staged.
            by_hand && tip.as_ref().is_none_or(|(_, ok)| *ok)
        } else if starts(&["branch:", "Branch:", "clone:", "merge", "pull"]) {
            true
        } else {
            // A move the reflog does not name (`update-ref` without a
            // message, a tool): read like a reset.
            rewritten = true;
            false
        };
        match &tip {
            _ if in_step => stale.clear(),
            Some((at, true)) => {
                stale = vec![Stale::new(at, &hid)];
                budget = STALE_READS;
            }
            Some((at, false))
                if !stale.iter().any(|s| s.tip == *at) && !subject.starts_with("commit") =>
            {
                stale.push(Stale::new(at, &hid));
            }
            Some((_, false)) | None => {}
        }
        tip = Some((hid, in_step));
    }
    (rewritten && created < i64::MAX).then_some(Rewrites {
        created,
        fresh,
        unread,
    })
}

/// Target commits to each file read for when it gained a line, newest
/// first. Past it a removed line the window does not show is unchecked.
const LOOKBACK: usize = 2000;

/// Lines a rebased commit removed that the target added only after the
/// commit was written: its author could not have meant to remove them.
/// With them, the files where a removed line may be older than the
/// [`LOOKBACK`] window reaches and newer than the commit (unchecked).
type Late = (HashMap<String, BTreeSet<String>>, BTreeSet<String>);

fn late_removals(
    repo: &Repo,
    target: &Oid,
    rebased: &[(Oid, i64)],
    paths: &[&str],
) -> Result<Late, Error> {
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut unsure: BTreeSet<String> = BTreeSet::new();
    let Some(since) = rebased.iter().map(|(_, at)| *at).min() else {
        return Ok((out, unsure));
    };
    if paths.is_empty() {
        return Ok((out, unsure));
    }
    let lookback = format!("--max-count={LOOKBACK}");
    let marker = log_marker();
    let format = format!("--format={marker} %ct");
    // When the target gained each line: its first-parent history, newest
    // first, back to the oldest rebased commit's author date.
    let args = vec![
        "log",
        "--first-parent",
        "--diff-merges=first-parent",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        &lookback,
        &format,
    ];
    let log = with_paths(
        repo,
        &args,
        target.as_str(),
        paths,
        Opts {
            no_attributes: true,
            ..Opts::default()
        },
    )?;
    let mut added: HashMap<(String, String), i64> = HashMap::new();
    // How far back the window reached: the last commit read, and whether
    // it stopped at the oldest rebased commit or at the limit.
    let (mut read, mut reached) = (0usize, false);
    let log = String::from_utf8_lossy(&log);
    for (head, patch) in log_commits(&log, &marker) {
        let time: i64 = head
            .trim()
            .parse()
            .map_err(|_| Error::Git("git log: a commit time that does not read".into()))?;
        if time < since {
            reached = true;
            break;
        }
        read += 1;
        for (path, lines) in parse_changes(patch, '+') {
            for l in lines {
                let at = added
                    .entry((path.clone(), l.trim().to_owned()))
                    .or_insert(time);
                *at = (*at).max(time);
            }
        }
    }
    for (commit, written) in rebased {
        let args = vec![
            "show",
            "-p",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--format=",
        ];
        let patch = with_paths(
            repo,
            &args,
            commit.as_str(),
            paths,
            Opts {
                no_attributes: true,
                ..Opts::default()
            },
        )?;
        let cut = !reached && read >= LOOKBACK;
        for (path, lines) in parse_removals(&String::from_utf8_lossy(&patch)) {
            for l in lines {
                // Matched whatever the indent; kept as written, for its key.
                match added.get(&(path.clone(), l.trim().to_owned())) {
                    Some(t) if t > written => {
                        out.entry(path.clone()).or_default().insert(l);
                    }
                    None if cut => {
                        unsure.insert(path.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    Ok((out, unsure))
}

/// A marker for `git log --format` that starts a commit's header line. No
/// line of a patch starts with it: each starts with ` `, `+`, `-` or `\`,
/// or is a header git writes (`diff`, `index`, `---`, `+++`, `@@ `, modes,
/// renames), with a path holding a newline quoted. The nonce, new on each
/// call, keeps even that from being forged.
fn log_marker() -> String {
    use std::hash::BuildHasher as _;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let nonce = std::hash::RandomState::new().hash_one((std::process::id(), nanos));
    format!("@@gitgo-{nonce:016x}")
}

/// `git log -p` output, with `--format=<marker> ...`, split into commits:
/// each header (what follows the marker) and its patch. A header is only
/// ever a whole line that starts with the marker, never text inside a
/// patch line.
fn log_commits<'a>(log: &'a str, marker: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let mut current: Option<(&str, usize)> = None;
    let mut at = 0;
    for line in log.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let text = line.strip_suffix('\n').unwrap_or(line);
        if let Some(head) = text.strip_prefix(marker).and_then(|r| r.strip_prefix(' ')) {
            if let Some((h, from)) = current.take() {
                out.push((h, &log[from..start]));
            }
            current = Some((head, at));
        }
    }
    if let Some((h, from)) = current {
        out.push((h, &log[from..]));
    }
    out
}

/// Removed lines by file from `log -p -U0` output. Hunk headers say how many
/// lines follow, so a removed line that itself starts with `-- a/` is never
/// taken for a file header; paths git quotes or tab-ends are decoded.
pub(crate) fn parse_removals(patch: &str) -> HashMap<String, BTreeSet<String>> {
    parse_changes(patch, '-')
}

/// Removed (`-`) or added (`+`) lines by file from `-p -U0` output; added
/// lines are filed under the new path.
fn parse_changes(patch: &str, sign: char) -> HashMap<String, BTreeSet<String>> {
    parse_counts(patch, sign)
        .into_iter()
        .map(|(path, lines)| (path, lines.into_keys().collect()))
        .collect()
}

/// As [`parse_changes`], with how many times each line was removed (added).
fn parse_counts(patch: &str, sign: char) -> HashMap<String, HashMap<String, usize>> {
    let mut map: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut current: Option<String> = None;
    let (mut old_left, mut new_left) = (0usize, 0usize);
    for line in patch.lines() {
        if old_left > 0 || new_left > 0 {
            if let Some(rest) = line.strip_prefix('-') {
                old_left = old_left.saturating_sub(1);
                if sign == '-'
                    && let Some(path) = &current
                {
                    *map.entry(path.clone())
                        .or_default()
                        .entry(rest.trim_end_matches('\r').to_owned())
                        .or_insert(0) += 1;
                }
            } else if let Some(rest) = line.strip_prefix('+') {
                new_left = new_left.saturating_sub(1);
                if sign == '+'
                    && let Some(path) = &current
                {
                    *map.entry(path.clone())
                        .or_default()
                        .entry(rest.trim_end_matches('\r').to_owned())
                        .or_insert(0) += 1;
                }
            } else if !line.starts_with('\\') {
                // Not a hunk line after all: the counts were off.
                old_left = 0;
                new_left = 0;
            }
            continue;
        }
        if line.starts_with("diff --git ") {
            current = None;
        } else if let Some(p) = line.strip_prefix("--- ")
            && sign == '-'
        {
            current = patch_path(p, "a/");
        } else if let Some(p) = line.strip_prefix("+++ ")
            && sign == '+'
        {
            current = patch_path(p, "b/");
        } else if let Some(h) = line.strip_prefix("@@ -") {
            let mut it = h.split(' ');
            let old = it.next().unwrap_or("");
            let new = it.next().unwrap_or("").trim_start_matches('+');
            old_left = hunk_count(old);
            new_left = hunk_count(new);
        }
    }
    map
}

/// `12,3` -> 3, `12` -> 1.
fn hunk_count(range: &str) -> usize {
    match range.split_once(',') {
        Some((_, n)) => n.parse().unwrap_or(0),
        None => usize::from(!range.is_empty()),
    }
}

/// The path in a `---`/`+++` header: `/dev/null` is none; git ends a path
/// with spaces with a tab and C-quotes unusual ones.
fn patch_path(field: &str, prefix: &str) -> Option<String> {
    let field = field.strip_suffix('\t').unwrap_or(field);
    if field == "/dev/null" {
        return None;
    }
    let path = if field.starts_with('"') {
        unquote_c(field)?
    } else {
        field.to_owned()
    };
    path.strip_prefix(prefix).map(str::to_owned)
}

/// Decodes git's C-style quoting: `"a/x\"y\303\251"`.
pub(crate) fn unquote_c(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut bytes = Vec::with_capacity(inner.len());
    let mut it = inner.bytes().peekable();
    while let Some(b) = it.next() {
        if b != b'\\' {
            bytes.push(b);
            continue;
        }
        let e = it.next()?;
        bytes.push(match e {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'v' => 0x0b,
            b'0'..=b'7' => {
                let mut v = u32::from(e - b'0');
                for _ in 0..2 {
                    let Some(&d) = it.peek() else {
                        break;
                    };
                    if !(b'0'..=b'7').contains(&d) {
                        break;
                    }
                    it.next();
                    v = v * 8 + u32::from(d - b'0');
                }
                u8::try_from(v).ok()?
            }
            other => other,
        });
    }
    String::from_utf8(bytes).ok()
}

/// Lines each of the last [`OLD_VERSIONS`] merges in `merges` wrote: in the
/// merge's version of the file and in neither parent's, by path.
/// Lines (trimmed) merges wrote, by file: each with the merges that wrote it.
type Written = BTreeMap<String, BTreeMap<String, Wrote>>;

/// A line merges wrote: which, and its code where the merge wrote it
/// (empty under `if false`, in a heredoc, in a comment).
#[derive(Default)]
struct Wrote {
    merges: Vec<Oid>,
    code: String,
}

fn written_by_merges<'a>(
    repo: &Repo,
    merges: &[Oid],
    paths: impl Iterator<Item = &'a String>,
) -> Result<Written, Error> {
    let mut trios = Vec::new();
    for m in merges.iter().take(OLD_VERSIONS) {
        let (Ok(p1), Ok(p2)) = (
            repo.commit(&format!("{m}^1")),
            repo.commit(&format!("{m}^2")),
        ) else {
            continue;
        };
        trios.push([m.clone(), p1, p2]);
    }
    let paths: Vec<&String> = paths.collect();
    let mut specs = Vec::new();
    for path in &paths {
        for trio in &trios {
            for rev in trio {
                specs.push((rev.clone(), (*path).clone()));
            }
        }
    }
    let bodies = repo.files_at(&specs, MAX_FILE)?;
    // Each line (trimmed) with its key: by code, so a parent's line
    // re-spaced or given a trailing comment is that parent's, not written.
    let lines = |b: &Option<Vec<u8>>, syn: &comments::Syntax| -> Vec<(String, String, String)> {
        let Some(b) = b else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(b);
        let raw: Vec<&str> = text.lines().collect();
        let (code, keys) = comments::read(&raw, syn);
        raw.iter()
            .zip(code)
            .zip(keys)
            .map(|((l, c), k)| (l.trim().to_owned(), c, k))
            .collect()
    };
    let mut out: Written = BTreeMap::new();
    let mut it = bodies.as_chunks::<3>().0.iter();
    // A parent's version that is there but cannot be read (too big, not a
    // file) would read as empty and credit the merge with every line: then
    // no line of that merge is credited.
    let unread = |rev: &Oid, path: &str, body: &Option<Vec<u8>>| -> Result<bool, Error> {
        Ok(body.is_none() && repo.file_at(rev, path)?.is_some())
    };
    for path in paths {
        let syn = comments::syntax(path);
        for [oid, rev1, rev2] in &trios {
            let Some([m, p1, p2]) = it.next() else {
                break;
            };
            if unread(rev1, path, p1)? || unread(rev2, path, p2)? {
                continue;
            }
            let parents: HashSet<String> = lines(p1, &syn)
                .into_iter()
                .chain(lines(p2, &syn))
                .map(|(_, _, k)| k)
                .collect();
            let by = out.entry(path.clone()).or_default();
            for (l, c, k) in lines(m, &syn) {
                if !parents.contains(&k) {
                    let wrote = by.entry(l).or_default();
                    if !wrote.merges.contains(oid) {
                        wrote.merges.push(oid.clone());
                    }
                    if wrote.code.is_empty() {
                        wrote.code = c;
                    }
                }
            }
        }
    }
    Ok(out)
}

/// A line lost from a file: as written (trimmed), its code, and how many
/// copies.
struct Lost {
    raw: String,
    code: String,
    n: usize,
}

/// What to look for of one key elsewhere: the texts to search for, and
/// whether it was dropped from code, from prose, or both.
#[derive(Clone, Default)]
struct Wanted {
    patterns: BTreeSet<String>,
    code: bool,
    prose: bool,
    /// The kinds of file it was dropped from: a copy elsewhere is keyed by
    /// their rules too (spaces count in a shell file, not in Markdown).
    syns: Vec<comments::Syntax>,
}

impl Wanted {
    fn add(&mut self, l: &Lost, prose: bool, syn: comments::Syntax) {
        if !self.syns.contains(&syn) {
            self.syns.push(syn);
        }
        self.patterns.insert(l.raw.clone());
        // Its code too (a copy without the comment), when long enough not
        // to turn up in every file.
        if significant(&l.code) {
            self.patterns.insert(l.code.clone());
        }
        if prose {
            self.prose = true;
        } else {
            self.code = true;
        }
    }

    /// Code moves between kinds of code (a `.txt` fixture to `.rs`), and
    /// prose between kinds of prose; a mention in prose stands only for a
    /// line of prose.
    fn fits(&self, prose: bool) -> bool {
        if prose { self.prose } else { self.code }
    }
}

/// Wanted lines by key.
type Want = BTreeMap<String, Wanted>;

fn at(m: &HashMap<String, usize>, k: &str) -> usize {
    m.get(k).copied().unwrap_or(0)
}

/// Copies of each key, by file.
type Counts = HashMap<String, HashMap<String, usize>>;

/// Each key's copies in all files.
fn totals(m: &Counts) -> HashMap<String, usize> {
    m.iter()
        .map(|(k, f)| (k.clone(), f.values().sum()))
        .collect()
}

/// How often each wanted key occurs in each file of each of `trees`: as a
/// whole line (`timeout_ms: 5000,` inside `request_timeout_ms: 5000,` is
/// not it), in the kinds of file it was dropped from, and by its key where
/// it stands (a copy commented out, in a `/* */`, a docstring or a long
/// string, is not kept; one re-spaced or given a trailing comment is).
///
/// Files are found by text in any of the trees and read in all of them: a
/// copy one tree spells another way is counted in every tree or none. A
/// line in more files than can be read is boilerplate: those lines are
/// counted one by one, read alone, in the files every tree has the same,
/// and read where they stand in the files the trees differ in. Keys whose
/// differing files are still too many to read come back as uncounted: the
/// caller takes them as lost.
fn count_keys(
    repo: &Repo,
    trees: &[&Oid],
    want: &Want,
    only: Option<&HashSet<String>>,
    timeout: Duration,
) -> Result<(Vec<Counts>, BTreeSet<String>), Error> {
    let mut out: Vec<Counts> = vec![HashMap::new(); trees.len()];
    let mut uncounted = BTreeSet::new();
    if want.is_empty() {
        return Ok((out, uncounted));
    }
    let mut by_text: HashMap<&str, Vec<&str>> = HashMap::new();
    for (k, w) in want {
        for p in &w.patterns {
            by_text.entry(p.as_str()).or_default().push(k.as_str());
        }
    }
    let stdin = by_text.keys().copied().collect::<Vec<_>>().join("\n") + "\n";
    // Files each key turns up in, and its copies there read line by line.
    let mut files_of: HashMap<&str, BTreeSet<String>> = HashMap::new();
    let mut alone: Vec<Counts> = vec![HashMap::new(); trees.len()];
    for (ti, tree) in trees.iter().enumerate() {
        let found = grep_lines(repo, tree, &stdin, timeout)?;
        let found = String::from_utf8_lossy(&found);
        let prefix = format!("{}:", tree.as_str());
        for (name, line) in grep_records(&found) {
            let path = name.strip_prefix(&prefix).unwrap_or(name);
            if only.is_some_and(|o| !o.contains(path)) {
                continue;
            }
            let prose = comments::is_prose(path);
            let key = comments::key_alone(line, &comments::syntax(path));
            let mut keys: Vec<&str> = by_text.get(line.trim()).cloned().unwrap_or_default();
            if let Some((k, _)) = want.get_key_value(&key) {
                keys.push(k.as_str());
            }
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                if want.get(k).is_some_and(|w| w.fits(prose)) {
                    files_of.entry(k).or_default().insert(path.to_owned());
                    *alone[ti]
                        .entry(k.to_owned())
                        .or_default()
                        .entry(path.to_owned())
                        .or_insert(0) += 1;
                }
            }
        }
    }
    let (read, files, _) = pick(
        files_of
            .iter()
            .map(|(k, f)| (*k, f.iter().map(String::as_str).collect()))
            .collect(),
    );
    for (ti, tree) in trees.iter().enumerate() {
        out[ti] = count_in(repo, tree, want, &read, &files)?;
    }
    // Boilerplate. A line read alone is taken as code even inside a `/* */`
    // or a docstring: in a file all the trees share, that misreading is the
    // same in each tree and cancels out, but in a file they differ in (a
    // merge that wrapped the line in a block comment) the file is read
    // where the line stands.
    if files_of.keys().all(|k| read.contains(k)) {
        return Ok((out, uncounted));
    }
    let differ = differing(repo, trees, timeout)?;
    let (whole, extra, left) = pick(
        files_of
            .iter()
            .filter(|(k, _)| !read.contains(*k))
            .map(|(k, f)| {
                let f = f.iter().map(String::as_str).filter(|p| differ.contains(*p));
                (*k, f.collect())
            })
            .collect(),
    );
    uncounted.extend(left.into_iter().map(str::to_owned));
    for (ti, counts) in alone.into_iter().enumerate() {
        let mut inside = count_in(repo, trees[ti], want, &whole, &extra)?;
        for (k, mut f) in counts {
            if read.contains(k.as_str()) {
                continue;
            }
            if whole.contains(k.as_str()) {
                f.retain(|p, _| extra.binary_search(p).is_err());
                if let Some(at) = inside.remove(&k) {
                    f.extend(at);
                }
            }
            out[ti].insert(k, f);
        }
        // Copies read where they stand in files with no copy read alone.
        for (k, f) in inside {
            out[ti].entry(k).or_default().extend(f);
        }
    }
    Ok((out, uncounted))
}

/// Keys to read in their files, those in the fewest files first, while the
/// files to read stay few: the keys picked, their files (sorted), and the
/// keys left out.
fn pick<'k>(
    mut keys: Vec<(&'k str, Vec<&'k str>)>,
) -> (HashSet<&'k str>, Vec<String>, Vec<&'k str>) {
    keys.sort_by_key(|(_, f)| f.len());
    let (mut picked, mut left) = (HashSet::new(), Vec::new());
    let mut files: BTreeSet<&str> = BTreeSet::new();
    for (k, f) in keys {
        let more = f.iter().filter(|p| !files.contains(*p)).count();
        if files.len() + more <= MAX_HIT_FILES {
            picked.insert(k);
            files.extend(f);
        } else {
            left.push(k);
        }
    }
    (picked, files.into_iter().map(str::to_owned).collect(), left)
}

/// Paths the branch's own (not merge) commits changed.
fn own_touched(
    repo: &Repo,
    base: &Oid,
    branch: &Oid,
    timeout: Duration,
) -> Result<HashSet<String>, Error> {
    let range = format!("{base}..{branch}");
    let marker = log_marker();
    let format = format!("--format=tformat:{marker}");
    let out = repo.ok_with(
        &[
            "log",
            "--no-merges",
            "--full-history",
            "--no-renames",
            "--name-only",
            "-z",
            format.as_str(),
            range.as_str(),
        ],
        &Opts {
            no_attributes: true,
            timeout: Some(timeout),
            ..Opts::default()
        },
    )?;
    // Each commit is `<marker>\0`, then `\n` and its paths, each ending
    // in NUL: only that one `\n` after a marker is git's, a path's own
    // leading newline is kept.
    let mut paths = HashSet::new();
    let mut after_marker = false;
    for p in out.split(|b| *b == 0) {
        if p == marker.as_bytes() {
            after_marker = true;
            continue;
        }
        let p = if after_marker {
            p.strip_prefix(b"\n").unwrap_or(p)
        } else {
            p
        };
        after_marker = false;
        if !p.is_empty() {
            paths.insert(String::from_utf8_lossy(p).into_owned());
        }
    }
    Ok(paths)
}

/// The `(name, line)` records of `git grep -z` output, `name\0line\n`
/// each, read in order: a name may hold a newline, a line cannot.
fn grep_records(out: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = out;
    std::iter::from_fn(move || {
        let (name, after) = rest.split_once('\0')?;
        let (line, next) = after.split_once('\n').unwrap_or((after, ""));
        rest = next;
        Some((name, line.strip_suffix('\r').unwrap_or(line)))
    })
}

/// `git grep -z -F` in `tree` for the lines in `patterns` (one a line):
/// `path\0line` for each line that has one.
fn grep_lines(
    repo: &Repo,
    tree: &Oid,
    patterns: &str,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let out = repo.run_with(
        &["grep", "-I", "-z", "-F", "-f", "-", tree.as_str()],
        &Opts {
            stdin: Some(patterns.as_bytes()),
            no_attributes: true,
            timeout: Some(timeout),
            ..Opts::default()
        },
    )?;
    if !matches!(out.code, Some(0 | 1)) {
        return Err(Error::Git(format!(
            "git grep failed: {}",
            out.stderr.trim()
        )));
    }
    Ok(out.stdout)
}

/// Paths whose content is not the same in all of `trees`.
fn differing(repo: &Repo, trees: &[&Oid], timeout: Duration) -> Result<HashSet<String>, Error> {
    let mut paths = HashSet::new();
    let Some((first, rest)) = trees.split_first() else {
        return Ok(paths);
    };
    for other in rest {
        let out = repo.ok_with(
            &[
                "diff-tree",
                "-r",
                "-z",
                "--name-only",
                "--no-renames",
                first.as_str(),
                other.as_str(),
            ],
            &Opts {
                no_attributes: true,
                timeout: Some(timeout),
                ..Opts::default()
            },
        )?;
        paths.extend(
            out.split(|b| *b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned()),
        );
    }
    Ok(paths)
}

/// Copies of the keys in `keys` in each of `paths` of `tree`, by their key
/// where they stand.
fn count_in(
    repo: &Repo,
    tree: &Oid,
    want: &Want,
    keys: &HashSet<&str>,
    paths: &[String],
) -> Result<Counts, Error> {
    let mut counts: Counts = HashMap::new();
    if paths.is_empty() || keys.is_empty() {
        return Ok(counts);
    }
    let mut origins: Vec<comments::Syntax> = Vec::new();
    for o in keys
        .iter()
        .filter_map(|k| want.get(*k))
        .flat_map(|w| &w.syns)
    {
        if !origins.contains(o) {
            origins.push(*o);
        }
    }
    let specs: Vec<(Oid, String)> = paths.iter().map(|p| (tree.clone(), p.clone())).collect();
    let bodies = repo.files_at(&specs, MAX_FILE)?;
    for (path, body) in paths.iter().zip(bodies) {
        let Some(body) = body else {
            continue;
        };
        let prose = comments::is_prose(path);
        let syn = comments::syntax(path);
        let text = String::from_utf8_lossy(&body);
        let raw: Vec<&str> = text.lines().collect();
        let (code, file_keys) = comments::read(&raw, &syn);
        for (i, k) in file_keys.into_iter().enumerate() {
            // Code read by this file's rules (what is comment and string),
            // keyed by those of the files it was dropped from too.
            let mut found = vec![k];
            if found[0].starts_with('=') {
                for o in origins.iter().filter(|o| **o != syn) {
                    let alt = comments::key(raw[i], &code[i], false, o);
                    if !found.contains(&alt) {
                        found.push(alt);
                    }
                }
            }
            for k in found {
                if keys.contains(k.as_str()) && want.get(&k).is_some_and(|w| w.fits(prose)) {
                    *counts
                        .entry(k)
                        .or_default()
                        .entry(path.clone())
                        .or_insert(0) += 1;
                }
            }
        }
    }
    Ok(counts)
}

/// The words of `text` (letters, digits, `_`).
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

/// Where `text` holds `part` with no word running into it from either side.
pub(crate) fn whole_at<'a>(text: &'a str, part: &'a str) -> impl Iterator<Item = usize> + 'a {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let (starts, ends) = (
        part.chars().next().is_some_and(word),
        part.chars().last().is_some_and(word),
    );
    text.match_indices(part).map(|(i, _)| i).filter(move |&i| {
        let open_before = !starts || !text[..i].chars().next_back().is_some_and(word);
        let open_after = !ends || !text[i + part.len()..].chars().next().is_some_and(word);
        open_before && open_after
    })
}

pub(crate) fn counts(text: &str) -> HashMap<&str, usize> {
    let mut m = HashMap::new();
    for l in text.lines() {
        *m.entry(l.trim_end_matches('\r')).or_insert(0) += 1;
    }
    m
}

/// Lines to find look-alikes among, each line's bigrams worked out once:
/// asked once per dropped line, recomputing them made a big file quadratic
/// in bigram building.
/// The line of `to` that stands for line `at` of `from` (each a file's
/// line keys and code): the line one side changed it into, or the line it
/// was changed from. Found between the nearest lines around it that stand
/// once in both files, among the lines there that `from` does not have:
/// the only one, or the one sharing the most of its words (half at least,
/// and more than any other). Distances and order cannot tell a renamed table from one
/// put next to it, so a tie, or no shared word, pairs nothing.
pub(crate) fn pair_line(
    (from_keys, from_code): &(Vec<String>, Vec<String>),
    (to_keys, to_code): &(Vec<String>, Vec<String>),
    at: usize,
) -> Option<usize> {
    let (in_from, in_to) = (key_counts(from_keys), key_counts(to_keys));
    let to_at: HashMap<&str, usize> = to_keys
        .iter()
        .enumerate()
        .filter(|(_, k)| in_to.get(k.as_str()) == Some(&1))
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let anchor = |i: usize| {
        let k = from_keys[i].as_str();
        if in_from.get(k) == Some(&1) && !from_code[i].is_empty() {
            to_at.get(k).copied()
        } else {
            None
        }
    };
    let lo = (0..at).rev().find_map(anchor).map_or(0, |i| i + 1);
    let hi = (at + 1..from_keys.len())
        .find_map(anchor)
        .unwrap_or(to_keys.len());
    let mine = name_tokens(from_code.get(at)?);
    if lo > hi || mine.is_empty() {
        return None;
    }
    let fresh: Vec<usize> = (lo..hi)
        .filter(|i| !to_code[*i].is_empty() && !in_from.contains_key(to_keys[*i].as_str()))
        .collect();
    // The one line written there in its place (`administrator:` for
    // `admin:`), whatever its words, when the lines under it carried over
    // under it, to the next line both have once (`port: 8443` under
    // both). A section deleted and another written in its place (`logging:`
    // for `admin:`) carries its lines over only by chance, and not all.
    if let [only] = fresh.as_slice() {
        fn body<'k>(
            code: &[String],
            keys: &'k [String],
            from: usize,
            to: Option<usize>,
        ) -> Vec<&'k str> {
            let mut out = Vec::new();
            for j in from + 1..code.len() {
                if !code[j].is_empty() {
                    out.push(keys[j].as_str());
                }
                if to == Some(j) {
                    break;
                }
            }
            out
        }
        let below = (at + 1..from_keys.len()).find(|&i| anchor(i).is_some());
        let mine = body(from_code, from_keys, at, below);
        let theirs = body(to_code, to_keys, *only, below.and_then(anchor));
        if !mine.is_empty() && mine.iter().all(|k| theirs.contains(k)) {
            return Some(*only);
        }
    }
    let mut scored: Vec<(usize, usize, usize)> = fresh
        .into_iter()
        .map(|i| {
            let theirs = name_tokens(&to_code[i]);
            (
                theirs.intersection(&mine).count(),
                theirs.union(&mine).count(),
                i,
            )
        })
        .filter(|(shared, all, _)| *all > 0 && shared * 2 >= *all)
        .collect();
    // Best first: `shared / all`, compared without dividing.
    scored.sort_by(|a, b| (b.0 * a.1).cmp(&(a.0 * b.1)));
    match scored.as_slice() {
        [only] => Some(only.2),
        [best, next, ..] if best.0 * next.1 > next.0 * best.1 => Some(best.2),
        _ => None,
    }
}

/// How often each key stands.
fn key_counts(keys: &[String]) -> HashMap<&str, usize> {
    let mut m: HashMap<&str, usize> = HashMap::new();
    for k in keys {
        *m.entry(k.as_str()).or_insert(0) += 1;
    }
    m
}

/// Every word of `code`, however short (a bin's name is often a letter).
fn name_tokens(code: &str) -> HashSet<&str> {
    code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

pub(crate) struct LookAlikes<'a> {
    lines: Vec<(&'a str, Vec<(char, char)>)>,
}

impl<'a> LookAlikes<'a> {
    pub(crate) fn new(lines: &[&'a str]) -> Self {
        Self {
            lines: lines
                .iter()
                .map(|l| (*l, bigrams(l)))
                .filter(|(_, b)| !b.is_empty())
                .collect(),
        }
    }

    /// The lines that look like an edit of `line`: Dice coefficient over
    /// character bigrams of at least 0.8.
    pub(crate) fn of(&self, line: &str) -> Vec<&'a str> {
        let a = bigrams(line);
        if a.is_empty() {
            return Vec::new();
        }
        self.lines
            .iter()
            .filter(|(_, b)| {
                // `common <= min(a, b)`: sizes too far apart never reach 0.8.
                let (n, m) = (a.len(), b.len());
                n.min(m) * 10 >= (n + m) * 4 && common(&a, b) * 10 >= (n + m) * 4
            })
            .map(|(l, _)| *l)
            .collect()
    }
}

/// Elements two sorted, deduplicated lists share.
fn common(left: &[(char, char)], right: &[(char, char)]) -> usize {
    let (mut at_left, mut at_right, mut shared) = (0, 0, 0);
    while at_left < left.len() && at_right < right.len() {
        match left[at_left].cmp(&right[at_right]) {
            std::cmp::Ordering::Less => at_left += 1,
            std::cmp::Ordering::Greater => at_right += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                at_left += 1;
                at_right += 1;
            }
        }
    }
    shared
}

fn bigrams(s: &str) -> Vec<(char, char)> {
    crate::work::bigrams();
    let chars: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    let mut v: Vec<(char, char)> = chars.windows(2).map(|w| (w[0], w[1])).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Long enough and wordy enough to be someone's work, not punctuation.
/// Worth reporting when it goes missing: words or a value, not punctuation
/// or a lone keyword (`}`, `} else {`, `end`, `return;`). Short config
/// lines (`tls: true`, `port: 443`) count: dropping them loses work. So do
/// lines over [`MAX_LEN`] (a long query, a policy string): past the length
/// look-alikes are compared at, a line is still work, never "nothing".
pub(crate) fn meaningful(line: &str) -> bool {
    const STRUCTURE: &[&str] = &[
        "else", "end", "done", "then", "do", "try", "finally", "begin", "return", "break",
        "continue", "pass", "default", "endif", "fi", "esac", "loop", "None", "nil", "null",
        "true", "false", "Ok", "self", "new", "let", "var", "const", "pub", "fn", "def", "for",
        "while", "if", "match", "case", "switch", "async", "await",
    ];
    let t = line.trim();
    let alnum = t.chars().filter(char::is_ascii_alphanumeric).count();
    if alnum < 3 {
        return false;
    }
    t.len() > MAX_LEN
        || significant(t)
        || !STRUCTURE.contains(&t.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
}

/// Long enough to compare as an edit of another line (look-alikes).
pub(crate) fn significant(line: &str) -> bool {
    let t = line.trim();
    let alnum = t.chars().filter(char::is_ascii_alphanumeric).count();
    t.len() >= MIN_LEN && t.len() <= MAX_LEN && alnum * 2 >= MIN_LEN
}

/// Generated files whose lines say nothing about lost work.
pub(crate) fn skip_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.ends_with(".lock")
        || base == "package-lock.json"
        || base == "pnpm-lock.yaml"
        || base == "yarn.lock"
        || base == "Cargo.lock"
        || base == "go.sum"
        || base.ends_with(".snap")
        || base.ends_with(".min.js")
        || base.ends_with(".min.css")
        || base.ends_with(".map")
        || path.starts_with(".sqlx/")
        || path.contains("/.sqlx/")
}

#[cfg(test)]
mod tests {
    use super::{
        carried_in_worktrees, grep_records, log_commits, own_touched, parse_removals, unquote_c,
        with_paths,
    };
    use crate::Repo;
    use crate::git::Opts;
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn scratch_repo(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "gitgo-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        git_in(&root, &["init", "-q", "-b", "main"]);
        root
    }

    fn git_in(root: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.test")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.test")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    // Wave 2 C1. HEAD log ids went to git as arguments unchecked: a planted
    // line whose id is `--output=<file>` made `git diff` write that file.
    #[test]
    fn a_planted_head_log_id_is_never_an_option() {
        let root = scratch_repo("planted-log");
        std::fs::write(root.join("a"), "one\ntwo\n").unwrap();
        git_in(&root, &["add", "-A"]);
        git_in(&root, &["commit", "-q", "-m", "one"]);
        std::fs::write(root.join("a"), "one\n").unwrap();
        git_in(&root, &["commit", "-q", "-am", "two"]);
        let repo = Repo::open(&root).unwrap();
        let (c1, c2) = (repo.commit("HEAD~").unwrap(), repo.commit("HEAD").unwrap());
        let pwned = root.join("pwned");
        let opt = format!("--output={}", pwned.display());
        let zero = c1.zero_like();
        let who = "t <t@example.test>";
        let log = format!(
            "{zero} {c1} {who} 1 +0000\tcommit (initial): one\n\
             {c1} {opt} {who} 2 +0000\treset: moving to HEAD\n\
             {opt} {c2} {who} 3 +0000\tcommit: two\n"
        );
        std::fs::write(repo.common_dir().join("logs").join("HEAD"), log).unwrap();
        let wanted: HashSet<&str> = HashSet::from([c2.as_str()]);
        let _ = carried_in_worktrees(&repo, &wanted);
        assert!(!pwned.exists(), "git wrote {}", pwned.display());
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Wave 2 M7. git drops a trailing `\r` from a path read on stdin, so
    // such a path matched nothing and its history read as empty.
    #[test]
    fn a_path_ending_in_cr_keeps_its_history() {
        let root = scratch_repo("cr-path");
        std::fs::write(root.join("a\r"), "x\n").unwrap();
        std::fs::write(root.join("b"), "y\n").unwrap();
        git_in(&root, &["add", "-A"]);
        git_in(&root, &["commit", "-q", "-m", "one"]);
        std::fs::write(root.join("b"), "z\n").unwrap();
        git_in(&root, &["commit", "-q", "-am", "two"]);
        let repo = Repo::open(&root).unwrap();
        let log = |paths: &[&str]| {
            let out = with_paths(
                &repo,
                &["log", "--format=%s"],
                "HEAD",
                paths,
                Opts::default(),
            );
            String::from_utf8(out.unwrap()).unwrap()
        };
        assert_eq!(log(&["a\r"]), "one\n");
        assert_eq!(log(&["a\r", "b"]), "two\none\n");
        assert_eq!(log(&["b"]), "two\none\n");
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Class sweep C1-2/3. A commit header is a whole line that starts with
    // the marker; `@@gitgo` inside a patch line is the patch's.
    #[test]
    fn log_headers_are_whole_lines_only() {
        let m = "@@gitgo-00ff";
        let log = format!(
            "{m} 200\n\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,0 +2,2 @@\n+x @@gitgo 0\n+{m} 5\n{m} 100\n\ndiff --git a/g b/g\n"
        );
        let c = log_commits(&log, m);
        assert_eq!(c.len(), 2, "{c:?}");
        assert_eq!(c[0].0, "200");
        assert!(c[0].1.contains("+x @@gitgo 0\n+@@gitgo-00ff 5\n"), "{c:?}");
        assert_eq!(c[1], ("100", "\ndiff --git a/g b/g\n"));
    }

    // Class sweep C1-8. `git grep -z` names may hold a newline.
    #[test]
    fn grep_records_keep_newlines_in_names() {
        let out = "t:a\nb\0line one\nt:c\0line two\r\n";
        let v: Vec<(&str, &str)> = grep_records(out).collect();
        assert_eq!(v, [("t:a\nb", "line one"), ("t:c", "line two")]);
    }

    // Class sweep C1-9. A path's own leading newline is kept.
    #[test]
    fn own_touched_keeps_a_leading_newline() {
        let root = std::env::temp_dir().join(format!(
            "gitgo-own-touched-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.test")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.test")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(root.join("a"), "a\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "base"]);
        std::fs::write(root.join("\nlead"), "x\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "odd"]);
        git(&["commit", "-q", "--allow-empty", "-m", "empty"]);
        std::fs::write(root.join("a"), "b\n").unwrap();
        git(&["commit", "-q", "-am", "a"]);
        let repo = Repo::open(&root).unwrap();
        let (base, tip) = (repo.commit("HEAD~3").unwrap(), repo.commit("HEAD").unwrap());
        let touched = own_touched(&repo, &base, &tip, Duration::from_secs(60)).unwrap();
        let mut v: Vec<&String> = touched.iter().collect();
        v.sort();
        assert_eq!(v, ["\nlead", "a"]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn removals_by_file_with_odd_names_and_dash_lines() {
        let patch = "diff --git a/my file.rs b/my file.rs\n\
--- a/my file.rs\t\n\
+++ b/my file.rs\t\n\
@@ -2,2 +1,0 @@\n\
--- a/not a header, a removed SQL comment\n\
-fn gone() {}\n\
diff --git \"a/odd\\\"q\\303\\251.rs\" \"b/odd\\\"q\\303\\251.rs\"\n\
--- \"a/odd\\\"q\\303\\251.rs\"\n\
+++ \"b/odd\\\"q\\303\\251.rs\"\n\
@@ -1 +1 @@\n\
-old line\n\
+new line\n";
        let m = parse_removals(patch);
        let spaced = &m["my file.rs"];
        assert!(
            spaced.contains("-- a/not a header, a removed SQL comment"),
            "{m:?}"
        );
        assert!(spaced.contains("fn gone() {}"));
        assert!(m["odd\"q\u{e9}.rs"].contains("old line"), "{m:?}");
        assert_eq!(m.len(), 2, "{m:?}");
    }

    #[test]
    fn c_quoting() {
        assert_eq!(unquote_c("\"a\\tb\\n\\\\\\\"\"").unwrap(), "a\tb\n\\\"");
        assert_eq!(unquote_c("\"\\303\\251\"").unwrap(), "\u{e9}");
        assert_eq!(unquote_c("\"x\\1\"").unwrap(), "x\u{1}");
        assert!(unquote_c("no quotes").is_none());
    }
}
