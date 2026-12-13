//! `gitgo-merge`: keep many branches merging into one target without losing
//! work.
//!
//! Teams and coding agents that work on many branches at once hit the same
//! problems: a branch quietly stops merging with `main`, two branches edit
//! the same files and nobody notices until the second one lands, a conflict
//! resolution drops lines another branch had landed, and uncommitted work
//! disappears when a checkout is reset. This crate handles each of them with
//! plain `git` and never rewrites a ref it does not own:
//!
//! * [`map`]: every branch against the target and against each other: ahead
//!   and behind counts, whether it merges, which files conflict, and which
//!   branches touch the same files (`git merge-tree`, nothing checked out).
//! * [`train`]: merges ready branches onto the target one after another, runs
//!   the safety [`gate`]s and an optional check command on the result, finds
//!   the branch that breaks the check by bisection, and moves the target only
//!   by compare-and-swap.
//! * [`resolve`]: a conflict-resolution job in a throwaway worktree. A person
//!   or an agent edits only the conflicted files; [`resolve::finish`] refuses
//!   a result that touched other files, kept conflict markers, deleted a
//!   conflicted file or came from a branch that moved, then commits the merge
//!   to `resolve/<tip8>/<branch>` without touching the branch itself.
//! * [`sides`]: what a clean merge can still break: a JSON, TOML or YAML
//!   file that no longer parses, brackets that no longer balance, a name one
//!   side removed while the other side starts to use it, a declared
//!   breaking change.
//! * [`drop`]: lines the target gained that a merge would remove, traced to
//!   the merge commit on the branch that dropped them.
//! * [`snapshot`]: a commit of the working tree, untracked files included,
//!   written to `refs/gitgo/snapshots/heads/<branch>` through a private index, so it
//!   never takes `index.lock`, never moves `HEAD` and never changes what is
//!   staged.
//! * [`git`]: the hardened runner everything above goes through.

#![allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "git paths and ref names are case-sensitive; names are lowercased first where case should not count"
)]

pub mod checked;
mod comments;
pub mod drop;
pub mod gate;
pub mod git;
pub mod holds;
pub mod map;
mod map_worktrees;
pub mod pathname;
pub mod policy;
pub mod resolve;
pub mod security_gate;
pub mod sides;
pub mod snapshot;
pub mod train;
pub mod tree;
pub mod work;
mod worktree;

pub use git::{BranchRef, Change, CommitInfo, Identity, Oid, Repo, RepoCapabilities};
pub use policy::Policy;
pub use tree::{ConflictFile, ConflictKind, MergeResult, merge_tree};

/// Everything that can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A git call failed for a reason other than the answer it gives.
    #[error("{0}")]
    Git(String),
    /// A git call ran past its time limit.
    #[error("timed out: {0}")]
    Timeout(String),
    /// A branch, commit or file that is not there.
    #[error("{0}")]
    NotFound(String),
    /// Input this crate refuses (a ref name, an object id, a path).
    #[error("{0}")]
    Invalid(String),
    /// The state on disk does not allow the operation (a job already
    /// running, a branch that moved).
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

/// Text from a repository (paths, commit subjects, branch names) made safe
/// to print: control characters (a terminal escape can rewrite the screen or
/// the clipboard) and invisible direction or width marks (they make text read
/// differently from what it is) are shown as `\u{..}` escapes. Newlines and
/// tabs stay.
pub fn visible(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(hidden) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if hidden(c) {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// `s` on one line: newlines and carriage returns shown as `\\n` and `\\r`.
/// For paths and problem details, which a newline would split into lines
/// that read as verdicts of their own (`merged feat` under a HELD line).
pub fn one_line(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(['\n', '\r']) {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(s.replace('\n', "\\n").replace('\r', "\\r"))
}

/// A character [`visible`] escapes: a control character other than newline
/// and tab, a direction mark, or one that shows nothing yet still reaches
/// whatever reads the text (zero-width and filler characters, line and
/// paragraph separators, Unicode tags and variation selectors, which can
/// carry hidden text to a language model).
pub fn hidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0e}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
        )
}

/// [`visible`] for JSON text: each hidden character becomes a JSON `\uXXXX`
/// escape (a surrogate pair past U+FFFF), so the output still parses and
/// reads back as the same strings.
pub fn visible_json(json: &str) -> std::borrow::Cow<'_, str> {
    if !json.chars().any(hidden) {
        return std::borrow::Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 8);
    let mut units = [0u16; 2];
    for c in json.chars() {
        if hidden(c) {
            use std::fmt::Write as _;
            for u in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{u:04x}");
            }
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
