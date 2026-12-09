//! Holds: branches the train leaves alone.
//!
//! A hold set by a person sticks to the branch name until released. A hold
//! the train set (a conflict, a failed check, a blocked gate) sticks to the
//! tip it judged: a new commit on the branch is tried again.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::worktree::{Lock, state_dir, write_atomic};
use crate::{Error, Oid, Repo, now};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub reason: String,
    /// Set by a person (sticks to the name) rather than by the train (sticks
    /// to `tip`).
    pub manual: bool,
    pub tip: Option<Oid>,
    /// The target commit the hold was judged against.
    pub target: Option<Oid>,
    pub at: i64,
}

impl Hold {
    /// Whether the hold applies to the branch at `tip`.
    pub fn applies(&self, tip: &Oid) -> bool {
        self.manual || self.tip.as_ref() == Some(tip)
    }
}

/// Lines a person accepted losing, by branch, then file.
pub type AcceptedDrops = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

/// Every hold, by branch name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holds {
    pub branches: BTreeMap<String, Hold>,
    /// Lines a person accepted losing: the train does not hold the branch
    /// for these.
    #[serde(default)]
    pub accepted_drops: AcceptedDrops,
    /// The commit each branch's accepted lines were accepted for: they
    /// apply to that commit only. A later commit on the branch, or a
    /// resolution started over, is judged afresh.
    #[serde(default)]
    pub accepted_at: BTreeMap<String, crate::Oid>,
}

impl Holds {
    pub fn load(repo: &Repo) -> Result<Self, Error> {
        // Read without creating anything: `map` reads only, and works on a
        // repository it cannot write to.
        let path = repo.common_dir().join("gitgo-merge").join("holds.json");
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                Error::Invalid(format!(
                    "{} is not valid ({e}); fix it, or move it aside to start with no holds \
                     (the holds and accepted drops in it are then forgotten)",
                    path.display()
                ))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(std::io::Error::new(e.kind(), format!("{}: {e}", path.display())).into()),
        }
    }

    /// Changes the holds under the lock; `f` sees the current file.
    pub fn update<T>(repo: &Repo, f: impl FnOnce(&mut Self) -> T) -> Result<T, Error> {
        let dir = state_dir(repo)?;
        let _lock = Lock::acquire(&dir.join("holds.lock"), Duration::from_secs(30))?;
        let mut holds = Self::load(repo)?;
        let before = holds.clone();
        let out = f(&mut holds);
        if holds != before {
            write_atomic(&dir.join("holds.json"), &serde_json::to_vec_pretty(&holds)?)?;
        }
        Ok(out)
    }

    /// The hold on `branch` at `tip`, if one applies.
    pub fn get(&self, branch: &str, tip: &Oid) -> Option<&Hold> {
        self.branches.get(branch).filter(|h| h.applies(tip))
    }

    /// Holds `branch` (a branch name; `refs/heads/` is taken off) by hand.
    pub fn hold(repo: &Repo, branch: &str, reason: &str) -> Result<(), Error> {
        let branch = short_name(branch);
        Self::update(repo, |h| {
            h.branches.insert(
                branch.to_owned(),
                Hold {
                    reason: reason.to_owned(),
                    manual: true,
                    tip: None,
                    target: None,
                    at: now(),
                },
            );
        })
    }

    /// Releases any hold on `branch`; whether there was one.
    pub fn release(repo: &Repo, branch: &str) -> Result<bool, Error> {
        let branch = short_name(branch);
        Self::update(repo, |h| h.branches.remove(branch).is_some())
    }
}

/// `refs/heads/x` as `x`: holds are kept, and matched, by branch name.
pub fn short_name(branch: &str) -> &str {
    branch.strip_prefix("refs/heads/").unwrap_or(branch)
}
