//! Work counters, per thread: tests check that a scan stays linear by the
//! work it did, not by the time it took (a loaded machine makes any time
//! bound prove nothing either way).

use std::cell::Cell;

thread_local! {
    static SCANNED: Cell<u64> = const { Cell::new(0) };
    static PASSES: Cell<u64> = const { Cell::new(0) };
    static BIGRAMS: Cell<u64> = const { Cell::new(0) };
    static LOOKUPS: Cell<u64> = const { Cell::new(0) };
}

fn bump(c: &'static std::thread::LocalKey<Cell<u64>>, n: usize) {
    c.with(|c| c.set(c.get().saturating_add(u64::try_from(n).unwrap_or(u64::MAX))));
}

/// Bytes a line scanner read.
pub(crate) fn scanned(n: usize) {
    bump(&SCANNED, n);
}

/// One more pass over a line (a quote read again, a comment marker taken
/// off).
pub(crate) fn pass() {
    bump(&PASSES, 1);
}

/// One line's bigrams worked out.
pub(crate) fn bigrams() {
    bump(&BIGRAMS, 1);
}

/// One added line looked up (is it among the lines a merge adds?).
pub(crate) fn lookup() {
    bump(&LOOKUPS, 1);
}

/// Added-line lookups on this thread since the last call.
#[doc(hidden)]
pub fn take_lookups() -> u64 {
    LOOKUPS.with(|c| c.replace(0))
}

/// Bytes scanned on this thread since the last call.
#[doc(hidden)]
pub fn take_scanned() -> u64 {
    SCANNED.with(|c| c.replace(0))
}

/// Passes on this thread since the last call.
#[doc(hidden)]
pub fn take_passes() -> u64 {
    PASSES.with(|c| c.replace(0))
}

/// Bigram sets worked out on this thread since the last call.
#[doc(hidden)]
pub fn take_bigrams() -> u64 {
    BIGRAMS.with(|c| c.replace(0))
}
