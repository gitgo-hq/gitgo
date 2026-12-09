//! Build AL: the reset check of the drop check never reads "could not
//! read" as "made by hand". A file over its cap, a binary file, a HEAD log
//! past its cap or a commit past its limits holds the branch as unchecked.

mod common;

use std::fmt::Write as _;
use std::time::Duration;

use common::{TestRepo, seeded};
use gitgo_merge::Policy;
use gitgo_merge::train::{Outcome, TrainOptions, TrainReport, UNCHECKED, run};

fn dry_run() -> TrainOptions {
    TrainOptions {
        dry_run: true,
        only: vec!["feature".into()],
        // About what the check finds, not how fast: a loaded machine
        // must not turn a hold into a deferral.
        drop_budget: Duration::from_secs(600),
        ..TrainOptions::default()
    }
}

fn outcome<'a>(r: &'a TrainReport, branch: &str) -> &'a Outcome {
    &r.branches
        .iter()
        .find(|b| b.branch == branch)
        .unwrap_or_else(|| panic!("{branch} not in report: {:#?}", r.branches))
        .outcome
}

fn held(t: &TestRepo) -> String {
    let r = run(&t.repo(), &Policy::default(), &dry_run()).unwrap();
    match outcome(&r, "feature") {
        Outcome::Held { reason } => reason.clone(),
        other => panic!("expected a hold, got {other:?}"),
    }
}

const HANDLER: &str = "def handler(user):\n    check_auth(user)\n    do_work()\n";

/// The lost-work merge, then the squash idiom: `feature` merges main, the
/// conflict in `file` is "resolved" by keeping its side (dropping main's
/// `audit_log(user)`), then `reset --soft main` and one commit. `file`
/// starts with `filler` lines.
fn squashed(file: &str, filler: usize) -> TestRepo {
    let mut t = seeded();
    let mut pad = String::new();
    for i in 0..filler {
        let _ = writeln!(pad, "filler line {i:08} of generated data");
    }
    t.write(file, &format!("{pad}{HANDLER}"));
    t.commit("handler");
    t.branch("feature");
    t.write(
        file,
        &format!(
            "{pad}{}",
            HANDLER.replace("do_work()", "do_work(fast=True)")
        ),
    );
    t.commit("feature: fast path");
    t.checkout("main");
    t.write(
        file,
        &format!(
            "{pad}{}",
            HANDLER.replace("do_work()", "audit_log(user)\n    do_work(ctx)")
        ),
    );
    t.commit("main: audit every handler call");
    t.checkout("feature");
    assert!(
        !t.git_raw(&["merge", "-q", "main"]).status.success(),
        "precondition: a conflict"
    );
    t.git(&["checkout", "--ours", "--", file]);
    t.git(&["add", "--", file]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.git(&["reset", "-q", "--soft", "main"]);
    t.git(&["commit", "-q", "-m", "feature: fast path (squashed)"]);
    assert!(t.show("main", file).contains("audit_log(user)"));
    assert!(!t.show("feature", file).contains("audit_log(user)"));
    t.checkout("main");
    t
}

// R1-1. The reset check read files with an 8 MiB cap and counted one over
// it as having no lines: a squash after `reset --soft main` that drops a
// line main added was "made by hand" in a file between 8 and 64 MiB, and
// merged. Small: held for the lines; over the cap: held as unchecked.
#[test]
fn a_squash_over_the_reset_checks_file_cap_is_held() {
    let small = squashed("big.txt", 10);
    let reason = held(&small);
    assert!(
        reason.starts_with("drops ") && reason.contains("big.txt"),
        "{reason}"
    );
    // About 10 MiB: over the reset check's 8 MiB, under the drop check's
    // 64 MiB.
    let mut big = squashed("big.txt", 260_000);
    let size = big.show("main", "big.txt").len();
    assert!(size > 8 << 20, "precondition: {size} bytes");
    let reason = held(&big);
    assert!(
        reason.starts_with(UNCHECKED) && reason.contains("big.txt") && reason.contains("8 MiB"),
        "{reason}"
    );
}

// The same class: git diffs a binary file (UTF-16 text too) without lines,
// so the reset check saw no removal in it and read the commit as made by
// hand: merged, main's logo reverted. Read as text, the squash carries the
// stale tip's version; the drop check cannot read a binary file for lines,
// so the branch is held as unchecked.
#[test]
fn a_squash_that_reverts_a_binary_file_is_held_unchecked() {
    let mut t = seeded();
    t.write_bytes("logo.bin", b"\x00\x01base logo\n");
    t.commit("logo");
    t.branch("feature");
    t.write("notes.md", "feature notes\n");
    t.commit("feature: notes");
    t.checkout("main");
    t.write_bytes("logo.bin", b"\x00\x01main's new logo\n");
    t.commit("main: new logo");
    t.checkout("feature");
    t.git(&["reset", "-q", "--soft", "main"]);
    t.git(&["commit", "-q", "-m", "feature: notes, squashed"]);
    assert_eq!(
        t.git_raw(&["show", "feature:logo.bin"]).stdout,
        b"\x00\x01base logo\n",
        "precondition: the squash takes main's logo back out"
    );
    t.checkout("main");
    let reason = held(&t);
    assert!(
        reason.starts_with(UNCHECKED) && reason.contains("logo.bin") && reason.contains("binary"),
        "{reason}"
    );
}

// A commit after a reset that takes lines out of more files than the
// reset check reads ([`STALE_PATHS`], 200) is not checked: held as
// unchecked, with the limit named.
#[test]
fn a_commit_after_a_reset_past_the_file_limit_is_held_unchecked() {
    let mut t = seeded();
    for i in 0..201 {
        t.write(
            &format!("src/m{i:03}.py"),
            "def run():\n    return work()\n",
        );
    }
    t.commit("modules");
    t.branch("feature");
    t.write("notes.md", "feature notes\n");
    t.commit("feature: notes");
    t.checkout("main");
    for i in 0..201 {
        t.write(
            &format!("src/m{i:03}.py"),
            "def run():\n    check_auth_everywhere()\n    return work()\n",
        );
    }
    t.commit("main: auth in every module");
    t.checkout("feature");
    t.git(&["reset", "-q", "--soft", "main"]);
    t.git(&["commit", "-q", "-m", "feature: notes, squashed"]);
    t.checkout("main");
    let reason = held(&t);
    assert!(
        reason.starts_with(UNCHECKED) && reason.contains("over 200 files"),
        "{reason}"
    );
}

/// R1-6's shape: the reset happens on another branch (`scratch`), so the
/// merged branch's own reflog shows only a commit; the HEAD log is the
/// only evidence. `padding` synthetic `checkout:` lines (old == new) stand
/// in for a long-lived worktree's history between the reset and the
/// commit.
fn reset_elsewhere(padding: usize) -> TestRepo {
    let mut t = seeded();
    t.write("app.py", HANDLER);
    t.commit("app");
    t.branch("scratch");
    t.write(
        "app.py",
        &HANDLER.replace("do_work()", "do_work(fast=True)"),
    );
    t.commit("scratch: fast path");
    t.checkout("main");
    t.write(
        "app.py",
        &HANDLER.replace("do_work()", "audit_log(user)\n    do_work(ctx)"),
    );
    t.commit("main: audit every handler call");
    t.checkout("scratch");
    assert!(
        !t.git_raw(&["merge", "-q", "main"]).status.success(),
        "precondition: a conflict"
    );
    t.git(&["checkout", "--ours", "--", "app.py"]);
    t.git(&["add", "app.py"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.git(&["reset", "-q", "--soft", "main"]);
    if padding > 0 {
        use std::io::Write as _;
        let head = t.git(&["rev-parse", "HEAD"]);
        let line = format!(
            "{head} {head} Test <t@example.com> {} +0000\tcheckout: moving from scratch to scratch\n",
            t.clock
        );
        let mut log = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .append(true)
                .open(t.path().join(".git/logs/HEAD"))
                .unwrap(),
        );
        for _ in 0..padding {
            log.write_all(line.as_bytes()).unwrap();
        }
        log.flush().unwrap();
    }
    t.git(&["checkout", "-q", "-b", "feature"]);
    t.git(&["commit", "-q", "-m", "feature: fast path"]);
    assert!(!t.show("feature", "app.py").contains("audit_log(user)"));
    let reflog = t.git(&["log", "-g", "--format=%gs", "feature"]);
    assert!(!reflog.contains("reset"), "precondition: {reflog}");
    t.checkout("main");
    t
}

// R1-6. The HEAD log was read only in its last 16 MiB, and the cut read as
// "index in step": a reset before the cut and a commit after it merged.
// Also, content carried from a merge that dropped main's line (the stale
// tip never had it) was dated when the tip was written, after main had
// the line, so the drop was excused even with the whole log read. Both
// are held now; a log past the cap holds the branch as unchecked.
#[test]
fn a_reset_before_a_long_head_log_is_still_seen() {
    let control = reset_elsewhere(0);
    let reason = held(&control);
    assert!(
        reason.starts_with("drops ") && reason.contains("app.py"),
        "control: {reason}"
    );
    // About 20 MiB of log after the reset: past the old 16 MiB window.
    let padded = reset_elsewhere(130_000);
    let size = std::fs::metadata(padded.path().join(".git/logs/HEAD"))
        .unwrap()
        .len();
    assert!(size > 16 << 20, "precondition: {size} bytes");
    let reason = held(&padded);
    assert!(
        reason.starts_with("drops ") && reason.contains("app.py"),
        "padded: {reason}"
    );
}

// Past the HEAD log cap (64 MiB) nothing is read and nothing is assumed:
// the branch is held as unchecked, naming the log.
#[test]
fn a_head_log_past_its_cap_holds_the_branch_unchecked() {
    let t = reset_elsewhere(440_000);
    let size = std::fs::metadata(t.path().join(".git/logs/HEAD"))
        .unwrap()
        .len();
    assert!(size > 64 << 20, "precondition: {size} bytes");
    let reason = held(&t);
    assert!(
        reason.starts_with(UNCHECKED) && reason.contains("logs/HEAD") && reason.contains("64 MiB"),
        "{reason}"
    );
}

// A line over 300 characters (the look-alike limit) was not "meaningful",
// so a merge that dropped it was clean: a cap read as "nothing to report".
// Lost, a long line is reported like any other.
#[test]
fn a_dropped_line_over_the_length_limit_is_still_a_drop() {
    let fields: Vec<String> = (0..60).map(|i| format!("\"field_{i:02}\"")).collect();
    let long = format!("    audit_log(user, fields=[{}])", fields.join(", "));
    assert!(long.trim().len() > 300, "precondition");
    let mut t = seeded();
    t.write("app.py", HANDLER);
    t.commit("app");
    t.branch("feature");
    t.write(
        "app.py",
        &HANDLER.replace("do_work()", "do_work(fast=True)"),
    );
    t.commit("feature: fast path");
    t.checkout("main");
    t.write(
        "app.py",
        &HANDLER.replace("    do_work()", &format!("{long}\n    do_work()")),
    );
    t.commit("main: audit every field");
    t.checkout("feature");
    assert!(
        !t.git_raw(&["merge", "-q", "main"]).status.success(),
        "precondition: a conflict"
    );
    t.git(&["checkout", "--ours", "--", "app.py"]);
    t.git(&["add", "app.py"]);
    t.git(&["commit", "-q", "--no-edit"]);
    assert!(!t.show("feature", "app.py").contains("audit_log"));
    t.checkout("main");
    let reason = held(&t);
    assert!(
        reason.starts_with("drops ") && reason.contains("app.py"),
        "{reason}"
    );
}
