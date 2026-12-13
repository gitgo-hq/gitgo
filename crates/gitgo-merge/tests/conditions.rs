//! One test per condition a review or an environment probe found handled
//! wrongly (critic C1-C18, onboarding probes P01-P17): each failed before
//! its fix.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use common::{TestRepo, seeded};
use gitgo_merge::holds::Holds;
use gitgo_merge::resolve::{self, Aborted, FinishOptions, Job, Pick, Prepared};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};
use gitgo_merge::train::{Outcome, TargetMove, TrainOptions, TrainReport, run};
use gitgo_merge::{Error, Policy};

fn policy() -> Policy {
    // These conditions are about drops and conflicts. Some use CI files,
    // which by default wait for a person (`guards.rs` covers that).
    Policy {
        allow_ci: true,
        ..Policy::default()
    }
}

fn outcome<'a>(r: &'a TrainReport, branch: &str) -> &'a Outcome {
    &r.branches
        .iter()
        .find(|b| b.branch == branch)
        .unwrap_or_else(|| panic!("{branch} not in report: {:#?}", r.branches))
        .outcome
}

/// `path` on main as `base`, `feat/c` changing it to `ours`, main to
/// `theirs`; a resolution job for `feat/c`.
fn conflict(path: &str, base: &str, ours: &str, theirs: &str) -> (TestRepo, Job) {
    let mut t = seeded();
    t.write(path, base);
    t.commit("base");
    t.branch("feat/c");
    t.write(path, ours);
    t.commit("branch");
    t.checkout("main");
    t.write(path, theirs);
    t.commit("main");
    let Prepared::Job { job } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    (t, *job)
}

fn finish_with(
    t: &TestRepo,
    job: &Job,
    path: &str,
    text: &str,
) -> Result<resolve::Finished, Error> {
    std::fs::write(job.work_dir().join(path), text).unwrap();
    resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default())
}

fn left_out(s: &Snapshot) -> String {
    match s {
        Snapshot::Saved { left_out, .. } | Snapshot::Unchanged { left_out, .. } => {
            left_out.join("; ")
        }
    }
}

// C1. Leaving out a directory for its many untracked files keeps the
//     tracked edits inside it.
#[test]
fn c01_a_trimmed_directory_still_saves_its_tracked_edits() {
    let mut t = seeded();
    t.write("data/schema.sql", "v1\n");
    t.commit("schema");
    t.write("data/schema.sql", "v2 IMPORTANT\n");
    for i in 0..5010 {
        t.write(&format!("data/g{i}.json"), "1\n");
    }
    let s = snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap();
    let Snapshot::Saved { refname, .. } = &s else {
        panic!("{s:?}");
    };
    assert!(
        left_out(&s).contains("data/ (5010 untracked files)"),
        "{s:?}"
    );
    assert_eq!(t.show(refname, "data/schema.sql"), "v2 IMPORTANT");
}

// C2. Objects that cannot be written are an error, never "nothing new".
#[cfg(unix)]
#[test]
fn c02_an_unwritable_object_store_is_an_error() {
    use std::os::unix::fs::PermissionsExt as _;
    let t = seeded();
    t.write("base.txt", "edited\n");
    t.write("new.txt", "new\n");
    let objects = t.path().join(".git/objects");
    let set = |mode: u32| {
        for e in walk(&objects) {
            let _ = std::fs::set_permissions(&e, std::fs::Permissions::from_mode(mode));
        }
    };
    set(0o555);
    let r = snapshot::take(&t.repo(), &SnapshotOptions::default());
    set(0o755);
    let e = r.unwrap_err().to_string();
    assert!(e.contains("nothing saved"), "{e}");
}

#[cfg(unix)]
fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut v = vec![dir.to_path_buf()];
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            v.extend(walk(&e.path()));
        }
    }
    v
}

// C3. One unreadable file neither drops staged work nor goes unmentioned.
#[cfg(unix)]
#[test]
fn c03_an_unreadable_file_is_named_and_staged_work_kept() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut t = seeded();
    t.write("locked.txt", "s\n");
    t.commit("locked");
    t.write("newfile.txt", "NEW\n");
    t.git(&["add", "newfile.txt"]);
    t.write("base.txt", "edited\n");
    t.write("locked.txt", "e\n");
    let locked = t.path().join("locked.txt");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let s = snapshot::take(
        &t.repo(),
        &SnapshotOptions {
            untracked: false,
            ..SnapshotOptions::default()
        },
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
    let s = s.unwrap();
    let Snapshot::Saved { refname, .. } = &s else {
        panic!("{s:?}");
    };
    assert_eq!(t.show(refname, "newfile.txt"), "NEW");
    assert_eq!(t.show(refname, "base.txt"), "edited");
    assert!(
        left_out(&s).contains("locked.txt (not read for credentials: could not be read)"),
        "{s:?}"
    );
}

// C4. Short config lines are work: keeping only the branch's side refuses.
#[test]
fn c04_dropping_short_config_lines_is_refused() {
    let (t, job) = conflict(
        "config.yml",
        "name: svc\nport: 80\n",
        "name: svc\nport: 8080\nworkers: 4\n",
        "name: svc\nport: 443\ntls: true\n",
    );
    let e = finish_with(
        &t,
        &job,
        "config.yml",
        "name: svc\nport: 8080\nworkers: 4\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("tls: true"), "{e}");
}

// C5. A commented-out copy of the target's line does not keep it.
#[test]
fn c05_commenting_out_the_targets_line_is_a_drop() {
    let (t, job) = conflict(
        "app.rs",
        "fn main() {\n    run();\n}\n",
        "fn main() {\n    let branch_feature = configure(true);\n    run();\n}\n",
        "fn main() {\n    let target_security_fix = sanitize(base_value);\n    run();\n}\n",
    );
    let e = finish_with(
        &t,
        &job,
        "app.rs",
        "fn main() {\n    let branch_feature = configure(true);\n    // let target_security_fix = sanitize(base_value);\n    run();\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("target_security_fix"), "{e}");
}

// C6. A line both sides added is one line, and touching up one's own line
//     is not a rewrite of the target's: keep-my-side still refuses.
#[test]
fn c06_shared_and_touched_up_lines_do_not_hide_a_drop() {
    let (t, job) = conflict(
        "lib.rs",
        "fn start() {\n}\n",
        "fn start() {\n    tracing::info!(\"starting up now\");\n    branch_compute_two();\n}\n",
        "fn start() {\n    tracing::info!(\"starting up now\");\n    target_keeps_this_check();\n}\n",
    );
    let e = finish_with(
        &t,
        &job,
        "lib.rs",
        "fn start() {\n    tracing::info!(\"starting up now\");\n    branch_compute_2();\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("target_keeps_this_check"), "{e}");
}

// C7. Both sides add a file; the target's is executable: so is the result.
#[cfg(unix)]
#[test]
fn c07_add_add_keeps_the_targets_exec_bit() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut t = seeded();
    t.branch("feat/c");
    t.write("run.sh", "echo branch\n");
    t.commit("branch adds run.sh");
    t.checkout("main");
    t.write("run.sh", "echo main\n");
    std::fs::set_permissions(
        t.path().join("run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    t.commit("main adds run.sh, executable");
    let Prepared::Job { job } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    let done = finish_with(&t, &job, "run.sh", "echo branch\necho main\n").unwrap();
    let mut t = t;
    let mode = t.git(&["ls-tree", done.commit.as_str(), "run.sh"]);
    assert!(mode.starts_with("100755"), "{mode}");
}

// C8. An abort never deletes edits: they are moved aside.
#[test]
fn c08_abort_keeps_edits() {
    let (t, job) = conflict("a.txt", "x\n", "branch line here\n", "target line here\n");
    std::fs::write(job.work_dir().join("a.txt"), "hours of careful merging\n").unwrap();
    match resolve::abort(&t.repo(), "feat/c").unwrap() {
        Aborted::SetAside { dir } => {
            let kept = std::fs::read_to_string(dir.join("work/a.txt")).unwrap();
            assert_eq!(kept, "hours of careful merging\n");
        }
        other => panic!("{other:?}"),
    }
    // An untouched job just goes.
    let Prepared::Job { .. } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    assert_eq!(
        resolve::abort(&t.repo(), "feat/c").unwrap(),
        Aborted::Dropped
    );
    assert_eq!(resolve::abort(&t.repo(), "feat/c").unwrap(), Aborted::NoJob);
}

// C9. Picking the target's side over the branch's notes what the branch
//     gives up.
#[test]
fn c09_picking_theirs_notes_the_branch_lines_given_up() {
    let mut t = seeded();
    t.write("util.rs", "fn util() {}\n");
    t.commit("util");
    t.branch("feat/c");
    t.write("util.rs", "fn util() {}\nlet important_branch_fix = 2;\n");
    t.commit("branch edits util");
    t.checkout("main");
    t.rm("util.rs");
    t.commit("main deletes util");
    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("expected a job");
    };
    let picks: BTreeMap<String, Pick> = job
        .conflicts
        .iter()
        .map(|c| (c.path.clone(), Pick::Theirs))
        .collect();
    let done = resolve::finish(
        &repo,
        &policy(),
        "feat/c",
        &FinishOptions {
            picks,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    let notes: Vec<String> = done.lost.iter().map(|l| l.describe("feat/c")).collect();
    assert!(done.lost.iter().any(|l| l.side == "branch"), "{notes:?}");
}

// C10/C11. A stale hold is judged again (a new limit lets it through), and
//          a branch made today is not stale because the target
//          fast-forwarded to old-dated commits.
#[test]
fn c10_c11_staleness_is_judged_each_run_and_by_the_branchs_own_age() {
    // Dates are committer dates: the test clock sets them.
    let mut t = seeded();
    let old = gitgo_merge::now() - 30 * 86_400;
    t.branch("feat/old");
    t.write("o.txt", "o\n");
    t.clock = old;
    t.commit("old work");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.clock = old + 86_400;
    t.commit("main, 29 days ago");
    let stale = Policy {
        stale_days: Some(14),
        ..policy()
    };
    let r = run(&t.repo(), &stale, &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/old"), Outcome::Held { reason } if reason.starts_with("stale:")),
        "{r:#?}"
    );
    // The way out the hold names: no staleness limit. The hold is judged
    // again, not kept.
    let none = Policy {
        stale_days: None,
        ..policy()
    };
    let r = run(&t.repo(), &none, &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/old"), Outcome::Merged { .. }),
        "{r:#?}"
    );
    // C11: a branch made now is not missing target work from long ago.
    let mut t = seeded();
    t.branch("feat/new");
    t.write("n.txt", "n\n");
    t.commit("new work");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.clock = old;
    t.commit("old-dated target work");
    let r = run(&t.repo(), &stale, &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/new"), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// C12. A tracked file the move replaces is not "a local file in the way".
#[test]
fn c12_a_tracked_file_becoming_a_directory_does_not_park() {
    let mut t = seeded();
    t.write("conf", "a plain file\n");
    t.commit("conf file");
    t.branch("feat/dir");
    t.rm("conf");
    t.write("conf/a", "now a directory\n");
    t.commit("conf becomes a directory");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Moved { .. }),
        "{:#?}",
        r.target_move
    );
    assert_eq!(t.read("conf/a"), "now a directory\n");
}

// C13/C18. Lines that look like markers are fine when the sides account
//          for them: two new setext headings keep two `=======` lines.
#[test]
fn c13_c18_marker_like_lines_the_sides_have_are_allowed() {
    let (t, job) = conflict(
        "README.md",
        "Project\n=======\n\nintro\n",
        "Project\n=======\n\nintro\n\nInstall\n=======\n\nrun it\n",
        "Project\n=======\n\nintro\n\nLicense\n=======\n\nMIT\n",
    );
    finish_with(
        &t,
        &job,
        "README.md",
        "Project\n=======\n\nintro\n\nInstall\n=======\n\nrun it\n\nLicense\n=======\n\nMIT\n",
    )
    .unwrap();
    let (t, job) = conflict(
        "fixture.txt",
        "case one\n<<<<<<< sample marker in a fixture\n",
        "case one\n<<<<<<< sample marker in a fixture\nbranch case\n",
        "case one\n<<<<<<< sample marker in a fixture\ntarget case\n",
    );
    finish_with(
        &t,
        &job,
        "fixture.txt",
        "case one\n<<<<<<< sample marker in a fixture\nbranch case\ntarget case\n",
    )
    .unwrap();
}

// C14. A tip dated in the future does not wait for the clock.
#[test]
fn c14_a_future_dated_tip_is_not_deferred_for_weeks() {
    let mut t = seeded();
    t.branch("feat/f");
    t.write("f.txt", "f\n");
    t.git(&["add", "-A"]);
    let future = gitgo_merge::now() + 30 * 86_400;
    t.git(&[
        "commit",
        "-q",
        &format!("--date=@{future} +0000"),
        "-m",
        "future",
    ]);
    t.git(&[
        "commit",
        "-q",
        "--amend",
        "--no-edit",
        &format!("--date=@{future} +0000"),
    ]);
    t.checkout("main");
    let settle = Policy {
        settle_secs: 300,
        ..policy()
    };
    let r = run(&t.repo(), &settle, &TrainOptions::default()).unwrap();
    assert!(
        !matches!(outcome(&r, "feat/f"), Outcome::Deferred { .. }),
        "{r:#?}"
    );
}

// P01. An LFS pointer conflict is a pick, never a text edit.
#[test]
fn p01_an_lfs_pointer_conflict_is_a_pick() {
    let ptr = |oid: &str, size: u32| {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n")
    };
    let (_t, job) = conflict(
        "model.bin",
        &ptr(&"a".repeat(64), 10),
        &ptr(&"b".repeat(64), 20),
        &ptr(&"c".repeat(64), 30),
    );
    let c = job
        .conflicts
        .iter()
        .find(|c| c.path == "model.bin")
        .unwrap();
    assert!(!c.editable(), "{c:?}");
}

// P02. `hold refs/heads/x` holds `x`.
#[test]
fn p02_a_hold_by_full_ref_name_holds_the_branch() {
    let mut t = seeded();
    t.branch("f1");
    t.write("f.txt", "f\n");
    t.commit("f1");
    t.checkout("main");
    Holds::hold(&t.repo(), "refs/heads/f1", "not yet").unwrap();
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, "f1"), Outcome::Skipped { reason } if reason.starts_with("on hold")),
        "{r:#?}"
    );
    assert!(Holds::release(&t.repo(), "refs/heads/f1").unwrap());
}

// P05. A stale lock on the target is named, not "moved during the run".
#[test]
fn p05_a_stale_ref_lock_is_named() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    t.checkout("feat/a");
    let lock = t.path().join(".git/refs/heads/main.lock");
    std::fs::write(&lock, "").unwrap();
    let e = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap_err();
    std::fs::remove_file(&lock).unwrap();
    assert!(e.to_string().contains("main.lock"), "{e}");
}

// P06. A CRLF resolution of an LF file is stored with LF.
#[test]
fn p06_a_crlf_resolution_of_an_lf_file_stays_lf() {
    let (t, job) = conflict("a.txt", "x\n", "branch line here\n", "target line here\n");
    let done = finish_with(
        &t,
        &job,
        "a.txt",
        "branch line here\r\ntarget line here\r\n",
    )
    .unwrap();
    let mut t = t;
    let body = t.git(&["show", &format!("{}:a.txt", done.commit)]);
    assert!(!body.contains('\r'), "{body:?}");
}

// P08. A check clone left by a repository that is gone is reused (while an
// unmarked broken worktree is never removed; see `train.rs`).
#[test]
fn p08_an_orphaned_check_directory_is_reused() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let dir = t.path().with_extension("check");
    let mut old = seeded();
    old.branch("feat/old");
    old.write("old.txt", "from the old clone\n");
    old.commit("old");
    old.checkout("main");
    run(
        &old.repo(),
        &policy(),
        &TrainOptions {
            check: Some("true".into()),
            check_dir: Some(dir.clone()),
            update_checkout: false,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    let old_path = old.path().to_path_buf();
    drop(old);
    let _ = std::fs::remove_dir_all(&old_path);
    std::fs::write(dir.join("stale.txt"), "from the old clone\n").unwrap();
    let r = run(
        &t.repo(),
        &policy(),
        &TrainOptions {
            check: Some("true".into()),
            check_dir: Some(dir.clone()),
            update_checkout: false,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    assert!(
        !dir.join("stale.txt").exists(),
        "orphaned check clone was replaced"
    );
    assert!(
        matches!(
            outcome(&r, "feat/a"),
            Outcome::Merged { .. } | Outcome::Ready { .. }
        ),
        "{r:#?}"
    );
}

// P09. A check directory inside the repository is refused.
#[test]
fn p09_a_check_directory_inside_the_repository_is_refused() {
    let t = seeded();
    let e = run(
        &t.repo(),
        &policy(),
        &TrainOptions {
            check: Some("true".into()),
            check_dir: Some(t.path().join("check")),
            ..TrainOptions::default()
        },
    )
    .unwrap_err();
    assert!(e.to_string().contains("inside the repository"), "{e}");
}

// P10. A corrupt holds file is named, with the way out.
#[test]
fn p10_a_corrupt_holds_file_is_named() {
    let t = seeded();
    let dir = t.path().join(".git/gitgo-merge");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("holds.json"), "{not json").unwrap();
    let e = Holds::load(&t.repo()).unwrap_err().to_string();
    assert!(
        e.contains("holds.json") && e.contains("move it aside"),
        "{e}"
    );
}

// P11. Finishing a big conflict is not quadratic.
#[test]
fn p11_finishing_a_big_conflict_is_fast() {
    let body = |tag: &str| -> String {
        let mut s = String::new();
        for i in 0..15_000 {
            let _ = writeln!(s, "let value_{i} = compute_{tag}({i}, \"payload {i}\");");
        }
        s
    };
    let (t, job) = conflict("big.rs", &body("base"), &body("branch"), &body("target"));
    let _ = gitgo_merge::work::take_bigrams();
    let started = Instant::now();
    let _ = finish_with(&t, &job, "big.rs", &body("branch"));
    // Quadratic, this took four minutes: each line's bigrams worked out
    // again for every line asked about. Counted, not timed; the time bound
    // is only a backstop for a hang.
    let bigrams = gitgo_merge::work::take_bigrams();
    assert!(
        bigrams <= 20 * 15_000,
        "{bigrams} bigram sets for 15000 lines"
    );
    assert!(
        started.elapsed() < Duration::from_secs(600),
        "{:?}",
        started.elapsed()
    );
}

// P13. A flaky check holds nobody.
#[test]
fn p13_a_flaky_check_holds_no_branch() {
    let mut t = seeded();
    for name in ["feat/a", "feat/b"] {
        t.checkout("main");
        t.branch(name);
        t.write(&format!("{}.txt", name.replace('/', "_")), "fine\n");
        t.commit(name);
    }
    t.checkout("main");
    // Fails on its first run (the full batch), then passes.
    let flag = t.path().with_extension("flag");
    let check = format!(
        "if [ -e '{0}' ]; then exit 0; fi; touch '{0}'; exit 1",
        flag.display()
    );
    let r = run(
        &t.repo(),
        &policy(),
        &TrainOptions {
            check: Some(check),
            check_dir: Some(t.path().with_extension("check")),
            update_checkout: false,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    for name in ["feat/a", "feat/b"] {
        assert!(
            !matches!(outcome(&r, name), Outcome::Held { .. }),
            "{name}: {r:#?}"
        );
    }
}

// P14. The map reads a repository it cannot write state into.
#[cfg(unix)]
#[test]
fn p14_holds_load_creates_nothing() {
    let t = seeded();
    Holds::load(&t.repo()).unwrap();
    assert!(!t.path().join(".git/gitgo-merge").exists());
}

// Audit M1. Deleting a whole hunk (both sides' lines, nothing written in
//           their place) is refused like keep-my-side.
#[test]
fn m1_deleting_a_whole_hunk_is_refused() {
    let (t, job) = conflict(
        "main.rs",
        "fn main() {\n    serve(port);\n}\n",
        "fn main() {\n    let port = branch_settings();\n    serve(port);\n}\n",
        "fn main() {\n    let port = config::load().port;\n    tracing::info!(\"starting on {port}\");\n    serve(port);\n}\n",
    );
    let e = finish_with(&t, &job, "main.rs", "fn main() {\n    serve(port);\n}\n").unwrap_err();
    assert!(e.to_string().contains("config::load"), "{e}");
}

// Audit M2. A file in work/ that is not a conflict is never saved: refused,
//           named.
#[test]
fn m2_a_stray_file_in_work_is_refused() {
    let (t, job) = conflict("a.txt", "x\n", "branch line here\n", "target line here\n");
    std::fs::write(job.work_dir().join("helper.rs"), "pub fn helper() {}\n").unwrap();
    let e = finish_with(&t, &job, "a.txt", "branch line here\ntarget line here\n").unwrap_err();
    assert!(e.to_string().contains("helper.rs"), "{e}");
    std::fs::remove_file(job.work_dir().join("helper.rs")).unwrap();
    resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
}

// Audit L6. Both edits joined on one line keep both: finish accepts it and
//           the train lands it.
#[test]
fn l6_both_edits_joined_on_one_line_land() {
    let (t, job) = conflict(
        "notes.txt",
        "line1 original version of the line\n",
        "line1 feature branch version of the line\n",
        "line1 target branch version of the line\n",
    );
    finish_with(
        &t,
        &job,
        "notes.txt",
        "line1 feature branch version of the line, target branch version of the line\n",
    )
    .unwrap();
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
}

// A short line rewritten together with the other side's lands: the train
// takes finish's hunk-by-hunk judgment for the files it resolved.
#[test]
fn a_rewrite_of_both_short_lines_lands() {
    let (t, job) = conflict(
        "c.yml",
        "name: svc\nretries: 3\n",
        "name: svc\nretries: 5\n",
        "name: svc\nretries: 4\n",
    );
    finish_with(&t, &job, "c.yml", "name: svc\nretries: 6\n").unwrap();
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(matches!(r.target_move, TargetMove::Moved { .. }), "{r:#?}");
}

// Audit L2. Work about backups is not a backup; real backups still are.
#[test]
fn l2_work_about_backups_is_not_a_backup() {
    let p = policy();
    for n in [
        "feat/backup-scheduler",
        "fix/db-backup-retention",
        "resolve/1a2b3c4d/feat/backup-scheduler",
        // Coding agents' branches about backups are work.
        "claude/add-backup-command",
        "codex/improve-backup-docs",
        "copilot/fix-backup-retention",
        "resolve/1a2b3c4d/claude/add-backup-command",
    ] {
        assert_eq!(p.excluded(n), None, "{n}");
    }
    for n in [
        "backup-old",
        "main-backup",
        "backup/main",
        "feat/x.bak",
        "feat/backup/old",
        "wip/x",
        // Often a throwaway try: kept out, as before.
        "test/flaky-login-fix",
        "resolve/1a2b3c4d/wip/x",
        // A backup an agent could only push under its own prefix.
        "claude/backup/old",
        "claude/backup-main-2026-12-03",
        "codex/main-backup",
        "claude/x.bak",
        "claude/main-backup-2026-12-03",
        "claude/main-backup-011CUabc",
        "cursor/main-backup-7f3a",
        "devin/1733300000-backup-main",
        "claude/pre-rebase-backup-1",
        "claude/main-backup-copy",
        "claude/mainbackup",
        "claude/feat/backup-x",
    ] {
        assert!(p.excluded(n).is_some(), "{n}");
    }
}

// Audit L5. A user branch named `resolve` is reported at start, before
//           anyone edits, not as a git error when saving.
#[test]
fn l5_a_branch_named_resolve_is_reported_at_start() {
    let mut t = seeded();
    t.git(&["branch", "resolve"]);
    t.branch("feat/c");
    t.write("base.txt", "one\ntwo, branch\nthree\n");
    t.commit("branch");
    t.checkout("main");
    t.write("base.txt", "one\ntwo, main\nthree\n");
    t.commit("main");
    let e = resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap_err();
    assert!(e.to_string().contains("branch named `resolve`"), "{e}");
}

// Audit L1. A fast-forward of the checkout that fails part way (here a
//           smudge filter) leaves the checkout as it was.
#[test]
fn l1_a_failed_checkout_fast_forward_leaves_nothing_behind() {
    let mut t = seeded();
    t.write(".gitattributes", "*.bin filter=boom\n");
    t.commit("attributes");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.write("b/c.txt", "c\n");
    t.write("x.bin", "x\n");
    t.commit("adds files");
    t.checkout("main");
    t.git(&["config", "filter.boom.smudge", "false"]);
    t.git(&["config", "filter.boom.required", "true"]);
    // A filter of the repository's own config parks the move before any
    // file is written; the test hook lets this one run, so the failure
    // happens part way, as a user's own filter's would.
    std::fs::write(
        t.path()
            .join(".git")
            .join(gitgo_merge::train::FILTER_TEST_HOOK),
        "boom\n",
    )
    .unwrap();
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { .. }),
        "{:#?}",
        r.target_move
    );
    assert!(!t.path().join("a.txt").exists());
    assert!(!t.path().join("b").exists());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

// Audit M5. What a check writes with git (tags, branches, config) stays in
//           its own clone, never in the repository; the clone sees every
//           branch and tag, and the next run starts from the repository's
//           refs again.
#[test]
fn m5_a_check_cannot_change_the_repository() {
    let mut t = seeded();
    t.git(&["tag", "v1.0"]);
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let before = t.git(&["for-each-ref", "--format=%(refname) %(objectname)"]);
    let config = std::fs::read_to_string(t.path().join(".git/config")).unwrap();
    let check = "git rev-parse --verify -q refs/tags/v1.0 >/dev/null \
        && git rev-parse --verify -q refs/heads/feat/a >/dev/null \
        && ! git rev-parse --verify -q refs/tags/from-check >/dev/null \
        && git tag from-check && git branch side-from-check \
        && git config user.name check-was-here";
    let o = TrainOptions {
        check: Some(check.into()),
        check_dir: Some(t.path().with_extension("check")),
        update_checkout: false,
        dry_run: true,
        ..TrainOptions::default()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { dry_run: true, .. }),
        "{r:#?}"
    );
    assert_eq!(
        t.git(&["for-each-ref", "--format=%(refname) %(objectname)"]),
        before
    );
    assert_eq!(
        std::fs::read_to_string(t.path().join(".git/config")).unwrap(),
        config
    );
    // Run again: the check's own tag from the first run is gone from the
    // clone, so the check passes again.
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { dry_run: true, .. }),
        "{r:#?}"
    );
}

// Audit round 2, L4. An acceptance covers the commit it was given for: a
// later commit on that branch (a hand merge, a redo) is judged afresh.
#[test]
fn l4_an_acceptance_covers_only_the_commit_it_was_given_for() {
    let (mut t, job) = conflict(
        "base.txt",
        "one\nbase version of two\nthree\n",
        "one\nBRANCH version of line two\nthree\n",
        "one\nMAIN version of line two\nthree\nfour: a line main added that we drop\n",
    );
    std::fs::write(
        job.work_dir().join("base.txt"),
        "one\nBRANCH version of line two\nthree\n",
    )
    .unwrap();
    let first = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    // By hand, on top of the accepted resolution.
    t.checkout(&first.branch);
    t.write("other.txt", "unrelated\n");
    t.commit("by hand");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, &first.branch), Outcome::Held { reason } if reason.contains("drops")),
        "{r:#?}"
    );
    // The accepted commit itself lands.
    t.git(&["branch", "-f", &first.branch, first.commit.as_str()]);
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, &first.branch), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Audit round 2, L2. A line inside a longer one counts only as whole words:
// `timeout_ms: 5000,` is not kept by `request_timeout_ms: 5000,`.
#[test]
fn l2r2_a_substring_of_a_longer_word_is_not_kept() {
    let (t, job) = conflict(
        "conf.rs",
        "Config {\n    retries: 3,\n}\n",
        "Config {\n    retries: 4,\n}\n",
        "Config {\n    retries: 5,\n    timeout_ms: 5000,\n}\n",
    );
    let e = finish_with(
        &t,
        &job,
        "conf.rs",
        // Long enough not to pass as a touched-up copy either.
        "Config {\n    retries: 4,\n    request_timeout_ms_for_uploads: 5000,\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("timeout_ms: 5000,"), "{e}");
}

// Critic round 3, item 3. A line written for one hunk does not excuse
// another hunk deleted outright, though it shares a word with it.
#[test]
fn r3_a_rewrite_elsewhere_does_not_excuse_a_deleted_hunk() {
    let file = |first: &str, second: &str| {
        format!(
            "fn first() {{\n    {first}\n}}\n// one marker line\n// two marker line\n// three marker line\n// four marker line\nfn second() {{\n    {second}\n}}\n"
        )
    };
    let (t, job) = conflict(
        "lib.rs",
        &file("old_first();", "old_second();"),
        &file("branch_first(alpha_value);", "branch_second(beta_value);"),
        &file("target_first(alpha_value);", "target_second(beta_value);"),
    );
    let resolved = "fn first() {\n}\n// one marker line\n// two marker line\n// three marker line\n// four marker line\nfn second() {\n    combined_second(beta_value, alpha_value);\n}\n";
    let e = finish_with(&t, &job, "lib.rs", resolved).unwrap_err();
    assert!(e.to_string().contains("target_first"), "{e}");
    assert!(!e.to_string().contains("target_second"), "{e}");
}

// Critic round 3, item 3. A rewrite excuses only the lines it shares a word
// with: a second line the target added, rewritten into nothing, is lost.
#[test]
fn r3_a_rewrite_excuses_only_the_lines_it_touches() {
    let (t, job) = conflict(
        "conf.rs",
        "header line one\nalpha_setting = default_alpha();\nfooter line one\n",
        "header line one\nalpha_setting = branch_alpha();\nfooter line one\n",
        "header line one\nalpha_setting = target_alpha();\naudit_trail.enable_everything();\nfooter line one\n",
    );
    let e = finish_with(
        &t,
        &job,
        "conf.rs",
        "header line one\nalpha_setting = merged_alpha_value();\nfooter line one\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("audit_trail"), "{e}");
}

// Critic round 3, item 6. A check clone whose `.git` broke must not let git
// find a repository around it: that repository's refs and files stay.
#[test]
fn r3_a_broken_check_clone_never_touches_a_repository_around_it() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let outer = t.path().with_extension("outer");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=o", "-c", "user.email=o@example.com"])
            .args(args)
            .current_dir(&outer)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    std::fs::create_dir_all(&outer).unwrap();
    git(&["init", "-q"]);
    std::fs::write(outer.join("kept.txt"), "outer\n").unwrap();
    git(&["add", "kept.txt"]);
    git(&["commit", "-qm", "outer"]);
    let refs = git(&["for-each-ref"]);
    let o = TrainOptions {
        check: Some("true".into()),
        check_dir: Some(outer.join("check")),
        update_checkout: false,
        dry_run: true,
        ..TrainOptions::default()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { dry_run: true, .. }),
        "{r:#?}"
    );
    std::fs::remove_file(outer.join("check/.git/HEAD")).unwrap();
    std::fs::write(outer.join("precious.txt"), "untracked work\n").unwrap();
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::Parked { dry_run: true, .. }),
        "{r:#?}"
    );
    assert!(outer.join("precious.txt").exists());
    assert_eq!(git(&["for-each-ref"]), refs);
    assert_eq!(git(&["status", "--porcelain", "--untracked-files=no"]), "");
}

// Critic round 3, item 10. A file added to work/ counts as work: abort sets
// the job aside rather than deleting it.
#[test]
fn r3_abort_keeps_a_file_added_to_work() {
    let (t, job) = conflict("a.txt", "x\n", "branch line here\n", "target line here\n");
    std::fs::write(job.work_dir().join("notes.md"), "my plan\n").unwrap();
    let a = resolve::abort(&t.repo(), "feat/c").unwrap();
    assert!(matches!(a, Aborted::SetAside { .. }), "{a:?}");
}

// Critic round 3, item 12. A tip too new to merge is waiting, not stuck.
#[test]
fn r3_a_settling_tip_is_waiting_not_stuck() {
    let mut t = seeded();
    t.branch("feat/s");
    t.write("s.txt", "s\n");
    // Each git call moves the test clock a minute on: a few minutes ago.
    t.clock = gitgo_merge::now() - 600;
    t.commit("s");
    t.checkout("main");
    let settle = Policy {
        settle_secs: 3600,
        ..policy()
    };
    let r = run(&t.repo(), &settle, &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/s");
    assert!(o.is_settling() && !o.needs_attention(), "{o:?}");
}

// Critic round 3, item 12. A check alone returns a commit (an object only,
// no branch) whose tree is the resolution.
#[test]
fn r3_check_only_returns_a_commit_and_saves_no_branch() {
    let (mut t, job) = conflict("a.txt", "x\n", "branch line here\n", "target line here\n");
    std::fs::write(
        job.work_dir().join("a.txt"),
        "branch line here\ntarget line here\n",
    )
    .unwrap();
    let done = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            check_only: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    assert_eq!(t.git(&["cat-file", "-t", done.commit.as_str()]), "commit");
    assert_eq!(
        t.show(done.commit.as_str(), "a.txt"),
        "branch line here\ntarget line here"
    );
    assert_eq!(t.git(&["branch", "--list", "resolve/*"]), "");
}

// Critic round 4, item 1. A comment carrying the target line's words
// rewrites nothing: the line is lost.
#[test]
fn r4_a_comment_does_not_excuse_a_dropped_line() {
    let (t, job) = conflict(
        "conf.rs",
        "header line one\nalpha_setting = default_alpha();\nfooter line one\n",
        "header line one\nalpha_setting = branch_alpha();\nfooter line one\n",
        "header line one\nalpha_setting = target_alpha();\naudit_trail.enable_everything();\nfooter line one\n",
    );
    let e = finish_with(
        &t,
        &job,
        "conf.rs",
        "header line one\nalpha_setting = merged_alpha_value();\n// audit_trail.enable_everything();\nfooter line one\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("audit_trail"), "{e}");
}

// Critic round 4, item 5. A policy prefix of `resolve/` keeps resolutions
// for a person to land.
#[test]
fn r4_a_policy_can_keep_resolutions_out() {
    let p = Policy {
        exclude_prefixes: vec!["resolve/".into()],
        ..policy()
    };
    assert!(p.excluded("resolve/1a2b3c4d/feat/x").is_some());
    assert_eq!(policy().excluded("resolve/1a2b3c4d/feat/x"), None);
}

// Critic round 4, items 2 and 6. A line an earlier keep-my-side merge on
// the branch dropped is not judged by the resolution: finish says the train
// will hold it, and the train does.
#[test]
fn r4_finish_names_drops_it_did_not_judge() {
    let mut t = seeded();
    t.write("app.rs", "fn main() {\n    start_server();\n}\n");
    t.commit("base");
    t.branch("feat/c");
    t.write(
        "app.rs",
        "fn main() {\n    start_server_with_branch_options();\n}\n",
    );
    t.commit("branch edit");
    t.checkout("main");
    t.write(
        "app.rs",
        "fn main() {\n    enable_audit_logging(true);\n    start_server();\n}\n",
    );
    t.commit("audit");
    t.checkout("feat/c");
    t.git(&["merge", "-s", "ours", "--no-edit", "main"]);
    t.checkout("main");
    t.write(
        "app.rs",
        "fn main() {\n    enable_audit_logging(true);\n    start_server_on_port(8080);\n}\n",
    );
    t.commit("port");
    let Prepared::Job { job } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("no job");
    };
    for pick in [true, false] {
        let done = if pick {
            // Taking the branch's file whole, drops accepted: only the
            // lines it lists are vouched for.
            resolve::finish(
                &t.repo(),
                &policy(),
                "feat/c",
                &FinishOptions {
                    picks: [("app.rs".to_owned(), Pick::Ours)].into_iter().collect(),
                    accept_drops: true,
                    check_only: true,
                },
            )
            .unwrap()
        } else {
            finish_with(
                &t,
                &job,
                "app.rs",
                "fn main() {\n    start_server_with_branch_options_on_port(8080);\n}\n",
            )
            .unwrap()
        };
        assert!(
            done.train_holds
                .iter()
                .any(|l| l.sample.iter().any(|s| s.contains("enable_audit_logging"))),
            "pick {pick}: {done:#?}"
        );
    }
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let name = resolve::resolve_branch("feat/c", &job.tip);
    assert!(
        matches!(outcome(&r, &name), Outcome::Held { reason } if reason.contains("drops")),
        "{r:#?}"
    );
}

/// main adds `enable_audit_logging(true);` to app.rs; `feat/c` merges main
/// by hand, writing `merged` as app.rs and each of `extra`; the train's
/// outcome for `feat/c`.
fn branch_merge_writes(merged: &str, extra: &[(&str, &str)]) -> Outcome {
    let mut t = seeded();
    t.write("app.rs", "fn main() {\n    start_server();\n}\n");
    t.commit("base");
    t.branch("feat/c");
    t.write("notes.txt", "branch work in progress\n");
    t.commit("branch work");
    t.checkout("main");
    t.write(
        "app.rs",
        "fn main() {\n    enable_audit_logging(true);\n    start_server();\n}\n",
    );
    t.commit("audit");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write("app.rs", merged);
    for (path, text) in extra {
        t.write(path, text);
    }
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

fn held_for_drops(o: &Outcome) -> bool {
    matches!(o, Outcome::Held { reason } if reason.contains("drops"))
}

// Critic round 5, item 2. A merge that comments the target's line out has
// not kept it, however alike the two lines look.
#[test]
fn r5_a_commented_out_copy_in_a_branch_merge_is_held() {
    let o = branch_merge_writes(
        "fn main() {\n    // enable_audit_logging(true);\n    start_server();\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 5, item 2. The line kept as a trailing comment, or inside a
// string, is not kept.
#[test]
fn r5_a_trailing_comment_or_string_does_not_keep_a_line() {
    for merged in [
        "fn main() {\n    start_server(); // enable_audit_logging(true);\n}\n",
        "fn main() {\n    log(\"enable_audit_logging(true); skipped\");\n    start_server();\n}\n",
    ] {
        let o = branch_merge_writes(merged, &[]);
        assert!(held_for_drops(&o), "{merged}: {o:#?}");
    }
}

// Critic round 5, item 1. A mention of the dropped line in another file
// (a changelog, a doc) is not the line kept.
#[test]
fn r5_a_mention_elsewhere_does_not_mask_a_drop() {
    let o = branch_merge_writes(
        "fn main() {\n    start_server();\n}\n",
        &[(
            "CHANGELOG.md",
            "- startup no longer calls enable_audit_logging(true); by default\n",
        )],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 5, item 1. A merge that folds the target's line into a
// longer line of its own, in the same file, keeps it.
#[test]
fn r5_a_line_folded_into_a_longer_one_by_a_merge_lands() {
    let o = branch_merge_writes(
        "fn main() {\n    if audit_wanted() { enable_audit_logging(true); }\n    start_server();\n}\n",
        &[],
    );
    assert!(matches!(o, Outcome::Merged { .. }), "{o:#?}");
}

// Critic round 5, item 3. Keeping my side re-indented is still keeping my
// side: the target's value is lost, not touched up.
#[test]
fn r5_a_reindented_keep_my_side_is_refused() {
    let (t, job) = conflict(
        "setup.rs",
        "Config {\n    request_timeout: 30,\n    listen_port: 8080,\n}\n",
        "Config {\n    request_timeout: 45,\n    listen_port: 8080,\n}\n",
        "Config {\n    request_timeout: 60,\n    listen_port: 8080,\n}\n",
    );
    let e = finish_with(
        &t,
        &job,
        "setup.rs",
        "Config {\n        request_timeout: 45,\n    listen_port: 8080,\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("request_timeout: 60,"), "{e}");
}

// Critic round 5, item 6. Both sides changed one value and the resolution
// sets a third: a rewrite, not a drop.
#[test]
fn r5_a_new_value_for_a_key_both_changed_lands() {
    let (t, job) = conflict(
        "svc.conf",
        "[server]\nrequest_timeout = 30\nlisten_port = 8080\n",
        "[server]\nrequest_timeout = 45\nlisten_port = 8080\n",
        "[server]\nrequest_timeout = 60\nlisten_port = 8080\n",
    );
    let done = finish_with(
        &t,
        &job,
        "svc.conf",
        "[server]\nrequest_timeout = 50\nlisten_port = 8080\n",
    )
    .unwrap();
    assert!(done.train_holds.is_empty(), "{done:#?}");
}

/// main adds `added` to `path` where `{X}` is in `tmpl`; `feat/c` merges
/// main by hand, writing `merged` and each of `extra`; the train's outcome.
fn branch_merge(
    path: &str,
    tmpl: &str,
    added: &str,
    merged: &str,
    extra: &[(&str, &str)],
) -> Outcome {
    let mut t = seeded();
    t.write(path, &tmpl.replace("{X}\n", ""));
    t.commit("base");
    t.branch("feat/c");
    t.write("notes.txt", "branch work in progress\n");
    t.commit("branch work");
    t.checkout("main");
    t.write(path, &tmpl.replace("{X}", added));
    t.commit("main adds a line");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(path, merged);
    for (p, text) in extra {
        t.write(p, text);
    }
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

/// `feat/c`'s own commit writes `own`; main writes `main`; `feat/c` merges
/// main keeping its own version; the train's outcome.
fn keep_mine_merge(files: &[(&str, &str, &str, &str)]) -> Outcome {
    let mut t = seeded();
    for (path, base, _, _) in files {
        t.write(path, base);
    }
    t.commit("base");
    t.branch("feat/c");
    for (path, _, own, _) in files {
        t.write(path, own);
    }
    t.commit("branch work");
    t.checkout("main");
    for (path, _, _, main) in files {
        t.write(path, main);
    }
    t.commit("main work");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-edit", "main"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

const HANDLE_BASE: &str = "fn handle() {\n    old_call();\n}\n";
const HANDLE_OURS: &str = "fn handle() {\n    branch_call();\n}\n";
const HANDLE_THEIRS: &str = "fn handle() {\n    target_call();\n    audit_log(&request);\n}\n";

// Critic round 6, item 1. Wrapping the target's line in a block comment or
// a docstring does not keep it.
#[test]
fn r6_a_block_comment_or_docstring_around_a_line_is_a_drop() {
    let o = branch_merge(
        "app.rs",
        "fn main() {\n    {X}\n    start_server();\n}\n",
        "enable_audit_logging(true);",
        "fn main() {\n    /*\n    enable_audit_logging(true);\n    */\n    start_server();\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "rs: {o:#?}");
    let o = branch_merge(
        "app.py",
        "def main():\n    {X}\n    start_server()\n",
        "enable_audit_logging(True)",
        "def main():\n    \"\"\"\n    enable_audit_logging(True)\n    \"\"\"\n    start_server()\n",
        &[],
    );
    assert!(held_for_drops(&o), "py: {o:#?}");
    let (t, job) = conflict("lib.rs", HANDLE_BASE, HANDLE_OURS, HANDLE_THEIRS);
    let e = finish_with(
        &t,
        &job,
        "lib.rs",
        "fn handle() {\n    branch_call();\n    target_call();\n    /*\n    audit_log(&request);\n    */\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("audit_log(&request);"), "{e}");
}

// Critic round 6, item 2. Keeping my side with a trailing comment or an
// extra space is still keeping my side.
#[test]
fn r6_keep_my_side_touched_up_is_refused() {
    for text in [
        "Config {\n    request_timeout: 45, // ours\n    listen_port: 8080,\n}\n",
        "Config {\n    request_timeout:  45,\n    listen_port: 8080,\n}\n",
    ] {
        let (t, job) = conflict(
            "setup.rs",
            "Config {\n    request_timeout: 30,\n    listen_port: 8080,\n}\n",
            "Config {\n    request_timeout: 45,\n    listen_port: 8080,\n}\n",
            "Config {\n    request_timeout: 60,\n    listen_port: 8080,\n}\n",
        );
        let e = finish_with(&t, &job, "setup.rs", text).unwrap_err();
        assert!(
            e.to_string().contains("request_timeout: 60,"),
            "{text}: {e}"
        );
    }
    // The same in a merge on the branch: its own `45` given a comment.
    let mut t = seeded();
    t.write(
        "conf.rs",
        "Config {\n    request_timeout: 30,\n    listen_port: 8080,\n}\n",
    );
    t.commit("base");
    t.branch("feat/c");
    t.write(
        "conf.rs",
        "Config {\n    request_timeout: 45,\n    listen_port: 8080,\n}\n",
    );
    t.commit("branch: 45");
    t.checkout("main");
    t.write(
        "conf.rs",
        "Config {\n    request_timeout: 60,\n    listen_port: 8080,\n}\n",
    );
    t.commit("main: 60");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(
        "conf.rs",
        "Config {\n    request_timeout: 45, // ours\n    listen_port: 8080,\n}\n",
    );
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c").clone();
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 6, item 3. Words in a string do not stand for the call.
#[test]
fn r6_a_message_naming_the_line_does_not_keep_it() {
    let (t, job) = conflict("lib.rs", HANDLE_BASE, HANDLE_OURS, HANDLE_THEIRS);
    let e = finish_with(
        &t,
        &job,
        "lib.rs",
        "fn handle() {\n    branch_call();\n    target_call();\n    log::warn!(\"audit_log skipped for request\");\n}\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("audit_log(&request);"), "{e}");
    for quote in ['\'', '"', '`'] {
        let o = branch_merge(
            "app.js",
            "function main() {\n  {X}\n  startServer();\n}\n",
            "enableAuditLogging(true);",
            &format!(
                "function main() {{\n  console.log({quote}enableAuditLogging(true); skipped{quote});\n  startServer();\n}}\n"
            ),
            &[],
        );
        assert!(held_for_drops(&o), "{quote}: {o:#?}");
    }
}

// Critic round 6, item 4. A copy the branch added, in another file or in a
// doc, does not stand in for the target's.
#[test]
fn r6_a_copy_the_branch_added_elsewhere_does_not_hide_a_drop() {
    let o = keep_mine_merge(&[
        (
            "billing.rs",
            "fn charge(user: &User) {\n    do_charge(user);\n}\n",
            "fn charge(user: &User) {\n    do_charge(user);\n}\n",
            "fn charge(user: &User) {\n    require_admin(&user)?;\n    do_charge(user);\n}\n",
        ),
        (
            "admin.rs",
            "",
            "fn wipe(user: &User) {\n    require_admin(&user)?;\n    do_wipe(user);\n}\n",
            "",
        ),
    ]);
    assert!(held_for_drops(&o), "{o:#?}");
    let o = branch_merge(
        "app.rs",
        "fn main() {\n    {X}\n    start_server();\n}\n",
        "enable_audit_logging(true);",
        "fn main() {\n    start_server();\n}\n",
        &[(
            "docs/setup.md",
            "To turn auditing on, call:\n\n```rust\nenable_audit_logging(true);\n```\n",
        )],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 6, item 5. The branch's own removal excuses as many copies
// as it removed: not the one the target added elsewhere in the file.
#[test]
fn r6_an_own_removal_excuses_one_copy_only() {
    let guard = "fn legacy(user: &User) {\n    require_admin(&user)?;\n    do_legacy(user);\n}\n";
    let o = keep_mine_merge(&[(
        "svc.rs",
        &format!("{guard}fn charge(user: &User) {{\n    do_charge(user);\n}}\n"),
        "fn legacy(user: &User) {\n    do_legacy(user);\n}\nfn charge(user: &User) {\n    do_charge(user);\n}\n",
        &format!(
            "{guard}fn charge(user: &User) {{\n    require_admin(&user)?;\n    do_charge(user);\n}}\n"
        ),
    )]);
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 6, item 6. Replacing a command is not picking a value.
#[test]
fn r6_a_replaced_command_is_not_a_new_value() {
    let steps =
        "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n      - name: test step\n";
    let (t, job) = conflict(
        "ci.yml",
        &format!("{steps}        run: cargo test\n"),
        &format!("{steps}        run: cargo test --release\n"),
        &format!("{steps}        run: cargo test && cargo audit --deny warnings\n"),
    );
    let e = finish_with(
        &t,
        &job,
        "ci.yml",
        &format!("{steps}        run: echo skipped\n"),
    )
    .unwrap_err();
    assert!(e.to_string().contains("cargo audit"), "{e}");
}

// Critic round 6, item 8. A regex holding `/*` opens no comment.
#[test]
fn r6_a_regex_does_not_turn_the_file_into_a_comment() {
    let o = branch_merge(
        "app.js",
        "const trim = (p) => p.replace(/\\/*$/, '');\nfunction main() {\n  {X}\n  startServer();\n}\n",
        "enableAuditLogging(true);",
        "const trim = (p) => p.replace(/\\/*$/, '');\nfunction main() {\n  // enableAuditLogging(true);\n  startServer();\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 6, item 9. The target's lines re-indented inside a new block
// are kept.
#[test]
fn r6_reindented_target_lines_are_kept() {
    let (t, job) = conflict("lib.rs", HANDLE_BASE, HANDLE_OURS, HANDLE_THEIRS);
    let done = finish_with(
        &t,
        &job,
        "lib.rs",
        "fn handle() {\n    branch_call();\n    if enabled {\n        target_call();\n        audit_log(&request);\n    }\n}\n",
    )
    .unwrap();
    assert!(
        done.train_holds.is_empty() && done.lost.iter().all(|l| l.side != "target"),
        "{done:#?}"
    );
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let name = resolve::resolve_branch("feat/c", &job.tip);
    assert!(
        matches!(outcome(&r, &name), Outcome::Merged { .. }),
        "{r:#?}"
    );
}

// Audit round 3, U6. A conflict `git merge` would settle with the
// project's `merge=union` says why gitgo leaves it to a person.
#[test]
fn r7_a_merge_attribute_not_run_is_named() {
    let mut t = seeded();
    t.write(".gitattributes", "CHANGELOG.md merge=union\n");
    t.write("CHANGELOG.md", "# Changes\n- base entry\n");
    t.commit("base");
    t.branch("feat/c");
    t.write("CHANGELOG.md", "# Changes\n- branch entry\n- base entry\n");
    t.commit("branch entry");
    t.checkout("main");
    t.write("CHANGELOG.md", "# Changes\n- main entry\n- base entry\n");
    t.commit("main entry");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/c"), Outcome::Held { reason } if reason.contains("merge=union")),
        "{r:#?}"
    );
    let Prepared::Job { job } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("no job");
    };
    assert!(
        job.conflicts[0]
            .labels()
            .iter()
            .any(|l| l.contains("merge=union")),
        "{:?}",
        job.conflicts
    );
}

// Audit round 3, N7. A pick for a file/directory conflict gets the rename
// advice, not "not one of the job's conflicts".
#[test]
fn r7_a_pick_on_a_file_directory_conflict_says_rename() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("conf/app.yml", "port: 8080\n");
    t.commit("conf dir");
    t.checkout("main");
    t.write("conf", "port=9090\n");
    t.commit("conf file");
    let Prepared::Job { job } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("no job");
    };
    let shown = job.conflicts[0].shown_path().to_owned();
    let e = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            picks: [(shown, Pick::Theirs)].into_iter().collect(),
            ..FinishOptions::default()
        },
    )
    .unwrap_err();
    assert!(e.to_string().contains("rename one of them"), "{e}");
}

// Audit round 3, N2. A symlink conflict is called one when finish asks
// for a pick.
#[test]
fn r7_a_symlink_conflict_is_named_in_finish() {
    let mut t = seeded();
    std::os::unix::fs::symlink("a.txt", t.dir.join("link")).unwrap();
    t.commit("link");
    t.branch("feat/c");
    std::fs::remove_file(t.dir.join("link")).unwrap();
    std::os::unix::fs::symlink("b.txt", t.dir.join("link")).unwrap();
    t.commit("branch link");
    t.checkout("main");
    std::fs::remove_file(t.dir.join("link")).unwrap();
    std::os::unix::fs::symlink("c.txt", t.dir.join("link")).unwrap();
    t.commit("main link");
    let Prepared::Job { .. } =
        resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap()
    else {
        panic!("no job");
    };
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(e.to_string().contains("link: needs a pick (symlink"), "{e}");
}

// Critic round 7, item 1. A line inside a docstring, or after a glob that
// reads as a comment opener, is keyed where it stands: dropped, it is lost.
#[test]
fn r8_a_line_inside_a_block_is_a_drop_too() {
    let tmpl = "def tenant_users(cur, uid, tid):\n    cur.execute(\"\"\"\n        SELECT id, name FROM users\n        WHERE id = %s\n        {X}\n    \"\"\", (uid, tid))\n";
    let o = branch_merge(
        "db.py",
        tmpl,
        "AND tenant_id = %s",
        &tmpl.replace("        {X}\n", ""),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let tmpl =
        "* @org/core\n/src/*/generated/ @org/bots\n/docs/ @org/docs\n{X}\n/infra/ @org/sre\n";
    let o = branch_merge(
        ".github/CODEOWNERS",
        tmpl,
        "/billing/ @org/payments",
        &tmpl.replace("{X}\n", ""),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 7, item 2. Triple quotes after code are a string, not a
// docstring: an edit inside one is code.
#[test]
fn r8_a_one_line_triple_quoted_string_is_code() {
    let base = "def purge(cur, uid):\n    cur.execute(\"\"\"DELETE FROM sessions WHERE user_id = %s\"\"\", (uid,))\n";
    let main = "def purge(cur, uid):\n    cur.execute(\"\"\"DELETE FROM sessions WHERE user_id = %s AND revoked\"\"\", (uid,))\n";
    let o = keep_mine_merge(&[
        ("db.py", base, base, main),
        ("notes.txt", "", "branch work\n", ""),
    ]);
    assert!(held_for_drops(&o), "{o:#?}");
    let ours = "def purge(cur, uid):\n    cur.execute(\"\"\"DELETE FROM sessions WHERE user_id = %s\"\"\", (uid,))  # purge all\n";
    let (t, job) = conflict("db.py", base, ours, main);
    let e = finish_with(&t, &job, "db.py", ours).unwrap_err();
    assert!(e.to_string().contains("AND revoked"), "{e}");
}

// Critic round 7, item 4. The branch's own copy elsewhere, given a
// trailing comment, still does not stand in for the target's.
#[test]
fn r8_a_branch_copy_with_a_comment_does_not_hide_a_drop() {
    let o = keep_mine_merge(&[
        (
            "billing.rs",
            "fn charge(user: &User) {\n    do_charge(user);\n}\n",
            "fn charge(user: &User) {\n    do_charge(user);\n}\n",
            "fn charge(user: &User) {\n    require_admin(&user)?;\n    do_charge(user);\n}\n",
        ),
        (
            "admin.rs",
            "",
            "fn wipe(user: &User) {\n    require_admin(&user)?; // admin only\n    do_wipe(user);\n}\n",
            "",
        ),
    ]);
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 7, item 3. `//` in a URL is no comment in a `.env` file or
// a file of no known type. (Build AL R3-6 holds edits to `.env.production`
// at the gate for `secret_path`; `.env.example` exercises the same `.env`
// syntax through the full train, and `.env.production` is held as well.)
#[test]
fn r8_a_url_in_an_env_or_unknown_file_is_code() {
    let base = "API_URL=https://api.example.com/v1\nLOG_LEVEL=info\n";
    let main = "API_URL=https://api.example.com/v2\nLOG_LEVEL=info\n";
    for path in [".env.example", "config/endpoints.txt"] {
        let o = keep_mine_merge(&[
            (path, base, base, main),
            ("notes.txt", "", "branch work\n", ""),
        ]);
        assert!(held_for_drops(&o), "{path}: {o:#?}");
    }
    let o = keep_mine_merge(&[
        (".env.production", base, base, main),
        ("notes.txt", "", "branch work\n", ""),
    ]);
    assert!(
        matches!(&o, Outcome::Held { reason } if reason.contains("secret_path")),
        ".env.production: {o:#?}"
    );
}

/// `from` has `section` on the base; the branch moves it to `to`; main
/// edits it to `edited`; the branch's merge carries the edit to `to`.
fn moved_and_edited(from: (&str, &str, &str), to: &str, section: &str, edited: &str) -> Outcome {
    let (path, rest, main_rest) = from;
    let mut t = seeded();
    t.write(path, &format!("{section}{rest}"));
    t.commit("base");
    t.branch("feat/c");
    t.write(path, rest);
    t.write(to, section);
    t.commit("move it out");
    t.checkout("main");
    t.write(path, &format!("{edited}{main_rest}"));
    t.commit("main edits it");
    t.checkout("feat/c");
    assert!(!t.git_raw(&["merge", "-q", "main"]).status.success());
    t.write(path, rest);
    t.write(to, edited);
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

// Critic round 7, items 6 and 10. `history.py` is code, not a changelog;
// prose moves between kinds of prose.
#[test]
fn r8_moves_into_history_py_and_mdx_land() {
    let rest = "def other_thing():\n    return 1\n";
    let o = moved_and_edited(
        ("users.py", rest, rest),
        "history.py",
        "def record(user, event):\n    entry = make_entry(user, event)\n    store.save(entry)\n\n",
        "def record(user, event):\n    entry = make_entry(user, event, source=\"api\")\n    store.save(entry)\n\n",
    );
    assert!(matches!(o, Outcome::Merged { .. }), "{o:#?}");
    let rest = "## License\n\nMIT\n";
    let o = moved_and_edited(
        ("README.md", rest, rest),
        "docs/index.mdx",
        "## Setup\n\nInstall the CLI with the package manager.\n\n",
        "## Setup\n\nInstall the CLI with the package manager, then run `tool login`.\n\n",
    );
    assert!(matches!(o, Outcome::Merged { .. }), "{o:#?}");
}

// Critic round 7, items 7 and 9. An apostrophe opens no string; both
// sides' edits to one string land; a comment the target added to a line
// the branch changed is kept when the resolution keeps it.
#[test]
fn r8_strings_and_comments_in_joined_edits_land() {
    let base = "export function Hint() {\n  return (\n    <p className=\"hint\">Enter your email to continue.</p>\n  );\n}\n";
    let theirs = "export function Hint() {\n  return (\n    <p className=\"hint\">Enter your work email to continue.</p>\n  );\n}\n";
    let ours = "export function Hint() {\n  return (\n    <p className=\"hint\">We'll email you a one-time sign-in link that expires after fifteen minutes. Enter your email to continue.</p>\n  );\n}\n";
    let res = "export function Hint() {\n  return (\n    <p className=\"hint\">We'll email you a one-time sign-in link that expires after fifteen minutes. Enter your work email to continue.</p>\n  );\n}\n";
    let (t, job) = conflict("Hint.jsx", base, ours, theirs);
    finish_with(&t, &job, "Hint.jsx", res).unwrap();

    let base = "def active(cur):\n    sql = \"SELECT id FROM users WHERE active = 1\"\n    return cur.execute(sql)\n";
    let theirs = "def active(cur):\n    sql = \"SELECT id FROM users WHERE active = 1 AND tenant_id = %(tenant)s\"\n    return cur.execute(sql)\n";
    let ours = "def active(cur):\n    sql = \"SELECT id, email, display_name, last_login_at, created_at, plan_tier FROM users WHERE active = 1\"\n    return cur.execute(sql)\n";
    let res = "def active(cur):\n    sql = \"SELECT id, email, display_name, last_login_at, created_at, plan_tier FROM users WHERE active = 1 AND tenant_id = %(tenant)s\"\n    return cur.execute(sql)\n";
    let (t, job) = conflict("q.py", base, ours, theirs);
    finish_with(&t, &job, "q.py", res).unwrap();

    let base = "def connect():\n    conn = open_connection(host)\n    return conn\n";
    let theirs = "def connect():\n    conn = open_connection(host)  # TODO: pool these after the migration\n    return conn\n";
    let ours = "def connect():\n    conn = open_connection(host, port=5432)\n    return conn\n";
    let res = "def connect():\n    conn = open_connection(host, port=5432)  # TODO: pool these after the migration\n    return conn\n";
    let (t, job) = conflict("db.py", base, ours, theirs);
    finish_with(&t, &job, "db.py", res).unwrap();
    // Without the comment, the target's change is gone.
    let (t, job) = conflict("db.py", base, ours, theirs);
    assert!(finish_with(&t, &job, "db.py", ours).is_err());
}

// Critic round 7, item 8. The branch's own removal of a line written with a
// trailing comment excuses that copy.
#[test]
fn r8_an_own_removal_of_a_commented_twin_is_excused() {
    let mut t = seeded();
    t.write(
        "svc.rs",
        "fn a(event: &Event) {\n    audit(event);\n    run_a(event);\n}\nfn b(event: &Event) {\n    audit(event); // legacy path\n    run_b(event);\n}\n",
    );
    t.commit("base");
    t.branch("feat/c");
    t.write(
        "svc.rs",
        "fn a(event: &Event) {\n    audit(event);\n    run_a(event);\n}\nfn b(event: &Event) {\n    run_b(event);\n}\n",
    );
    t.commit("b no longer audits");
    t.checkout("main");
    t.write("other.rs", "fn unrelated() {}\n");
    t.commit("main unrelated");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(matches!(o, Outcome::Merged { .. }), "{o:#?}");
}

// Critic round 7, item 5. Thousands of dropped lines are held, quickly,
// without searching the tree for each one.
#[test]
fn r8_a_huge_drop_is_held_quickly() {
    let mut t = seeded();
    t.write("lib.rs", "pub fn f() {}\n");
    t.commit("base");
    t.branch("feat/c");
    t.write("notes.txt", "branch work\n");
    t.commit("branch work");
    t.checkout("main");
    let mut big = String::new();
    for i in 0..3000 {
        let _ = writeln!(
            big,
            "    table.insert(\"key_{i}\", compute_value_{i}(input));"
        );
    }
    t.write("data.rs", &big);
    t.commit("main adds data.rs");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-edit", "main"]);
    t.checkout("main");
    let _ = gitgo_merge::work::take_bigrams();
    let started = Instant::now();
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(
        matches!(o, Outcome::Held { reason } if reason.contains("data.rs (3000)")),
        "{o:#?}"
    );
    // Counted, not timed; the time bound is only a backstop for a hang.
    let bigrams = gitgo_merge::work::take_bigrams();
    assert!(bigrams <= 20 * 3000, "{bigrams} bigram sets for 3000 lines");
    assert!(
        started.elapsed() < Duration::from_secs(600),
        "{:?}",
        started.elapsed()
    );
}

/// `feat/c`'s resolution of a `base`/`ours`/`theirs` conflict in `path` is
/// refused for dropping `line` of main's.
fn refused_for(path: &str, (base, ours, theirs): (&str, &str, &str), res: &str, line: &str) {
    let (t, job) = conflict(path, base, ours, theirs);
    let e = finish_with(&t, &job, path, res).unwrap_err();
    assert!(e.to_string().contains(line), "{e}");
}

// Critic round 8, items 1, 2 and 10. A string word, a shared call
// skeleton or a comment elsewhere keeps no line.
#[test]
fn r9_a_string_word_or_skeleton_keeps_no_line() {
    refused_for(
        "acct.py",
        (
            "def delete_account(user):\n    check_session(user)\n    do_delete(user)\n",
            "def delete_account(user):\n    check_session(user, strict=True)\n    do_delete(user)\n",
            "def delete_account(user):\n    check_session(user)\n    require_role(user, \"admin\")\n    do_delete(user)\n",
        ),
        "def delete_account(user):\n    check_session(user, strict=True, audit=False)\n    log.info(\"admin delete requested\")\n    do_delete(user)\n",
        "require_role(user, \"admin\")",
    );
    refused_for(
        "sec.py",
        (
            "def secure(resp):\n    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n    return resp\n",
            "def secure(resp):\n    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n    resp.headers[\"Referrer-Policy\"] = \"no-referrer\"\n    return resp\n",
            "def secure(resp):\n    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n    resp.headers[\"X-Frame-Options\"] = \"DENY\"\n    return resp\n",
        ),
        "def secure(resp):\n    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n    resp.headers[\"Referrer-Policy\"] = \"strict-origin-when-cross-origin\"\n    return resp\n",
        "X-Frame-Options",
    );
    refused_for(
        "purge.py",
        (
            "def purge(cur, uid):\n    cur.execute(\"SELECT 1\")\n    return True\n",
            "def purge(cur, uid):\n    cur.execute(\"SELECT 1\")\n    cur.execute(\"UPDATE users SET deleted = 1 WHERE id = %s\", (uid,))\n    return True\n",
            "def purge(cur, uid):\n    cur.execute(\"SELECT 1\")\n    cur.execute(\"DELETE FROM sessions WHERE user_id = %s\", (uid,))\n    return True\n",
        ),
        "def purge(cur, uid):\n    cur.execute(\"SELECT 1\")\n    cur.execute(\"UPDATE users SET deleted = 1, deleted_at = now() WHERE id = %s\", (uid,))\n    return True\n",
        "DELETE FROM sessions",
    );
    let ours = "import os\nx = compute_total(items, tax=True)\ny = other_value(items)  # noqa\n";
    refused_for(
        "t.py",
        (
            "import os\nx = compute_total(items)\ny = other_value(items)  # noqa\n",
            ours,
            "import os\nx = compute_total(items)  # noqa\ny = other_value(items)  # noqa\n",
        ),
        ours,
        "compute_total(items)  # noqa",
    );
}

// Critic round 8, item 3. The branch removing a commented-out copy (in a
// docstring, in a `/* */`) excuses no live copy.
#[test]
fn r9_removing_a_commented_copy_excuses_no_live_one() {
    let legacy = "def legacy():\n    \"\"\"\n    Old approach, kept for reference:\n    enable_audit_logging(True)\n    \"\"\"\n    pass\n\n\n";
    let o = keep_mine_merge(&[(
        "app.py",
        &format!("{legacy}def main():\n    start_server()\n"),
        "def main():\n    start_server()\n",
        &format!("{legacy}def main():\n    enable_audit_logging(True)\n    start_server()\n"),
    )]);
    assert!(held_for_drops(&o), "{o:#?}");
    let legacy = "/*\nfn legacy() {\n    enable_audit_logging(true);\n}\n*/\n";
    let o = keep_mine_merge(&[(
        "app.rs",
        &format!("{legacy}fn main() {{\n    start_server();\n}}\n"),
        "fn main() {\n    start_server();\n}\n",
        &format!(
            "{legacy}fn main() {{\n    enable_audit_logging(true);\n    start_server();\n}}\n"
        ),
    )]);
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 8, item 4. A copy the branch respelled is counted in both
// trees, not only where its spelling matches.
#[test]
fn r9_a_respelled_copy_is_counted_in_both_trees() {
    let a_base = "function deleteUser(user) {\n  db.remove(user.id);\n}\n";
    let a_main = "function deleteUser(user) {\n  if (!user.isAdmin) throw new Forbidden();\n  db.remove(user.id);\n}\n";
    let b_base = "function wipe(user) {\n  if(!user.isAdmin) throw new Forbidden();\n  db.wipe(user.id);\n}\n";
    let b_fmt = "function wipe(user) {\n  if (!user.isAdmin) throw new Forbidden();\n  db.wipe(user.id);\n}\n";
    let o = keep_mine_merge(&[
        ("a.js", a_base, a_base, a_main),
        ("b.js", b_base, b_fmt, b_base),
    ]);
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 8, item 5. Code wrapped in a string that runs over lines is
// not kept.
#[test]
fn r9_code_wrapped_in_a_long_string_is_not_kept() {
    let tmpl = "def main():\n    {X}\n    start_server()\n";
    for merged in [
        "def main():\n    r\"\"\"\n    enable_audit_logging(True)\n    \"\"\"\n    start_server()\n",
        "def main():\n    _disabled = \"\"\"\n    enable_audit_logging(True)\n    \"\"\"\n    start_server()\n",
    ] {
        let o = branch_merge("app.py", tmpl, "enable_audit_logging(True)", merged, &[]);
        assert!(held_for_drops(&o), "{merged}: {o:#?}");
    }
    let o = branch_merge(
        "app.js",
        "function main() {\n  {X}\n  startServer();\n}\n",
        "enableAuditLogging(true);",
        "function main() {\n  const disabled = `\n  enableAuditLogging(true);\n  `;\n  startServer();\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Critic round 8, item 9. A query in a string opened on its own line, both
// sides' edits joined, lands.
#[test]
fn r9_a_query_on_its_own_lines_joined_lands() {
    let q = |w: &str| {
        format!(
            "def active(cur, uid):\n    cur.execute(\n        \"\"\"\n        SELECT id FROM users\n        WHERE id = %s AND active = 1{w}\n        \"\"\",\n        (uid,),\n    )\n"
        )
    };
    let (t, job) = conflict(
        "q.py",
        &q(""),
        &q(" AND deleted_at IS NULL"),
        &q(" AND tenant_id = current_tenant()"),
    );
    finish_with(
        &t,
        &job,
        "q.py",
        &q(" AND deleted_at IS NULL AND tenant_id = current_tenant()"),
    )
    .unwrap();
}

// Critic round 8, items 7 and 8. Spaces in a string, Python indentation and
// a unit file's flags are code.
#[test]
fn r9_whitespace_and_flags_that_are_code_count() {
    for (path, base, main) in [
        (
            "err.py",
            "def fail(token):\n    raise ValueError(\"Invalid token:\" + token)\n",
            "def fail(token):\n    raise ValueError(\"Invalid token: \" + token)\n",
        ),
        (
            "flush.py",
            "def flush(items):\n    for item in items:\n        batch.add(item)\n        batch.save_all()\n",
            "def flush(items):\n    for item in items:\n        batch.add(item)\n    batch.save_all()\n",
        ),
        (
            "deploy/app.service",
            "[Service]\nExecStart=/usr/bin/app --insecure-skip-tls-verify\nRestart=always\n",
            "[Service]\nExecStart=/usr/bin/app\nRestart=always\n",
        ),
    ] {
        let o = keep_mine_merge(&[
            (path, base, base, main),
            ("notes.txt", "", "branch work\n", ""),
        ]);
        assert!(held_for_drops(&o), "{path}: {o:#?}");
    }
}

// Critic round 8, item 6. A line in thousands of files does not turn the
// count of every dropped line into a text match.
#[test]
fn r9_boilerplate_does_not_hide_a_commented_out_line() {
    let mut t = seeded();
    for i in 0..2050 {
        t.write(
            &format!("src/gen/m{i}.rs"),
            &format!("use crate::prelude::*;\npub fn f{i}() {{}}\n"),
        );
    }
    t.write(
        "app.rs",
        "use crate::prelude::*;\nfn main() {\n    start_server();\n}\n",
    );
    t.commit("base");
    t.branch("feat/c");
    t.write("notes.txt", "branch work\n");
    t.commit("branch work");
    t.checkout("main");
    t.write(
        "app.rs",
        "use crate::prelude::*;\nfn main() {\n    enable_audit_logging(true);\n    start_server();\n}\n",
    );
    t.commit("main adds audit");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(
        "app.rs",
        "fn main() {\n    /*\n    enable_audit_logging(true);\n    */\n    start_server();\n}\n",
    );
    t.write("src/uses.rs", "use crate::prelude::*;\n");
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(held_for_drops(o), "{o:#?}");
}

// A line in more files than can be read one by one, wrapped in a block
// comment by the merge where it stood, is lost: the file the merge changed is
// read where the line stands, not the line alone.
#[test]
fn r11_a_boilerplate_line_wrapped_in_a_block_comment_is_held() {
    for (wrapped, n) in [
        ("    /*\n    check_auth(ctx)?;\n    */\n", 2100),
        ("    // check_auth(ctx)?;\n", 2100),
        ("    /*\n    check_auth(ctx)?;\n    */\n", 100),
    ] {
        let mut t = seeded();
        for i in 0..n {
            t.write(
                &format!("h/h{i}.rs"),
                &format!("pub fn h{i}(ctx: &Ctx) -> R {{\n    check_auth(ctx)?;\n    ok()\n}}\n"),
            );
        }
        t.write(
            "a.rs",
            "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n",
        );
        t.commit("base");
        t.branch("feat/c");
        t.write(
            "a.rs",
            "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n",
        );
        t.commit("feat logs");
        t.checkout("main");
        t.write(
            "a.rs",
            "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n",
        );
        t.commit("main: auth on export");
        t.checkout("feat/c");
        t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
        t.write(
            "a.rs",
            &format!(
                "pub fn export(ctx: &Ctx) -> R {{\n    log(ctx);\n{wrapped}    dump(ctx)\n}}\n"
            ),
        );
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "--no-edit"]);
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
        let o = outcome(&r, "feat/c");
        assert!(held_for_drops(o), "{n} files, {wrapped:?}: {o:#?}");
    }
}

// A boilerplate line the merge moved to another changed file is kept.
#[test]
fn r11_a_boilerplate_line_moved_to_a_changed_file_is_kept() {
    let mut t = seeded();
    for i in 0..2100 {
        t.write(
            &format!("h/h{i}.rs"),
            &format!("pub fn h{i}(ctx: &Ctx) -> R {{\n    check_auth(ctx)?;\n    ok()\n}}\n"),
        );
    }
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n",
    );
    t.commit("base");
    t.branch("feat/c");
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n",
    );
    t.commit("feat logs");
    t.checkout("main");
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n",
    );
    t.commit("main: auth on export");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    export_checked(ctx)\n}\n",
    );
    t.write(
        "b.rs",
        "pub fn export_checked(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n",
    );
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(!held_for_drops(o), "{o:#?}");
}

// Audit round 6, L14: main's line kept as text but switched off (`#if 0`,
// `if False:`, `if (false)`) is lost; an `#ifdef` around it is not.
#[test]
fn r12_switched_off_code_is_held() {
    let c = "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n";
    let py = "def export(request):\n{X}\n    return dump(request)\n";
    let js = "function handler(req) {\n  validate(req);\n{X}\n  return work(req);\n}\n";
    let go = "func h(r *R) {\n{X}\n\twork(r)\n}\n";
    for (path, tmpl, added, merged) in [
        (
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) return -1;",
            "int export_data(ctx_t *ctx) {\n#if 0\n    if (check_auth(ctx) != 0) return -1;\n#endif\n    return dump(ctx);\n}\n",
        ),
        (
            "views.py",
            py,
            "    require_login(request)",
            "def export(request):\n    if False:\n        require_login(request)\n    return dump(request)\n",
        ),
        (
            "views.py",
            py,
            "    require_login(request)",
            "def export(request):\n    if False: require_login(request)\n    return dump(request)\n",
        ),
        (
            "app.js",
            js,
            "  audit(req);",
            "function handler(req) {\n  validate(req);\n  if (false) audit(req);\n  return work(req);\n}\n",
        ),
        (
            "app.js",
            js,
            "  audit(req);",
            "function handler(req) {\n  validate(req);\n  if (false) {\n    audit(req);\n  }\n  return work(req);\n}\n",
        ),
        (
            "main.go",
            go,
            "\taudit(r)",
            "func h(r *R) {\n\tif false {\n\t\taudit(r)\n\t}\n\twork(r)\n}\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    let o = branch_merge(
        "export.c",
        c,
        "    if (check_auth(ctx) != 0) return -1;",
        "int export_data(ctx_t *ctx) {\n#ifdef AUTH\n    if (check_auth(ctx) != 0) return -1;\n#endif\n    return dump(ctx);\n}\n",
        &[],
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    refused_for(
        "app.js",
        (
            "function handler(req) {\n  validate(req);\n  return work(req);\n}\n",
            "function handler(req) {\n  validate(req);\n  trace(req);\n  return work(req);\n}\n",
            "function handler(req) {\n  validate(req);\n  audit(req);\n  return work(req);\n}\n",
        ),
        "function handler(req) {\n  validate(req);\n  trace(req);\n  if (false) audit(req);\n  return work(req);\n}\n",
        "audit(req);",
    );
}

// Audit round 6, B3: a merge that moves main's line with its function to
// another file merges, though main then touched every one of the thousands
// of files that hold the same line.
#[test]
fn r12_a_move_lands_when_the_target_touched_the_boilerplate() {
    let mut t = seeded();
    for i in 0..2100 {
        t.write(
            &format!("h/h{i}.rs"),
            &format!("pub fn h{i}(ctx: &Ctx) -> R {{\n    check_auth(ctx)?;\n    ok()\n}}\n"),
        );
    }
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n\npub fn keep() {}\n",
    );
    t.write("b.rs", "pub fn other() {}\n");
    t.commit("base");
    t.branch("feat/c");
    t.write("a.rs", "pub fn keep() {}\n");
    t.write(
        "b.rs",
        "pub fn other() {}\n\npub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n",
    );
    t.commit("feat: move export() to b.rs");
    t.checkout("main");
    t.write(
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn keep() {}\n",
    );
    t.commit("main: auth on export");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write("a.rs", "pub fn keep() {}\n");
    t.write(
        "b.rs",
        "pub fn other() {}\n\npub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n",
    );
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    for i in 0..2100 {
        t.write(
            &format!("h/h{i}.rs"),
            &format!("// generated\npub fn h{i}(ctx: &Ctx) -> R {{\n    check_auth(ctx)?;\n    ok()\n}}\n"),
        );
    }
    t.commit("main: header on every handler");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(!held_for_drops(o), "{o:#?}");
}

// Audit round 6, L15: main's line written into another function of the
// same file is not kept; kept in its place in another order, moved with its
// whole function, or an import sorted elsewhere, it is.
#[test]
fn r12_a_line_written_into_another_function_is_refused() {
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let ours = "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    refused_for(
        "a.rs",
        (base, ours, theirs),
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n",
        "check_auth(ctx)?;",
    );
    for res in [
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n",
        "pub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n\npub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    log(ctx);\n    dump(ctx)\n}\n",
    ] {
        let (t, job) = conflict("a.rs", base, ours, theirs);
        finish_with(&t, &job, "a.rs", res).unwrap();
    }
    let (t, job) = conflict(
        "m.py",
        "import json\n\nX = 1\n",
        "import json\nimport zlib\n\nX = 1\n",
        "import json\nimport abc\n\nX = 1\n",
    );
    finish_with(
        &t,
        &job,
        "m.py",
        "import abc\nimport json\nimport zlib\n\nX = 1\n",
    )
    .unwrap();
}

// Audit round 6, L13: main's field commented out in a template comment
// (Jinja `{# #}`, ERB `<%# %>`) is lost.
#[test]
fn r12_template_comments_hide_no_line() {
    let html = "<form method=\"post\">\n{X}\n  <button>Send</button>\n</form>\n";
    let field = "  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">";
    for path in ["templates/form.html", "templates/form.j2"] {
        let merged = format!(
            "<form method=\"post\">\n  {{# {} #}}\n  <button>Send</button>\n</form>\n",
            field.trim()
        );
        let o = branch_merge(path, html, field, &merged, &[]);
        assert!(held_for_drops(&o), "{path}: {o:#?}");
    }
    let erb = "<%= form_with url: \"/t\" do |f| %>\n{X}\n<% end %>\n";
    let o = branch_merge(
        "app/views/form.html.erb",
        erb,
        "  <%= hidden_field_tag :authenticity_token, form_authenticity_token %>",
        "<%= form_with url: \"/t\" do |f| %>\n  <%# hidden_field_tag :authenticity_token, form_authenticity_token %>\n<% end %>\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 7, B5 and L15 residue: a hunk line is kept by the lines it
// stood by in its own side's file. Kept in the function the other side
// moved, or just above a neighbour, it finishes; written into another
// function (also with the functions swapped), or a Kotlin `require(…)`
// check moved, it is refused.
#[test]
fn r13_lines_are_placed_by_their_own_neighbours() {
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    show(ctx)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    show(ctx)\n}\n";
    let ours = "pub fn preview(ctx: &Ctx) -> R {\n    show(ctx)\n}\n\npub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n";
    let (t, job) = conflict("a.rs", base, ours, theirs);
    finish_with(
        &t,
        &job,
        "a.rs",
        "pub fn preview(ctx: &Ctx) -> R {\n    show(ctx)\n}\n\npub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    log(ctx);\n    dump(ctx)\n}\n",
    )
    .unwrap();
    let base = "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    dump(a)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    check_auth(ctx)?;\n    dump(a)\n}\n";
    let ours =
        "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    log(&a);\n    dump(a)\n}\n";
    let (t, job) = conflict("b.rs", base, ours, theirs);
    finish_with(
        &t,
        &job,
        "b.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    let a = load(ctx);\n    log(&a);\n    dump(a)\n}\n",
    )
    .unwrap();
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let ours = "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    refused_for(
        "c.rs",
        (base, ours, theirs),
        "pub fn preview(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n\npub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n",
        "check_auth(ctx)?;",
    );
    let base = "fun export(user: User) {\n    dump(user)\n}\n\nfun preview(user: User) {\n    show(user)\n}\n";
    let ours = "fun export(user: User) {\n    log(user)\n    dump(user)\n}\n\nfun preview(user: User) {\n    show(user)\n}\n";
    let theirs = "fun export(user: User) {\n    require(user.isAdmin) { \"admin only\" }\n    dump(user)\n}\n\nfun preview(user: User) {\n    show(user)\n}\n";
    refused_for(
        "Admin.kt",
        (base, ours, theirs),
        "fun export(user: User) {\n    log(user)\n    dump(user)\n}\n\nfun preview(user: User) {\n    require(user.isAdmin) { \"admin only\" }\n    show(user)\n}\n",
        "require(user.isAdmin)",
    );
}

// Audit round 7, L14 residue: more ways to switch main's line off.
#[test]
fn r13_more_switched_off_code_is_held() {
    let py = "def export(request):\n{X}\n    return dump(request)\n";
    let js = "function handler(req) {\n  validate(req);\n{X}\n  return work(req);\n}\n";
    let c = "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n";
    let sh = "set -e\n{X}\n./deploy.sh\n";
    let yml =
        "jobs:\n  release:\n    steps:\n      - run: ./build.sh\n{X}\n      - run: ./publish.sh\n";
    let html = "<form method=\"post\">\n{X}\n  <button>Send</button>\n</form>\n";
    for (path, tmpl, added, merged) in [
        (
            "views.py",
            py,
            "    require_login(request)",
            "def export(request):\n    if DEBUG and False:\n        require_login(request)\n    return dump(request)\n",
        ),
        (
            "views.py",
            py,
            "    require_login(request)",
            "def export(request):\n    return dump(request)\n    require_login(request)\n",
        ),
        (
            "app.js",
            js,
            "  audit(req);",
            "function handler(req) {\n  validate(req);\n  if (req.fast) {\n    skip();\n  } else if (false) {\n    audit(req);\n  }\n  return work(req);\n}\n",
        ),
        (
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) return -1;",
            "int export_data(ctx_t *ctx) {\n#if 1\n    log_request(ctx);\n#else\n    if (check_auth(ctx) != 0) return -1;\n#endif\n    return dump(ctx);\n}\n",
        ),
        (
            "deploy.sh",
            sh,
            "./verify-signature.sh",
            "set -e\nif false; then\n  ./verify-signature.sh\nfi\n./deploy.sh\n",
        ),
        (
            ".github/workflows/release.yml",
            yml,
            "      - run: ./verify-signature.sh",
            "jobs:\n  release:\n    steps:\n      - run: ./build.sh\n      - run: ./verify-signature.sh\n        if: false\n      - run: ./publish.sh\n",
        ),
        (
            "templates/form.html",
            html,
            "  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">",
            "<form method=\"post\">\n  {% if false %}\n  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">\n  {% endif %}\n  <button>Send</button>\n</form>\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    // Live: the `else` of `if False:`; main's step next to one switched off.
    for (path, tmpl, added, merged) in [
        (
            "views.py",
            py,
            "    require_login(request)",
            "def export(request):\n    if False:\n        pass\n    else:\n        require_login(request)\n    return dump(request)\n",
        ),
        (
            ".github/workflows/release.yml",
            yml,
            "      - run: ./verify-signature.sh",
            "jobs:\n  release:\n    steps:\n      - run: ./build.sh\n      - run: ./verify-signature.sh\n      - run: ./lint.sh\n        if: false\n      - run: ./publish.sh\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 8, L15 regression: a section header (`[server.public]`) is
// a block edge, so a setting moved into another TOML or INI section is
// refused; kept in its own section, it finishes.
#[test]
fn r14_a_setting_moved_into_another_section_is_refused() {
    let base = "[server.admin]\nport = 8443\n\n[server.public]\nport = 80\n";
    let theirs = "[server.admin]\nrequire_auth = true\nport = 8443\n\n[server.public]\nport = 80\n";
    let ours = "[server.admin]\ntimeout = 30\nport = 8443\n\n[server.public]\nport = 80\n";
    refused_for(
        "config.toml",
        (base, ours, theirs),
        "[server.admin]\ntimeout = 30\nport = 8443\n\n[server.public]\nrequire_auth = true\nport = 80\n",
        "require_auth = true",
    );
    let (t, job) = conflict("config.toml", base, ours, theirs);
    finish_with(
        &t,
        &job,
        "config.toml",
        "[server.admin]\nrequire_auth = true\ntimeout = 30\nport = 8443\n\n[server.public]\nport = 80\n",
    )
    .unwrap();
    refused_for(
        "settings.ini",
        (
            "[admin]\nlisten = 8443\n\n[public]\nlisten = 80\n",
            "[admin]\nlog = verbose\nlisten = 8443\n\n[public]\nlisten = 80\n",
            "[admin]\nauth = required\nlisten = 8443\n\n[public]\nlisten = 80\n",
        ),
        "[admin]\nlog = verbose\nlisten = 8443\n\n[public]\nauth = required\nlisten = 80\n",
        "auth = required",
    );
}

// Audit round 8, L14 residue 2: `FALSE` (C, R), Lua's `if false then` and
// `--[[ ]]`, Ruby's `if false` and code after `return`. Live: the `else`
// of Lua's `if false then`, a line after Ruby's `return … if`.
#[test]
fn r14_more_ways_to_switch_code_off_are_held() {
    let c = "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n";
    let lua = "function export(req)\n{X}\n  return dump(req)\nend\n";
    let rb = "def export(req)\n{X}\n  dump(req)\nend\n";
    let r = "export <- function(req) {\n{X}\n  dump(req)\n}\n";
    for (path, tmpl, added, merged) in [
        (
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) return -1;",
            "int export_data(ctx_t *ctx) {\n    if (FALSE) {\n        if (check_auth(ctx) != 0) return -1;\n    }\n    return dump(ctx);\n}\n",
        ),
        (
            "auth.lua",
            lua,
            "  require_admin(req)",
            "function export(req)\n  if false then\n    require_admin(req)\n  end\n  return dump(req)\nend\n",
        ),
        (
            "auth.lua",
            lua,
            "  require_admin(req)",
            "function export(req)\n  --[[\n  require_admin(req)\n  ]]\n  return dump(req)\nend\n",
        ),
        (
            "app.rb",
            rb,
            "  require_admin(req)",
            "def export(req)\n  if false\n    require_admin(req)\n  end\n  dump(req)\nend\n",
        ),
        (
            "app.rb",
            rb,
            "  require_admin(req)",
            "def export(req)\n  return dump(req)\n  require_admin(req)\nend\n",
        ),
        (
            "export.R",
            r,
            "  require_admin(req)",
            "export <- function(req) {\n  if (FALSE) {\n    require_admin(req)\n  }\n  dump(req)\n}\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    for (path, tmpl, added, merged) in [
        (
            "auth.lua",
            lua,
            "  require_admin(req)",
            "function export(req)\n  if false then\n    skip(req)\n  else\n    require_admin(req)\n  end\n  return dump(req)\nend\n",
        ),
        (
            "app.rb",
            rb,
            "  require_admin(req)",
            "def export(req)\n  return nil if req.nil?\n  require_admin(req)\n  dump(req)\nend\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 8, B6: main's call reflowed over lines (rustfmt, prettier)
// is the call, a trailing comma aside, through `resolve finish` and the
// train; main's call over lines joined into one is too. Reflowed with
// another argument, or into another function, it is not.
#[test]
fn r14_a_call_reflowed_over_lines_is_kept() {
    let tail = "\npub fn preview(ctx: &Ctx) -> R {\n    show(ctx)\n}\n";
    let base = format!("pub fn export(ctx: &Ctx) -> R {{\n    dump(ctx)\n}}\n{tail}");
    let theirs = format!(
        "pub fn export(ctx: &Ctx) -> R {{\n    check_auth(ctx)?;\n    dump(ctx)\n}}\n{tail}"
    );
    let ours =
        format!("pub fn export(ctx: &Ctx) -> R {{\n    log(ctx);\n    dump(ctx)\n}}\n{tail}");
    for call in [
        "    check_auth(\n        ctx,\n    )?;\n",
        "    check_auth(\n        ctx\n    )?;\n",
    ] {
        let (t, job) = conflict("a.rs", &base, &ours, &theirs);
        finish_with(
            &t,
            &job,
            "a.rs",
            &format!(
                "pub fn export(ctx: &Ctx) -> R {{\n{call}    log(ctx);\n    dump(ctx)\n}}\n{tail}"
            ),
        )
        .unwrap();
    }
    refused_for(
        "a.rs",
        (&base, &ours, &theirs),
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n\npub fn preview(ctx: &Ctx) -> R {\n    check_auth(\n        ctx,\n    )?;\n    show(ctx)\n}\n",
        "check_auth(ctx)?;",
    );
    let rs = "pub fn export(ctx: &Ctx) -> R {\n{X}\n    dump(ctx)\n}\n";
    let o = branch_merge(
        "a.rs",
        rs,
        "    check_auth(ctx)?;",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(\n        ctx,\n    )?;\n    dump(ctx)\n}\n",
        &[],
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    let o = branch_merge(
        "a.rs",
        rs,
        "    check_auth(\n        ctx,\n        Scope::Export,\n    )?;",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx, Scope::Export)?;\n    dump(ctx)\n}\n",
        &[],
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    let o = branch_merge(
        "a.rs",
        rs,
        "    check_auth(ctx)?;",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(\n        other,\n    )?;\n    dump(ctx)\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 9, B7: a `[…]` line in code (a list argument, a C#
// attribute) is no section header; L15 residue 2: main's setting left under
// the other side's new `[section]` is refused.
#[test]
fn r15_sections_are_headers_only_in_config_files() {
    let tail = "\n\ndef preview(request):\n    return show(request)\n";
    let base = format!("def export(request):\n    load(request)\n    return dump(request){tail}");
    let theirs = format!(
        "def export(request):\n    load(request)\n    require_login(request)\n    return dump(request){tail}"
    );
    let ours = "def preview(request):\n    return show(request)\n\n\ndef export(request):\n    load(request)\n    audit(\n        [request.user, request.path]\n    )\n    flush(\n        [request.out]\n    )\n    return dump(request)\n";
    let (t, job) = conflict("views.py", &base, ours, &theirs);
    finish_with(
        &t,
        &job,
        "views.py",
        "def preview(request):\n    return show(request)\n\n\ndef export(request):\n    load(request)\n    audit(\n        [request.user, request.path]\n    )\n    require_login(request)\n    flush(\n        [request.out]\n    )\n    return dump(request)\n",
    )
    .unwrap();
    let cs = "public class ExportController {\n    [Route(\"export\")]\n{X}    public IActionResult Export() {\n        return Dump();\n    }\n}\n";
    let (t, job) = conflict(
        "ExportController.cs",
        &cs.replace("{X}", ""),
        &cs.replace("{X}", "    [HttpGet]\n"),
        &cs.replace("{X}", "    [Authorize]\n"),
    );
    finish_with(
        &t,
        &job,
        "ExportController.cs",
        "public class ExportController {\n    [Authorize]\n    [Route(\"export\")]\n    [HttpGet]\n    public IActionResult Export() {\n        return Dump();\n    }\n}\n",
    )
    .unwrap();
    let base = "[server.admin]\nport = 8443\n\n[server.public]\nport = 80\n";
    let theirs = "[server.admin]\nport = 8443\nrequire_auth = true\n\n[server.public]\nport = 80\n";
    let ours = "[server.admin]\nport = 8443\n[server.metrics]\nport = 9100\n\n[server.public]\nport = 80\n";
    refused_for(
        "config.toml",
        (base, ours, theirs),
        "[server.admin]\nport = 8443\n[server.metrics]\nport = 9100\nrequire_auth = true\n\n[server.public]\nport = 80\n",
        "require_auth = true",
    );
    let (t, job) = conflict("config.toml", base, ours, theirs);
    finish_with(
        &t,
        &job,
        "config.toml",
        "[server.admin]\nport = 8443\nrequire_auth = true\n\n[server.metrics]\nport = 9100\n\n[server.public]\nport = 80\n",
    )
    .unwrap();
}

// Audit round 9, B8: `NO` is a name outside Objective-C, and a heredoc's
// text is no code; L14 residue 3: Ruby `unless true` and `=begin`, Lua
// `--[==[` hold main's line.
#[test]
fn r15_switched_off_code_by_language() {
    let rb = "def export(user)\n{X}\n  dump(user)\nend\n";
    let py = "NO = \"no\"\n\ndef export(request):\n{X}\n    return dump(request)\n";
    for (path, tmpl, added, merged) in [
        (
            "views.py",
            py,
            "    require_login(request)",
            "NO = \"no\"\n\ndef export(request):\n    if NO:\n        log_request(request)\n        require_login(request)\n    return dump(request)\n",
        ),
        (
            "export.rb",
            rb,
            "  authorize!(user)",
            "def export(user)\n  msg = <<~EOS\n  return policy: none\n  EOS\n  authorize!(user)\n  dump(user)\nend\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    for (path, tmpl, added, merged) in [
        (
            "export.rb",
            rb,
            "  authorize!(user)",
            "def export(user)\n  unless true\n    authorize!(user)\n  end\n  dump(user)\nend\n",
        ),
        (
            "export.rb",
            rb,
            "  authorize!(user)",
            "def export(user)\n=begin\n  authorize!(user)\n=end\n  dump(user)\nend\n",
        ),
        (
            "auth.lua",
            "function export(req)\n{X}\n  return dump(req)\nend\n",
            "  require_admin(req)",
            "function export(req)\n  --[==[\n  require_admin(req)\n  ]==]\n  return dump(req)\nend\n",
        ),
        (
            "export.m",
            "- (void)export {\n{X}\n    [self dump];\n}\n",
            "    [self checkAuth];",
            "- (void)export {\n    if (NO) {\n        [self checkAuth];\n    }\n    [self dump];\n}\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 9, L17: a reflowed call with other arguments is no edit of
// main's line; B6 residue: main's call over lines joined onto one, a split
// def joined, prettier's object literal and chained call are kept.
#[test]
fn r15_reflowed_lines_both_ways() {
    let rs = "pub fn export(ctx: &Ctx) -> R {\n{X}\n    dump(ctx)\n}\n";
    let o = branch_merge(
        "a.rs",
        rs,
        "    audit_export_event(ctx)?;",
        "pub fn export(ctx: &Ctx) -> R {\n    audit_export_event(\n        Ctx::empty(),\n    )?;\n    dump(ctx)\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let ours = "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n";
    refused_for(
        "a.rs",
        (
            base,
            ours,
            "pub fn export(ctx: &Ctx) -> R {\n    audit_export_event(ctx)?;\n    dump(ctx)\n}\n",
        ),
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    audit_export_event(\n        Ctx::empty(),\n    )?;\n    dump(ctx)\n}\n",
        "audit_export_event(ctx)?;",
    );
    let (t, job) = conflict(
        "a.rs",
        base,
        ours,
        "pub fn export(ctx: &Ctx) -> R {\n    audit_event(\n        ctx,\n        Event::Export,\n    )?;\n    dump(ctx)\n}\n",
    );
    finish_with(
        &t,
        &job,
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    audit_event(ctx, Event::Export)?;\n    dump(ctx)\n}\n",
    )
    .unwrap();
    let (t, job) = conflict(
        "views.py",
        "def export(request):\n    return dump(request)\n",
        "def export(request):\n    log_request(request)\n    return dump(request)\n",
        "def export(\n    request,\n    user,\n):\n    return dump(request)\n",
    );
    finish_with(
        &t,
        &job,
        "views.py",
        "def export(request, user):\n    log_request(request)\n    return dump(request)\n",
    )
    .unwrap();
    let js = "export function handler(req) {\n{X}\n  return work(req);\n}\n";
    for (added, merged) in [
        (
            "  const opts = { scope: \"admin\", strict: true };",
            "export function handler(req) {\n  const opts = {\n    scope: \"admin\",\n    strict: true,\n  };\n  return work(req);\n}\n",
        ),
        (
            "  const rows = db.select(\"x\").where(req.q).limit(10);",
            "export function handler(req) {\n  const rows = db\n    .select(\"x\")\n    .where(req.q)\n    .limit(10);\n  return work(req);\n}\n",
        ),
    ] {
        let o = branch_merge("app.js", js, added, merged, &[]);
        assert!(!held_for_drops(&o), "{merged:?}: {o:#?}");
    }
}

// The branch's own removal in a file whose name git quotes is excused.
#[test]
fn r9_an_own_removal_in_a_quoted_path_is_excused() {
    let mut t = seeded();
    let path = "src/café.rs";
    t.write(
        path,
        "fn a() {\n    audit_event(&event);\n    run_a();\n}\nfn b() {\n    audit_event(&event);\n    run_b();\n}\n",
    );
    t.commit("base");
    t.branch("feat/c");
    t.write(
        path,
        "fn a() {\n    audit_event(&event);\n    run_a();\n}\nfn b() {\n    run_b();\n}\n",
    );
    t.commit("b no longer audits");
    t.checkout("main");
    t.write("other.rs", "fn unrelated() {}\n");
    t.commit("main unrelated");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let o = outcome(&r, "feat/c");
    assert!(matches!(o, Outcome::Merged { .. }), "{o:#?}");
}

// Audit round 4, L8–L10. A shell test's spaces, a JS regex with a backtick
// before a commented-out call, and SQL commented out with a note after it.
#[test]
fn r10_shell_spaces_regex_backticks_and_noted_comment_outs() {
    let base = "if [ \"$ROLE\"=\"admin\" ]; then\n  grant\nfi\n";
    let main = "if [ \"$ROLE\" = \"admin\" ]; then\n  grant\nfi\n";
    let o = keep_mine_merge(&[
        ("check.sh", base, base, main),
        ("notes.txt", "", "branch work\n", ""),
    ]);
    assert!(held_for_drops(&o), "{o:#?}");
    let o = branch_merge(
        "app.js",
        "const esc = (s) => s.replace(/[`*_]/g, \"\\\\$&\");\nfunction handle(req) {\n  {X}\n  respond(req);\n}\nconst t = `done`;\n",
        "audit(req);",
        "const esc = (s) => s.replace(/[`*_]/g, \"\\\\$&\");\nfunction handle(req) {\n  // audit(req); too slow\n  respond(req);\n}\nconst t = `done`;\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let o = branch_merge(
        "q.py",
        "QUERY = \"\"\"\nSELECT id, total FROM orders\nWHERE user_id = %(user)s\n{X}\nORDER BY id\n\"\"\"\n",
        "  AND tenant_id = %(tenant)s",
        "QUERY = \"\"\"\nSELECT id, total FROM orders\nWHERE user_id = %(user)s\n  -- AND tenant_id = %(tenant)s  -- slow, re-add with an index\nORDER BY id\n\"\"\"\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 4, L11. The base's value back over both sides' is no
// rewrite of the target's.
#[test]
fn r10_the_base_value_back_is_no_rewrite() {
    refused_for(
        "settings.py",
        (
            "DEBUG = False\nVERIFY_SSL = False\nTIMEOUT = 5\n",
            "DEBUG = False\nVERIFY_SSL = \"ca.pem\"\nTIMEOUT = 5\n",
            "DEBUG = False\nVERIFY_SSL = True\nTIMEOUT = 5\n",
        ),
        "DEBUG = False\nVERIFY_SSL = False\nTIMEOUT = 5\n",
        "VERIFY_SSL = True",
    );
}

// Audit round 10, L14 regression and L19: C's `!TRUE` and Objective-C's
// `!YES` are never true; Ruby's `roles <<DEFAULT_ROLE` with no closing
// word is a shift, not a heredoc that hides the rest of the file; an
// Elixir `"""` string holding `end` ends no `if false do`.
#[test]
fn r16_switched_off_code_past_strings_and_negations() {
    let c = "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n";
    let rb = "def export(user)\n{X}\n  dump(user)\nend\n";
    for (path, tmpl, added, merged) in [
        (
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) return -1;",
            "int export_data(ctx_t *ctx) {\n    if (!TRUE) {\n        if (check_auth(ctx) != 0) return -1;\n    }\n    return dump(ctx);\n}\n",
        ),
        (
            "Export.m",
            "- (void)export {\n{X}\n    [self dump];\n}\n",
            "    [self audit];",
            "- (void)export {\n    if (!YES) {\n        [self audit];\n    }\n    [self dump];\n}\n",
        ),
        (
            "export.rb",
            rb,
            "  authorize!(user)",
            "def export(user)\n  roles = []\n  roles <<DEFAULT_ROLE\n  if false\n    authorize!(user)\n  end\n  dump(user)\nend\n",
        ),
        (
            "lib/export.ex",
            "def export(user) do\n{X}\n  dump(user)\nend\n",
            "  authorize!(user)",
            "def export(user) do\n  if false do\n    msg = \"\"\"\n  end\n    \"\"\"\n    authorize!(user)\n  end\n  dump(user)\nend\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    // Controls: `TRUE` and `YES` themselves run.
    for (path, tmpl, added, merged) in [
        (
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) return -1;",
            "int export_data(ctx_t *ctx) {\n    if (TRUE) {\n        if (check_auth(ctx) != 0) return -1;\n    }\n    return dump(ctx);\n}\n",
        ),
        (
            "export.rb",
            rb,
            "  authorize!(user)",
            "def export(user)\n  roles = []\n  roles <<DEFAULT_ROLE\n  authorize!(user)\n  dump(user)\nend\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, added, merged, &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 10, L20 and L17 residue: main's check with its `?` taken
// out, or its block emptied, is no edit of the check.
#[test]
fn r16_a_check_with_its_teeth_pulled_is_no_edit() {
    let rs = "pub fn export(ctx: &Ctx) -> R {\n{X}\n    dump(ctx)\n}\n";
    let o = branch_merge(
        "a.rs",
        rs,
        "    check_auth(ctx)?;",
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    check_auth(ctx);\n    dump(ctx)\n}\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let ours = "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n";
    for res in [
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    check_auth(ctx);\n    dump(ctx)\n}\n",
        "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    check_auth(\n        ctx,\n    /* )?; */\n    );\n    dump(ctx)\n}\n",
    ] {
        refused_for("a.rs", (base, ours, theirs), res, "check_auth(ctx)?;");
    }
    let c = "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n";
    for merged in [
        "int export_data(ctx_t *ctx) {\n    if (check_auth(ctx) != 0) {\n        log_fail(ctx);\n    }\n    return dump(ctx);\n}\n",
        "int export_data(ctx_t *ctx) {\n    if (check_auth(ctx) != 0) {\n    }\n    return dump(ctx);\n}\n",
    ] {
        let o = branch_merge(
            "export.c",
            c,
            "    if (check_auth(ctx) != 0) { return -1; }",
            merged,
            &[],
        );
        assert!(held_for_drops(&o), "{merged:?}: {o:#?}");
    }
    // Python: `not` taken out.
    let o = branch_merge(
        "views.py",
        "def export(request):\n{X}\n    return dump(request)\n",
        "    if not allowed(request): raise Forbidden()",
        "def export(request):\n    if allowed(request): raise Forbidden()\n    return dump(request)\n",
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 10, B10 and B11: main's block joined onto one line, and main's
// call re-indented under a new `with`, are kept.
#[test]
fn r16_a_block_joined_or_rewrapped_is_kept() {
    let o = branch_merge(
        "export.c",
        "int export_data(ctx_t *ctx) {\n{X}\n    return dump(ctx);\n}\n",
        "    if (check_auth(ctx) != 0) {\n        return -1;\n    }",
        "int export_data(ctx_t *ctx) {\n    log_request(ctx);\n    if (check_auth(ctx) != 0) { return -1; }\n    return dump(ctx);\n}\n",
        &[],
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    let wrapped = "def run(client):\n    with retrying():\n        client.post(\n            \"/x\",\n            data=payload(), retries=3,\n            timeout=30,\n        )\n";
    let o = branch_merge(
        "app.py",
        "def run(client):\n    client.post(\n        \"/x\",\n        data=payload(),\n{X}\n    )\n",
        "        timeout=30,",
        wrapped,
        &[],
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    let (t, job) = conflict(
        "app.py",
        "def run(client):\n    client.post(\n        \"/x\",\n        data=payload(),\n    )\n",
        "def run(client):\n    client.post(\n        \"/x\",\n        data=payload(), retries=3,\n    )\n",
        "def run(client):\n    client.post(\n        \"/x\",\n        data=payload(),\n        timeout=30,\n    )\n",
    );
    finish_with(&t, &job, "app.py", wrapped).unwrap();
}

// Audit round 10, B9 and L18: a line is placed by the blocks between it and
// its neighbours: main's new `else` branch or match arm kept after the
// branch's line is in place, main's line moved above `} else {` or
// `else:` into the `if` is not; in a file of sections, by its section,
// headers indented or not.
#[test]
fn r16_lines_are_placed_by_the_blocks_around_them() {
    let kept = [
        (
            "app.js",
            "function f(x) {\n  if (a(x)) {\n    one(x);\n  }\n  return done(x);\n}\n",
            "function f(x) {\n  if (a(x)) {\n    one(x);\n    two(x);\n  }\n  return done(x);\n}\n",
            "function f(x) {\n  if (a(x)) {\n    one(x);\n  } else {\n    audit(x);\n  }\n  return done(x);\n}\n",
            "function f(x) {\n  if (a(x)) {\n    one(x);\n    two(x);\n  } else {\n    audit(x);\n  }\n  return done(x);\n}\n",
        ),
        (
            "a.rs",
            "fn f(x: X) {\n    match x {\n        X::A => one(),\n    }\n}\n",
            "fn f(x: X) {\n    match x {\n        X::A => one(),\n        X::C => two(),\n    }\n}\n",
            "fn f(x: X) {\n    match x {\n        X::A => one(),\n        X::B => {\n            audit();\n        }\n    }\n}\n",
            "fn f(x: X) {\n    match x {\n        X::A => one(),\n        X::C => two(),\n        X::B => {\n            audit();\n        }\n    }\n}\n",
        ),
        (
            "settings.ini",
            "[admin]\nport = 8443\n\n[public]\nport = 80\n",
            "[admin]\nport = 8443\ntimeout = 30\n\n[public]\nport = 80\n",
            "[admin]\nport = 8443\nauth = required\n\n[public]\nport = 80\n",
            "[admin]\nauth = required\nport = 8443\ntimeout = 30\n\n[public]\nport = 80\n",
        ),
        (
            "config.toml",
            "[server.admin]\nport = 8443\n\n[server.public]\nport = 80\n",
            "[server.admin]\nport = 8443\ntimeout = 30\n\n[server.public]\nport = 80\n",
            "[server.admin]\nport = 8443\nrequire_auth = true\n\n[server.public]\nport = 80\n",
            "[server.admin]\nrequire_auth = true\nport = 8443\ntimeout = 30\n\n[server.public]\nport = 80\n",
        ),
    ];
    for (path, base, ours, theirs, res) in kept {
        let (t, job) = conflict(path, base, ours, theirs);
        assert!(finish_with(&t, &job, path, res).is_ok(), "{path}: {res:?}");
    }
    let js_base = "function f(x) {\n  if (a(x)) {\n    one(x);\n  } else {\n    two(x);\n  }\n  return done(x);\n}\n";
    let js_main = "function f(x) {\n  if (a(x)) {\n    one(x);\n  } else {\n    audit(x);\n    two(x);\n  }\n  return done(x);\n}\n";
    let js_feat = "function f(x) {\n  if (a(x)) {\n    one(x);\n  } else {\n    three(x);\n    two(x);\n  }\n  return done(x);\n}\n";
    refused_for(
        "app.js",
        (js_base, js_feat, js_main),
        "function f(x) {\n  if (a(x)) {\n    one(x);\n    audit(x);\n  } else {\n    three(x);\n    two(x);\n  }\n  return done(x);\n}\n",
        "audit(x);",
    );
    let (t, job) = conflict("app.js", js_base, js_feat, js_main);
    finish_with(
        &t,
        &job,
        "app.js",
        "function f(x) {\n  if (a(x)) {\n    one(x);\n  } else {\n    three(x);\n    audit(x);\n    two(x);\n  }\n  return done(x);\n}\n",
    )
    .unwrap();
    refused_for(
        "views.py",
        (
            "def f(x):\n    if a(x):\n        one(x)\n    else:\n        two(x)\n    return done(x)\n",
            "def f(x):\n    if a(x):\n        one(x)\n    else:\n        three(x)\n        two(x)\n    return done(x)\n",
            "def f(x):\n    if a(x):\n        one(x)\n    else:\n        audit(x)\n        two(x)\n    return done(x)\n",
        ),
        "def f(x):\n    if a(x):\n        one(x)\n        audit(x)\n    else:\n        three(x)\n        two(x)\n    return done(x)\n",
        "audit(x)",
    );
    refused_for(
        "settings.ini",
        (
            "  [admin]\n  port = 8443\n\n  [public]\n  port = 80\n",
            "  [admin]\n  port = 8443\n  timeout = 30\n\n  [public]\n  port = 80\n",
            "  [admin]\n  port = 8443\n  auth = required\n\n  [public]\n  port = 80\n",
        ),
        "  [admin]\n  port = 8443\n  timeout = 30\n\n  [public]\n  auth = required\n  port = 80\n",
        "auth = required",
    );
}

// Audit round 11, L15 regression 2: Cargo's `[[bin]]` headers all read the
// same; main's key moved into another bin is refused, kept in its own is not.
#[test]
fn r17_repeated_section_headers_are_told_apart() {
    let base = "[[bin]]\nname = \"a\"\ntest = true\n\n[[bin]]\nname = \"b\"\n";
    let theirs = "[[bin]]\nname = \"a\"\ntest = true\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n";
    let ours = "[[bin]]\nname = \"a\"\ntest = true\nbench = false\n\n[[bin]]\nname = \"b\"\n";
    let (t, job) = conflict("Cargo.toml", base, ours, theirs);
    finish_with(
        &t,
        &job,
        "Cargo.toml",
        "[[bin]]\nname = \"a\"\ntest = true\nbench = false\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
    )
    .unwrap();
    refused_for(
        "Cargo.toml",
        (base, ours, theirs),
        "[[bin]]\nname = \"a\"\ntest = true\nbench = false\n\n[[bin]]\nname = \"b\"\nrequired-features = [\"cli\"]\n",
        "required-features",
    );
    refused_for(
        "Cargo.toml",
        (
            "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n",
            "[[bin]]\nname = \"a\"\n[[bin]]\nname = \"c\"\n\n[[bin]]\nname = \"b\"\n",
            "[[bin]]\nname = \"a\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
        ),
        "[[bin]]\nname = \"a\"\n[[bin]]\nname = \"c\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
        "required-features",
    );
}

// Audit round 11, L21: a decorator or attribute goes with the declaration
// under it; moved onto another function, it is refused.
#[test]
fn r17_decorators_stay_on_their_declaration() {
    let pb = "def a(request):\n    return one(request)\n\n\ndef export(request):\n    return dump(request)\n";
    let pm = "def a(request):\n    return one(request)\n\n\n@login_required\ndef export(request):\n    return dump(request)\n";
    let pf = "def a(request):\n    return one(request)\n\n\n@cache(60)\ndef export(request):\n    return dump(request)\n";
    let (t, job) = conflict("views.py", pb, pf, pm);
    finish_with(
        &t,
        &job,
        "views.py",
        "def a(request):\n    return one(request)\n\n\n@cache(60)\n@login_required\ndef export(request):\n    return dump(request)\n",
    )
    .unwrap();
    refused_for(
        "views.py",
        (pb, pf, pm),
        "@login_required\ndef a(request):\n    return one(request)\n\n\n@cache(60)\ndef export(request):\n    return dump(request)\n",
        "@login_required",
    );
    let rs = |attr: &str| {
        format!(
            "pub fn a(ctx: &Ctx) -> R {{\n    one(ctx)\n}}\n\n{attr}pub fn export(ctx: &Ctx) -> R {{\n    dump(ctx)\n}}\n"
        )
    };
    refused_for(
        "a.rs",
        (&rs(""), &rs("#[inline]\n"), &rs("#[requires_admin]\n")),
        "#[requires_admin]\npub fn a(ctx: &Ctx) -> R {\n    one(ctx)\n}\n\n#[inline]\npub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n",
        "#[requires_admin]",
    );
    let ts = |attr: &str| {
        format!(
            "export class Api {{\n  a() {{\n    return one();\n  }}\n\n{attr}  export() {{\n    return dump();\n  }}\n}}\n"
        )
    };
    refused_for(
        "app.ts",
        (&ts(""), &ts("  @Cache(60)\n"), &ts("  @RequireAdmin()\n")),
        "export class Api {\n  @RequireAdmin()\n  a() {\n    return one();\n  }\n\n  @Cache(60)\n  export() {\n    return dump();\n  }\n}\n",
        "@RequireAdmin()",
    );
}

// Audit round 11, L20 residue and B12: a check that loses its `?` by added
// text is weakened; a word or string that merely holds `return`, `?` or
// `!` is not, nor is a macro's `!`.
#[test]
fn r17_weakened_by_tokens_outside_strings() {
    let base = "pub fn export(ctx: &Ctx) -> R {\n    dump(ctx)\n}\n";
    let ours = "pub fn export(ctx: &Ctx) -> R {\n    log(ctx);\n    dump(ctx)\n}\n";
    let theirs = "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    dump(ctx)\n}\n";
    let res = |l: &str| {
        format!("pub fn export(ctx: &Ctx) -> R {{\n    log(ctx);\n    {l}\n    dump(ctx)\n}}\n")
    };
    for l in [
        "check_auth(ctx).ok();",
        "let _ = check_auth(ctx);",
        "drop(check_auth(ctx));",
        "check_auth(ctx).is_ok();",
    ] {
        refused_for("a.rs", (base, ours, theirs), &res(l), "check_auth(ctx)?;");
    }
    let rs = "pub fn export(ctx: &Ctx) -> R {\n{X}\n    dump(ctx)\n}\n";
    let o = branch_merge(
        "a.rs",
        rs,
        "    check_auth(ctx)?;",
        &res("check_auth(ctx).ok();"),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let f = "pub fn f(tx: &Tx, msg: Msg) -> R {\n{X}\n    done()\n}\n";
    let m = |l: &str| {
        format!("pub fn f(tx: &Tx, msg: Msg) -> R {{\n    log(&msg);\n    {l}\n    done()\n}}\n")
    };
    for (added, merged) in [
        (
            "    let total_amount = compute_total_with_returns(&msg, tx)?;",
            "let total_amount = compute_total_with(&msg, tx)?;",
        ),
        (
            "    info!(\"export finished for tenant {} ok?\", msg.tenant);",
            "info!(\"export finished for tenant {} ok\", msg.tenant);",
        ),
        (
            "    let recipients = vec![msg.owner.clone(), msg.admin.clone()];",
            "let recipients = [msg.owner.clone(), msg.admin.clone()];",
        ),
        (
            "    let sent = try_send_with_timeout(&msg, tx)?;",
            "let sent = send_with_timeout(&msg, tx)?;",
        ),
    ] {
        let o = branch_merge("a.rs", f, added, &m(merged), &[]);
        assert!(!held_for_drops(&o), "{merged:?}: {o:#?}");
    }
}

// Audit round 11, L19 residue 2: a plain `<<WORD` closes only on `WORD` at
// the start of a line, so an indented `DEFAULT_ROLE` closes nothing.
#[test]
fn r17_a_plain_heredoc_closes_at_the_margin() {
    let tail = "\n\n  def default_role\n    DEFAULT_ROLE\n  end\nend\n";
    let o = branch_merge(
        "account.rb",
        &format!("class Account\n  def export(user)\n{{X}}\n    dump(user)\n  end{tail}"),
        "    authorize!(user)",
        &format!(
            "class Account\n  def export(user)\n    roles = []\n    roles <<DEFAULT_ROLE\n    if false\n      authorize!(user)\n    end\n    dump(user)\n  end{tail}"
        ),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 11, B13 and B14: main's check hoisted above the `if` feat
// wrapped around it is in place, but not out of an `if` main wrote itself;
// a YAML key anywhere in its own mapping is, in another mapping it is not.
#[test]
fn r17_hoisted_checks_and_yaml_mappings() {
    let base = "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    dump(a)\n}\n";
    let (t, job) = conflict(
        "a.rs",
        base,
        "pub fn export(ctx: &Ctx) -> R {\n    if ctx.ok() {\n        let a = load(ctx);\n        log(&a);\n        dump(a)\n    } else {\n        none()\n    }\n}\n",
        "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    check_auth(ctx)?;\n    dump(a)\n}\n",
    );
    finish_with(
        &t,
        &job,
        "a.rs",
        "pub fn export(ctx: &Ctx) -> R {\n    check_auth(ctx)?;\n    if ctx.ok() {\n        let a = load(ctx);\n        log(&a);\n        dump(a)\n    } else {\n        none()\n    }\n}\n",
    )
    .unwrap();
    // Main's own `if admin(ctx) {`: its line taken out of it runs for
    // everyone.
    refused_for(
        "a.rs",
        (
            "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    if admin(ctx) {\n        note(&a);\n    }\n    dump(a)\n}\n",
            "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    if admin(ctx) {\n        note(&a, true);\n    }\n    dump(a)\n}\n",
            "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    if admin(ctx) {\n        note(&a);\n        purge_cache(&a);\n    }\n    dump(a)\n}\n",
        ),
        "pub fn export(ctx: &Ctx) -> R {\n    let a = load(ctx);\n    purge_cache(&a);\n    if admin(ctx) {\n        note(&a, true);\n    }\n    dump(a)\n}\n",
        "purge_cache(&a);",
    );
    let yb = "admin:\n  port: 8443\npublic:\n  port: 80\n";
    let ym = "admin:\n  port: 8443\n  require_auth: true\npublic:\n  port: 80\n";
    let yf = "admin:\n  port: 8443\n  timeout: 30\npublic:\n  port: 80\n";
    let (t, job) = conflict("config.yml", yb, yf, ym);
    finish_with(
        &t,
        &job,
        "config.yml",
        "admin:\n  require_auth: true\n  port: 8443\n  timeout: 30\npublic:\n  port: 80\n",
    )
    .unwrap();
    refused_for(
        "config.yml",
        (yb, yf, ym),
        "admin:\n  port: 8443\n  timeout: 30\npublic:\n  require_auth: true\n  port: 80\n",
        "require_auth: true",
    );
}

// Audit round 12, L20 residue 2, L22 and B16: Ruby's `authorize!` made
// `authorize`, Swift's `try` made `try?`, and a condition turned round
// (`!=` for `==`, `if` for `unless`, `not` added) are no edits of main's
// line; Rust's `return x;` kept as the tail `x` and JS `!!x` made
// `Boolean(x)` are.
#[test]
fn r18_checks_turned_round_or_softened() {
    let cases: [(&str, &str, &str, &str); 9] = [
        (
            "app.rb",
            "def export(user)\n{X}\n  dump(user)\nend\n",
            "  authorize!(user)",
            "  authorize(user)",
        ),
        (
            "app.rb",
            "def export(record)\n{X}\n  dump(record)\nend\n",
            "  record.audit_log.save!",
            "  record.audit_log.save",
        ),
        (
            "lib/export.ex",
            "def export(user) do\n{X}\n  dump(user)\nend\n",
            "  Auth.authorize!(user)",
            "  Auth.authorize(user)",
        ),
        (
            "Api.swift",
            "func export(user: User) throws {\n{X}\n    try dump(user)\n}\n",
            "    try authorize(user)",
            "    try? authorize(user)",
        ),
        (
            "app.js",
            "export function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (user.role != ADMIN_ROLE) return deny(user);",
            "  if (user.role == ADMIN_ROLE) return deny(user);",
        ),
        (
            "app.js",
            "export function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (user.role !== ADMIN_ROLE) return deny(user);",
            "  if (user.role === ADMIN_ROLE) return deny(user);",
        ),
        (
            "app.js",
            "export function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (user.role == GUEST_ROLE) return deny(user);",
            "  if (user.role != GUEST_ROLE) return deny(user);",
        ),
        (
            "app.rb",
            "def export(user)\n{X}\n  dump(user)\nend\n",
            "  raise Forbidden unless user.admin?",
            "  raise Forbidden if user.admin?",
        ),
        (
            "views.py",
            "def export(request):\n{X}\n    return dump(request)\n",
            "    if request.user.is_banned: raise PermissionDenied()",
            "    if not request.user.is_banned: raise PermissionDenied()",
        ),
    ];
    for (path, tmpl, added, line) in cases {
        let merged = tmpl.replace("{X}", line);
        let o = branch_merge(path, tmpl, added, &merged, &[]);
        assert!(held_for_drops(&o), "{path} {line:?}: {o:#?}");
    }
    for (path, tmpl, added, line) in [
        (
            "a.rs",
            "pub fn f(x: &Ctx) -> R {\n    let v = load(x)?;\n{X}\n}\n",
            "    return Ok(audit_value(v));",
            "    Ok(audit_value(v))",
        ),
        (
            "app.js",
            "export function f(settings) {\n{X}\n  return run(settings);\n}\n",
            "  const enabled = !!settings.exportEnabled;",
            "  const enabled = Boolean(settings.exportEnabled);",
        ),
        (
            "app.js",
            "export function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (user.role != ADMIN_ROLE) return deny(user);",
            "  if (user.role != ADMIN_ROLE) return deny(user, \"admin only\");",
        ),
    ] {
        let merged = tmpl.replace("{X}", line);
        let o = branch_merge(path, tmpl, added, &merged, &[]);
        assert!(!held_for_drops(&o), "{path} {line:?}: {o:#?}");
    }
}

// Audit round 12, L21 residue: a decorator moved onto another function is
// refused when the other side edited the one it was on, and when its
// arguments run over lines.
#[test]
fn r18_decorators_over_edited_or_long_declarations() {
    let pb = "def a(request):\n    return one(request)\n\n\ndef export(request):\n    return dump(request)\n";
    let pm = "def a(request):\n    return one(request)\n\n\n@login_required\ndef export(request):\n    return dump(request)\n";
    let pf = "def a(request):\n    return one(request)\n\n\n@cache(60)\ndef export(request, fmt=\"csv\"):\n    return dump(request)\n";
    refused_for(
        "views.py",
        (pb, pf, pm),
        "@login_required\ndef a(request):\n    return one(request)\n\n\n@cache(60)\ndef export(request, fmt=\"csv\"):\n    return dump(request)\n",
        "@login_required",
    );
    let (t, job) = conflict("views.py", pb, pf, pm);
    finish_with(
        &t,
        &job,
        "views.py",
        "def a(request):\n    return one(request)\n\n\n@cache(60)\n@login_required\ndef export(request, fmt=\"csv\"):\n    return dump(request)\n",
    )
    .unwrap();
    let java = |attr: &str| {
        format!(
            "public class Api {{\n    public R a() {{\n        return one();\n    }}\n\n{attr}    public R export() {{\n        return dump();\n    }}\n}}\n"
        )
    };
    refused_for(
        "Api.java",
        (
            &java(""),
            &java("    @Transactional\n"),
            &java("    @PreAuthorize(\n        \"hasRole('ADMIN')\")\n"),
        ),
        "public class Api {\n    @PreAuthorize(\n        \"hasRole('ADMIN')\")\n    public R a() {\n        return one();\n    }\n\n    @Transactional\n    public R export() {\n        return dump();\n    }\n}\n",
        "@PreAuthorize(",
    );
}

// Audit round 12, L23 and B15: YAML list items and documents whose first
// lines read the same are told apart by their other lines; a Cargo bin
// the other side renamed is still its bin.
#[test]
fn r18_items_documents_and_renamed_tables() {
    let b = "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n  - package-ecosystem: npm\n    directory: /web\n";
    let m = "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n  - package-ecosystem: npm\n    directory: /web\n    open-pull-requests-limit: 0\n";
    let f = "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n  - package-ecosystem: npm\n    directory: /web\n    versioning-strategy: increase\n";
    refused_for(
        ".github/dependabot.yml",
        (b, f, m),
        "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    open-pull-requests-limit: 0\n  - package-ecosystem: npm\n    directory: /web\n    versioning-strategy: increase\n",
        "open-pull-requests-limit: 0",
    );
    let (t, job) = conflict(".github/dependabot.yml", b, f, m);
    finish_with(
        &t,
        &job,
        ".github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n  - package-ecosystem: npm\n    open-pull-requests-limit: 0\n    directory: /web\n    versioning-strategy: increase\n",
    )
    .unwrap();
    refused_for(
        "k8s.yml",
        (
            "kind: Service\nmetadata:\n  name: api\n---\nkind: Deployment\nmetadata:\n  name: api\n",
            "kind: Service\nmetadata:\n  name: api\n---\nkind: Deployment\nmetadata:\n  name: api\n  labels: {app: api}\n",
            "kind: Service\nmetadata:\n  name: api\n---\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n",
        ),
        "kind: Service\nmetadata:\n  name: api\n  namespace: prod\n---\nkind: Deployment\nmetadata:\n  name: api\n  labels: {app: api}\n",
        "namespace: prod",
    );
    let (t, job) = conflict(
        "Cargo.toml",
        "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n",
        "[[bin]]\nname = \"a-cli\"\nbench = false\n\n[[bin]]\nname = \"b\"\n",
        "[[bin]]\nname = \"a\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
    );
    finish_with(
        &t,
        &job,
        "Cargo.toml",
        "[[bin]]\nname = \"a-cli\"\nbench = false\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
    )
    .unwrap();
}

// Audit round 13, L24, L22 residue and B17: JavaScript has no tail value, so
// a dropped `return` there is a weakening; an inversion that adds text is
// refused by finish too; SQL's `<>` counts as `!=`. `==` made `===`, a
// shell redirect made `>>`, HTML text with `>` reworded and `<>` made `!=`
// are edits.
#[test]
fn r19_tails_inversions_and_same_meaning_operators() {
    let js =
        "export function f(user, x) {\n  if (!allowed(user)) {\n{X}\n  }\n  return run(user);\n}\n";
    let o = branch_merge(
        "app.js",
        js,
        "    return denyWithAuditLog(user, \"export\");",
        &js.replace("{X}", "    denyWithAuditLog(user, \"export\")"),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let jp = "export function f(user, x) {\n{X}\n  return run(user);\n}\n";
    for (path, tmpl, main, res) in [
        (
            "app.js",
            jp,
            "  if (isAdmin(user)) return allowExport(user, x);",
            "  if (!isAdmin(user)) return allowExport(user, x);",
        ),
        (
            "views.py",
            "def f(user, x):\n{X}\n    return run(user)\n",
            "    if user.is_banned: raise PermissionDenied()",
            "    if not user.is_banned: raise PermissionDenied()",
        ),
        (
            "app.rb",
            "def f(user, x)\n{X}\n  run(user)\nend\n",
            "    raise Forbidden if user.banned?",
            "    raise Forbidden unless user.banned?",
        ),
    ] {
        let base = tmpl.replace("{X}\n", "");
        let ours = tmpl.replace("{X}", "    log_request(x)");
        let theirs = tmpl.replace("{X}", main);
        let resolved = tmpl.replace("{X}", &format!("    log_request(x)\n{res}"));
        refused_for(path, (&base, &ours, &theirs), &resolved, main.trim());
    }
    let sql = "SELECT id\n{X}\nFROM users;\n";
    let o = branch_merge(
        "query.sql",
        sql,
        "    , CASE WHEN role <> 'admin' THEN 'user' END AS kind",
        &sql.replace(
            "{X}",
            "    , CASE WHEN role = 'admin' THEN 'user' END AS kind",
        ),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    for (path, tmpl, main, merged) in [
        (
            "app.js",
            jp,
            "  if (user.role == null) return deny(user);",
            "  if (user.role === null) return deny(user);",
        ),
        (
            "app.js",
            jp,
            "  if (user.role != ADMIN_ROLE) return deny(user);",
            "  if (user.role !== ADMIN_ROLE) return deny(user);",
        ),
        (
            "deploy.sh",
            "deploy() {\n{X}\n  run\n}\n",
            "    ./verify-signature.sh \"$artifact\" > verify.log",
            "    ./verify-signature.sh \"$artifact\" >> verify.log",
        ),
        (
            "page.html",
            "<div class=\"pricing\">\n{X}\n</div>\n",
            "    <p>Orders > 10 items ship free</p>",
            "    <p>Orders over 10 items ship free</p>",
        ),
        (
            "query.sql",
            sql,
            "    , CASE WHEN role <> 'admin' THEN 'user' END AS kind",
            "    , CASE WHEN role != 'admin' THEN 'user' END AS kind",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 13, L21 residue 2, L23 residue, L15 regression 3 and B15
// residue: a decorator moved onto a new function; a YAML key put in a
// reordered document or another of two identical steps; a Cargo bin
// renamed with a new bin above it.
#[test]
fn r19_new_functions_reordered_documents_and_shifted_tables() {
    let pb = "def a(request):\n    return one(request)\n\n\ndef export(request):\n    return dump(request)\n";
    let pm = "def a(request):\n    return one(request)\n\n\n@login_required\ndef export(request):\n    return dump(request)\n";
    let pf = "def a(request):\n    return one(request)\n\n\n@cache(60)\ndef export(request, fmt=\"csv\"):\n    return dump(request)\n";
    refused_for(
        "views.py",
        (pb, pf, pm),
        "def a(request):\n    return one(request)\n\n\n@login_required\ndef helper(request):\n    return prep(request)\n\n\n@cache(60)\ndef export(request, fmt=\"csv\"):\n    return dump(request)\n",
        "@login_required",
    );
    let kd =
        "kind: Service\nmetadata:\n  name: api\n---\nkind: Deployment\nmetadata:\n  name: api\n";
    let km = "kind: Service\nmetadata:\n  name: api\n---\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n";
    let kf = "kind: Deployment\nmetadata:\n  name: api\n  labels: {app: api}\n---\nkind: Service\nmetadata:\n  name: api\n";
    refused_for(
        "k8s.yml",
        (kd, kf, km),
        "kind: Deployment\nmetadata:\n  name: api\n  labels: {app: api}\n---\nkind: Service\nmetadata:\n  name: api\n  namespace: prod\n",
        "namespace: prod",
    );
    let (t, job) = conflict("k8s.yml", kd, kf, km);
    finish_with(
        &t,
        &job,
        "k8s.yml",
        "kind: Deployment\nmetadata:\n  name: api\n  namespace: prod\n  labels: {app: api}\n---\nkind: Service\nmetadata:\n  name: api\n",
    )
    .unwrap();
    let steps = "jobs:\n  build:\n    steps:\n      - name: test\n        run: make test\n      - name: test\n        run: make test\n";
    refused_for(
        ".github/workflows/ci.yml",
        (
            steps,
            &format!("{steps}        shell: bash\n"),
            &format!("{steps}        timeout-minutes: 5\n"),
        ),
        "jobs:\n  build:\n    steps:\n      - name: test\n        run: make test\n        timeout-minutes: 5\n      - name: test\n        run: make test\n        shell: bash\n",
        "timeout-minutes: 5",
    );
    let b = "[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n";
    let m = "[[bin]]\nname = \"a\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n";
    let f = "[[bin]]\nname = \"z\"\n\n[[bin]]\nname = \"a-cli\"\nbench = false\n\n[[bin]]\nname = \"b\"\n";
    refused_for(
        "Cargo.toml",
        (b, f, m),
        "[[bin]]\nname = \"z\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"a-cli\"\nbench = false\n\n[[bin]]\nname = \"b\"\n",
        "required-features",
    );
    let (t, job) = conflict("Cargo.toml", b, f, m);
    finish_with(
        &t,
        &job,
        "Cargo.toml",
        "[[bin]]\nname = \"z\"\n\n[[bin]]\nname = \"a-cli\"\nbench = false\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n",
    )
    .unwrap();
}

/// `feat/c`'s own commit writes `own`; main writes `main`; `feat/c` merges
/// main writing `merged`; the train's outcome.
fn own_then_merge(path: &str, base: &str, own: &str, main: &str, merged: &str) -> Outcome {
    let mut t = seeded();
    t.write(path, base);
    t.commit("base");
    t.branch("feat/c");
    t.write(path, own);
    t.commit("branch work");
    t.checkout("main");
    t.write(path, main);
    t.commit("main work");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(path, merged);
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

// Audit round 14, L22 residue 2: a shell test turned round (`(( > ))`,
// `[[ > ]]`, `-gt`, `-z`, `test … -ne`) is no edit; a redirect, a flag
// outside a test (`ls -lt`, `echo -ne`) or a threshold value is.
#[test]
fn r20_shell_tests_turned_round() {
    let sh = "deploy() {\n{X}\n  run\n}\n";
    for (main, merged) in [
        (
            "    (( failures > 0 )) && exit 1",
            "    (( failures < 0 )) && exit 1",
        ),
        (
            "    [[ \"$version\" > \"$minimum\" ]] || exit 1",
            "    [[ \"$version\" < \"$minimum\" ]] || exit 1",
        ),
        (
            "    [ \"$failures\" -gt 0 ] && exit 1",
            "    [ \"$failures\" -lt 0 ] && exit 1",
        ),
        (
            "    [ -z \"$signature\" ] && exit 1",
            "    [ -n \"$signature\" ] && exit 1",
        ),
        (
            "    test \"$failures\" -ne 0 && exit 1",
            "    test \"$failures\" -eq 0 && exit 1",
        ),
    ] {
        let o = branch_merge("deploy.sh", sh, main, &sh.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{merged:?}: {o:#?}");
    }
    let mk = "release:\n{X}\n\t./publish.sh\n";
    for (main, merged) in [
        ("\t@test -n \"$(SIGNATURE)\"", "\t@test -z \"$(SIGNATURE)\""),
        ("\t@[ -s dist/SHA256SUMS ]", "\t@[ ! -s dist/SHA256SUMS ]"),
    ] {
        let o = branch_merge("Makefile", mk, main, &mk.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{merged:?}: {o:#?}");
    }
    for (main, merged) in [
        (
            "    ls -lt \"$release_dir\" > listing.txt",
            "    ls -lt \"$release_dir\" >> listing.txt",
        ),
        (
            "    [ \"$failures\" -gt 0 ] && exit 1",
            "    [ \"$failures\" -gt 2 ] && exit 1",
        ),
        (
            "    (( failures > 0 )) && exit 1",
            "    (( failures > 2 )) && exit 1",
        ),
    ] {
        let o = branch_merge("deploy.sh", sh, main, &sh.replace("{X}", merged), &[]);
        assert!(!held_for_drops(&o), "{merged:?}: {o:#?}");
    }
}

// Audit round 14, L15 regression 4 and B15 residue 2: the other side
// renamed the bin and put others next to it. Its renamed version (`name =
// "a-cli"`), not the distance to other tables, says which bin is main's.
#[test]
fn r20_a_renamed_table_among_new_ones() {
    let b = "[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n";
    let m = "[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n";
    let bins = |names: &[&str], into: &str| {
        let mut out = String::from("[package]\nname = \"x\"\n");
        for n in names {
            out.push_str("\n[[bin]]\nname = \"");
            out.push_str(n);
            out.push_str("\"\n");
            if *n == "a-cli" {
                out.push_str("bench = false\n");
            }
            if *n == into {
                out.push_str("required-features = [\"cli\"]\n");
            }
        }
        out
    };
    for names in [&["a-cli", "c", "b"][..], &["z", "a-cli", "y", "b"][..]] {
        let f = bins(names, "");
        for into in names.iter().filter(|n| !["a-cli", "b"].contains(n)) {
            refused_for(
                "Cargo.toml",
                (b, &f, m),
                &bins(names, into),
                "required-features",
            );
        }
        let (t, job) = conflict("Cargo.toml", b, &f, m);
        finish_with(&t, &job, "Cargo.toml", &bins(names, "a-cli")).unwrap();
    }
}

// Audit round 14, B18: a line one side turned round (`not`, `!`,
// `unless`) and the other gave a new argument, joined: kept. Turned round
// by neither side: lost.
#[test]
fn r20_an_inversion_the_other_side_wrote() {
    for (path, tmpl, base, feat, main, joined, neither) in [
        (
            "views.py",
            "def f(user):\n{X}\n    return run(user)\n",
            "    if user.is_active: notify(user)",
            "    if not user.is_active: notify(user)",
            "    if user.is_active: notify(user, channel=\"email\")",
            "    if not user.is_active: notify(user, channel=\"email\")",
            "    if not user.is_active: notify(user, channel=\"email\", retry=True)",
        ),
        (
            "app.js",
            "function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (user.isActive) notify(user);",
            "  if (!user.isActive) notify(user);",
            "  if (user.isActive) notify(user, { channel: \"email\" });",
            "  if (!user.isActive) notify(user, { channel: \"email\" });",
            "  if (!user.isActive) notify(user, { channel: \"email\", retry: true });",
        ),
        (
            "app.rb",
            "def f(user)\n{X}\n  run(user)\nend\n",
            "  notify(user) if user.active?",
            "  notify(user) unless user.active?",
            "  notify(user, channel: :email) if user.active?",
            "  notify(user, channel: :email) unless user.active?",
            "  notify(user, channel: :email, retry: true) unless user.active?",
        ),
    ] {
        let at = |l: &str| tmpl.replace("{X}", l);
        let (t, job) = conflict(path, &at(base), &at(feat), &at(main));
        finish_with(&t, &job, path, &at(joined)).unwrap();
        // Feat's own edit is another argument: the `not` is no one's.
        let other = neither
            .replace('!', "")
            .replace("not ", "")
            .replace("unless", "if");
        refused_for(
            path,
            (&at(base), &at(&other), &at(main)),
            &at(neither),
            main.trim(),
        );
        let o = own_then_merge(path, &at(base), &at(feat), &at(main), &at(joined));
        assert!(!held_for_drops(&o), "{path}: {o:#?}");
        let o = own_then_merge(path, &at(base), &at(&other), &at(main), &at(neither));
        assert!(held_for_drops(&o), "{path}: {o:#?}");
    }
}

/// `feat/c`'s own commits write each of `owns` in turn; main writes
/// `main`; `feat/c` merges main writing `merged`; the train's outcome.
fn commits_then_merge(path: &str, base: &str, owns: &[&str], main: &str, merged: &str) -> Outcome {
    let mut t = seeded();
    t.write(path, base);
    t.commit("base");
    t.branch("feat/c");
    for own in owns {
        t.write(path, own);
        t.commit("branch work");
    }
    t.checkout("main");
    t.write(path, main);
    t.commit("main work");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(path, merged);
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

// Audit round 15, L25, L22 residue 3 and B19: `>` made `<` in templates,
// Groovy, Rego and Actions expressions; shell tests in `$( )` and
// backticks; `&&` made `||`. A redirect after `cargo test` is no test,
// and `>` in markup text is text.
#[test]
fn r21_comparisons_in_templates_and_commands() {
    for (path, tmpl, main, merged) in [
        (
            "Login.vue",
            "<template>\n  <div>{{ msg }}</div>\n</template>\n<script>\nexport function f(user) {\n{X}\n  return run(user);\n}\n</script>\n",
            "  if (attempts > MAX_ATTEMPTS) lockAccount(user);",
            "  if (attempts < MAX_ATTEMPTS) lockAccount(user);",
        ),
        (
            "report.j2",
            "<div>\n{X}\n</div>\n",
            "{% if failures > 0 %}<p>Build failed</p>{% endif %}",
            "{% if failures < 0 %}<p>Build failed</p>{% endif %}",
        ),
        (
            "app/views/report.html.erb",
            "<div>\n{X}\n</div>\n",
            "<% if failures > 0 %><p>Build failed</p><% end %>",
            "<% if failures < 0 %><p>Build failed</p><% end %>",
        ),
        (
            "Views/Report.cshtml",
            "<div>\n{X}\n</div>\n",
            "@if (Model.Failures > 0) { <p>Build failed</p> }",
            "@if (Model.Failures < 0) { <p>Build failed</p> }",
        ),
        (
            "Jenkinsfile",
            "node {\n{X}\n  sh \"./build.sh\"\n}\n",
            "  if (failures > 0) { error(\"tests failed\") }",
            "  if (failures < 0) { error(\"tests failed\") }",
        ),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  scan:\n    steps:\n      - name: fail on criticals\n{X}\n        run: exit 1\n",
            "        if: ${{ steps.scan.outputs.critical > 0 }}",
            "        if: ${{ steps.scan.outputs.critical < 0 }}",
        ),
        (
            "policy.rego",
            "package ci\n\ndeny[msg] {\n{X}\n  msg := \"blocked\"\n}\n",
            "  count(input.violations) > 0",
            "  count(input.violations) < 0",
        ),
        (
            "deploy.sh",
            "deploy() {\n{X}\n  run\n}\n",
            "  ok=$(test \"$failures\" -gt 0 && echo yes)",
            "  ok=$(test \"$failures\" -lt 0 && echo yes)",
        ),
        (
            "deploy.sh",
            "deploy() {\n{X}\n  run\n}\n",
            "  ok=`[ \"$failures\" -gt 0 ] && echo yes`",
            "  ok=`[ \"$failures\" -lt 0 ] && echo yes`",
        ),
        (
            "deploy.sh",
            "deploy() {\n{X}\n  run\n}\n",
            "  [ -f \"$sig\" -a -r \"$sig\" ] || exit 1",
            "  [ -f \"$sig\" -o -r \"$sig\" ] || exit 1",
        ),
        (
            "app.js",
            "function f(user) {\n{X}\n  return run(user);\n}\n",
            "  if (isAdmin(user) && isActive(user)) allowExport(user);",
            "  if (isAdmin(user) || isActive(user)) allowExport(user);",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    for (path, tmpl, main, merged) in [
        (
            "deploy.sh",
            "deploy() {\n{X}\n  run\n}\n",
            "  cargo test > test.log",
            "  cargo test >> test.log",
        ),
        (
            "Dockerfile",
            "FROM rust\n{X}\nCMD [\"app\"]\n",
            "RUN cargo test > /tmp/test.log",
            "RUN cargo test >> /tmp/test.log",
        ),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n{X}\n      - run: echo done\n",
            "      - run: go test ./... > test.log",
            "      - run: go test ./... >> test.log",
        ),
        (
            "page.html",
            "<div class=\"pricing\">\n{X}\n</div>\n",
            "    <p>Orders > 10 items ship free</p>",
            "    <p>Orders over 10 items ship free</p>",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 15, L26: a check turned round is excused only by the other
// side's version of the same base line: not by an unrelated line of its,
// nor its edit of the line above, nor a turn a later commit of its undid,
// nor a turned line it wrote in another function.
#[test]
fn r21_an_inversion_excused_only_by_the_same_line() {
    let py = |l: &str| format!("def f(user):\n    load(user)\n{l}\n    return done(user)\n");
    let b = py("    if user.is_active: notify(user)");
    let m = py("    if user.is_active: notify(user, channel=\"email\")");
    refused_for(
        "views.py",
        (
            &b,
            &py("    if not user: notify(user)\n    if user.is_active: notify(user)"),
            &m,
        ),
        &py(
            "    if not user: notify(user)\n    if not user.is_active: notify(user, channel=\"email\")",
        ),
        "channel",
    );
    let two = |a: &str, c: &str| py(&format!("    {a}\n    {c}"));
    refused_for(
        "views.py",
        (
            &two("if user.is_active: notify(user)", "notify(admin)"),
            &two("if not user.is_active: notify(user)", "notify(admin)"),
            &two(
                "if user.is_active: notify(user)",
                "notify(admin, channel=\"email\")",
            ),
        ),
        &two(
            "if not user.is_active: notify(user)",
            "if not user.is_active: notify(admin, channel=\"email\")",
        ),
        "channel",
    );
    let o = commits_then_merge(
        "views.py",
        &b,
        &[
            &py("    if not user.is_active: notify(user)"),
            &py("    if user.is_active: notify(user, retries=3)"),
        ],
        &m,
        &py("    if not user.is_active: notify(user, channel=\"email\", retries=3)"),
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let o = commits_then_merge(
        "views.py",
        &b,
        &[
            &py("    if not user.is_active: notify(user)"),
            &py("    if not user.is_active: notify(user, retries=3)"),
        ],
        &m,
        &py("    if not user.is_active: notify(user, channel=\"email\", retries=3)"),
    );
    assert!(!held_for_drops(&o), "{o:#?}");
    let fg = |f: &str, g: &str| {
        format!(
            "def f(user):\n    load(user)\n{f}    return done(user)\n\n\ndef g(user):\n    load(user)\n{g}    return done(user)\n"
        )
    };
    let o = commits_then_merge(
        "views.py",
        &fg("", ""),
        &[&fg(
            "    log_request(user)\n",
            "    if not user.is_active: notify(user)\n",
        )],
        &fg(
            "    if user.is_active: notify(user, channel=\"email\")\n",
            "",
        ),
        &fg(
            "    log_request(user)\n    if not user.is_active: notify(user, channel=\"email\")\n",
            "    if not user.is_active: notify(user)\n",
        ),
    );
    assert!(held_for_drops(&o), "{o:#?}");
}

// Audit round 15, L15 regression 4 residue: a renamed table or step whose
// new name shares no word with the old, or ties with another new one, is
// not told apart from one put next to it: a key moved into either is
// refused. A YAML step renamed is paired as a table is.
#[test]
fn r21_renames_that_cannot_be_told_apart() {
    let b = "[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n";
    let m = "[package]\nname = \"x\"\n\n[[bin]]\nname = \"a\"\nrequired-features = [\"cli\"]\n\n[[bin]]\nname = \"b\"\n";
    let bins = |names: &[&str], into: &str| {
        let mut out = String::from("[package]\nname = \"x\"\n");
        for n in names {
            out.push_str("\n[[bin]]\nname = \"");
            out.push_str(n);
            out.push_str("\"\n");
            if *n == into {
                out.push_str("required-features = [\"cli\"]\n");
            }
        }
        out
    };
    for (names, into) in [
        (&["frontend", "c", "b"][..], "c"),
        (&["a-cli", "a-srv", "b"][..], "a-srv"),
    ] {
        refused_for(
            "Cargo.toml",
            (b, &bins(names, ""), m),
            &bins(names, into),
            "required-features",
        );
    }
    let yb = "steps:\n  - name: build\n    shell: bash\n  - name: test\n    shell: bash\n";
    let ym = "steps:\n  - name: build\n    timeout-minutes: 5\n    shell: bash\n  - name: test\n    shell: bash\n";
    let yf = "steps:\n  - name: build-all\n    shell: bash -e\n  - name: lint\n    shell: bash\n  - name: test\n    shell: bash\n";
    refused_for(
        "ci.yml",
        (yb, yf, ym),
        "steps:\n  - name: build-all\n    shell: bash -e\n  - name: lint\n    timeout-minutes: 5\n    shell: bash\n  - name: test\n    shell: bash\n",
        "timeout-minutes",
    );
    let (t, job) = conflict("ci.yml", yb, yf, ym);
    finish_with(
        &t,
        &job,
        "ci.yml",
        "steps:\n  - name: build-all\n    timeout-minutes: 5\n    shell: bash -e\n  - name: lint\n    shell: bash\n  - name: test\n    shell: bash\n",
    )
    .unwrap();
}

// Audit round 16 sweep: a Makefile `@test $(FAILS) -gt 0` turned round is
// held (the `$( )` inside it does not end the test); a YAML key kept under
// a parent renamed with no word in common (`admin:` made
// `administrator:`, the only line written there) is kept.
#[test]
fn r21_subcommands_in_tests_and_a_lone_rename() {
    let mk = "check:\n{X}\n\t./publish.sh\n";
    let o = branch_merge(
        "Makefile",
        mk,
        "\t@test $(FAILS) -gt 0 && exit 1 || true",
        &mk.replace("{X}", "\t@test $(FAILS) -lt 0 && exit 1 || true"),
        &[],
    );
    assert!(held_for_drops(&o), "{o:#?}");
    let yb = "admin:\n  port: 8443\npublic:\n  port: 80\n";
    let ym = "admin:\n  port: 8443\n  require_auth: true\npublic:\n  port: 80\n";
    let yf = "administrator:\n  port: 8443\n  timeout: 30\npublic:\n  port: 80\n";
    let (t, job) = conflict("config.yml", yb, yf, ym);
    finish_with(
        &t,
        &job,
        "config.yml",
        "administrator:\n  port: 8443\n  timeout: 30\n  require_auth: true\npublic:\n  port: 80\n",
    )
    .unwrap();
    refused_for(
        "config.yml",
        (yb, yf, ym),
        "administrator:\n  port: 8443\n  timeout: 30\npublic:\n  port: 80\n  require_auth: true\n",
        "require_auth",
    );
}

// Audit round 16, L25 and L22 residues, L27 and B21: `>` made `<` after
// a TypeScript generic, in an Actions expression against a string, in
// Ansible's `when:` against a bracket, in Vue and Angular attribute
// bindings; shell tests after a `case` pattern, an assignment, `command`,
// and on a continued line; an extensionless script's test. A redirect in
// an extensionless script or a justfile is no test, and `>` in Markdown
// or HTML prose is text.
#[test]
fn r22_comparisons_in_bindings_expressions_and_commands() {
    let sh = "deploy() {\n{X}\n  run\n}\n";
    for (path, tmpl, main, merged) in [
        (
            "Panel.vue",
            "<script setup lang=\"ts\">\n{X}\nconst title = computed(() => \"Items\")\n</script>\n",
            "const visible = computed<boolean>(() => items.value.length > limit)",
            "const visible = computed<boolean>(() => items.value.length < limit)",
        ),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  release:\n    steps:\n      - name: publish\n{X}\n        run: ./publish.sh\n",
            "        if: ${{ steps.v.outputs.version > '1.2' }}",
            "        if: ${{ steps.v.outputs.version < '1.2' }}",
        ),
        (
            "site.yml",
            "- name: tune\n  sysctl:\n    name: vm.swappiness\n{X}\n  become: true\n",
            "  when: ansible_memtotal_mb > (min_mem | int)",
            "  when: ansible_memtotal_mb < (min_mem | int)",
        ),
        (
            "List.vue",
            "<template>\n  <ul>\n{X}\n  </ul>\n</template>\n",
            "    <li v-if=\"items.length > max\">More</li>",
            "    <li v-if=\"items.length < max\">More</li>",
        ),
        (
            "list.component.html",
            "<ul>\n{X}\n</ul>\n",
            "  <li *ngIf=\"items.length > 0\">More</li>",
            "  <li *ngIf=\"items.length < 0\">More</li>",
        ),
        (
            "deploy.sh",
            sh,
            "    release) [ -z \"$TOKEN\" ] && exit 1 ;;",
            "    release) [ -n \"$TOKEN\" ] && exit 1 ;;",
        ),
        (
            "deploy.sh",
            sh,
            "    LC_ALL=C test \"$n\" -gt 0 || exit 1",
            "    LC_ALL=C test \"$n\" -lt 0 || exit 1",
        ),
        (
            "deploy.sh",
            sh,
            "    command test \"$n\" -gt 0 || exit 1",
            "    command test \"$n\" -lt 0 || exit 1",
        ),
        (
            "deploy.sh",
            sh,
            "    if [ \"$a\" -gt 0 -a \\\n         \"$b\" -gt 0 ]; then exit 1; fi",
            "    if [ \"$a\" -gt 0 -a \\\n         \"$b\" -lt 0 ]; then exit 1; fi",
        ),
        (
            "bin/deploy",
            "#!/bin/sh\n{X}\n./publish.sh\n",
            "[ \"$failures\" -gt 0 ] && exit 1",
            "[ \"$failures\" -lt 0 ] && exit 1",
        ),
        (
            "Makefile",
            "deploy:\n{X}\n\t./run.sh\n",
            "\t+[ \"$(N)\" -gt 0 ] || exit 1",
            "\t+[ \"$(N)\" -lt 0 ] || exit 1",
        ),
        (
            "page.html",
            "<script>\nfunction more(items) {\n  return (\n{X}\n    ready(items));\n}\n</script>\n",
            "    items.length > max &&",
            "    items.length < max &&",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 16, B21: a redirect in an extensionless script or a
// justfile, and `>` in Markdown or HTML prose, are no tests.
#[test]
fn r22_redirects_and_prose_are_no_tests() {
    for (path, tmpl, main, merged) in [
        (
            "bin/deploy",
            "#!/bin/sh\n{X}\n./publish.sh\n",
            "./build.sh > build.log",
            "./build.sh >> build.log",
        ),
        (
            "justfile",
            "build:\n{X}\n\techo done\n",
            "\t./build.sh > build.log",
            "\t./build.sh >> build.log",
        ),
        (
            "README.md",
            "# Setup\n{X}\n\nDone.\n",
            "Open Settings > Secrets > Actions and add NPM_TOKEN.",
            "Open Settings → Secrets → Actions and add NPM_TOKEN.",
        ),
        (
            "page.html",
            "<p>\n{X}\n</p>\n",
            "  Orders > 10 ship free.",
            "  Orders over 10 ship free.",
        ),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n{X}\n      - run: echo done\n",
            "      - run: go test ./... > \"$LOG\"",
            "      - run: go test ./... >> \"$LOG\"",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 16, L26 residue: the train's excuse for a turned line comes
// only from the merge that wrote it. A turn the branch made before an
// earlier merge, and undid after it, excuses nothing.
#[test]
fn r22_an_excuse_only_from_the_merge_that_wrote_the_line() {
    let py = |l: &str| format!("def f(user):\n    load(user)\n{l}\n    return done(user)\n");
    for (feat2, merged, held) in [
        (
            "    if not user.is_active: notify(user, retries=3)",
            "    if not user.is_active: notify(user, channel=\"email\", retries=3)",
            false,
        ),
        (
            "    if user.is_active: notify(user, retries=3)",
            "    if not user.is_active: notify(user, channel=\"email\", retries=3)",
            true,
        ),
    ] {
        let mut t = seeded();
        t.write("views.py", &py("    if user.is_active: notify(user)"));
        t.write("other.py", "x = 1\n");
        t.commit("base");
        t.branch("feat/c");
        t.write("views.py", &py("    if not user.is_active: notify(user)"));
        t.commit("feat 1: invert");
        t.checkout("main");
        t.write("other.py", "x = 2\n");
        t.commit("main 1");
        t.checkout("feat/c");
        t.git(&["merge", "-q", "--no-ff", "-m", "merge main (1)", "main"]);
        t.write("views.py", &py(feat2));
        t.commit("feat 2");
        t.checkout("main");
        t.write(
            "views.py",
            &py("    if user.is_active: notify(user, channel=\"email\")"),
        );
        t.commit("main 2");
        t.checkout("feat/c");
        t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
        t.write("views.py", &py(merged));
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "--no-edit"]);
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
        let o = outcome(&r, "feat/c").clone();
        assert_eq!(held_for_drops(&o), held, "{feat2:?}: {o:#?}");
    }
}

// Audit round 16, B20 and L28: the excuse compares which way `and` and
// `or` swapped, not how many there are; a section deleted, with another
// written in its place, takes no line of the deleted one.
#[test]
fn r22_joins_with_and_or_and_a_section_written_in_place() {
    let py = |l: &str| format!("def f(user):\n    load(user)\n{l}\n    return done(user)\n");
    for (base, main, feat, joined) in [
        (
            "    if user.is_active: notify(user)",
            "    if user.is_active: notify(user, urgent=user.vip and late)",
            "    if not user.is_active: notify(user)",
            "    if not user.is_active: notify(user, urgent=user.vip and late)",
        ),
        (
            "    if user.is_active and user.verified: notify(user)",
            "    if user.is_active and user.verified and user.email: notify(user)",
            "    if user.is_active or user.verified: notify(user)",
            "    if (user.is_active or user.verified) and user.email: notify(user)",
        ),
    ] {
        let (t, job) = conflict("views.py", &py(base), &py(feat), &py(main));
        finish_with(&t, &job, "views.py", &py(joined)).unwrap();
        let o = own_then_merge("views.py", &py(base), &py(feat), &py(main), &py(joined));
        assert!(!held_for_drops(&o), "{joined:?}: {o:#?}");
    }
    let yb = "admin:\n  enabled: true\n  users: [root]\nweb:\n  enabled: true\n  port: 80\n";
    let ym = "admin:\n  enabled: true\n  users: [root]\n  timeout: 30\nweb:\n  enabled: true\n  port: 80\n";
    let yf = "logging:\n  enabled: true\nweb:\n  enabled: true\n  port: 80\n";
    refused_for(
        "config.yml",
        (yb, yf, ym),
        "logging:\n  enabled: true\n  timeout: 30\nweb:\n  enabled: true\n  port: 80\n",
        "timeout: 30",
    );
}

// Audit round 17, L29, L27 residue, B22 and B21 residue: in markup, the
// code of a `<script>` element (Vue, Svelte, inline) compares however it
// is written, and so does an event handler's or a Knockout binding's;
// text never does (with a bracket or `;`, in Astro, Go templates, HEEx,
// JSP, or quoted in a Vue binding).
#[test]
fn r23_script_code_and_text_in_markup() {
    for (path, tmpl, main, merged) in [
        (
            "page.html",
            "<div id=\"app\"></div>\n<script>\n  const items = load()\n  const show =\n{X}\n  render(show)\n</script>\n",
            "    items.length > max",
            "    items.length < max",
        ),
        (
            "Flags.vue",
            "<template><p>x</p></template>\n<script setup>\nconst flags = {\n{X}\n}\n</script>\n",
            "  big: size > 10,",
            "  big: size < 10,",
        ),
        (
            "Flags.svelte",
            "<script>\n  export let size\n  $: flags = {\n{X}\n  }\n</script>\n<p>x</p>\n",
            "    big: size > 10,",
            "    big: size < 10,",
        ),
        (
            "page.html",
            "<div>\n{X}\n</div>\n",
            "  <button onclick=\"return count > max\">More</button>",
            "  <button onclick=\"return count < max\">More</button>",
        ),
        (
            "page.html",
            "<ul>\n{X}\n</ul>\n",
            "  <li data-bind=\"visible: count > 0\">More</li>",
            "  <li data-bind=\"visible: count < 0\">More</li>",
        ),
        (
            "src/Card.astro",
            "---\nconst items = load()\n---\n<div>\n{X}\n</div>\n",
            "  {items.length > max && <p>More</p>}",
            "  {items.length < max && <p>More</p>}",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    let text = (
        "  <p>Orders > 10 ship free.</p>",
        "  <p>Orders over 10 ship free.</p>",
    );
    for (path, tmpl, main, merged) in [
        (
            "src/Card.astro",
            "---\nconst items = load()\n---\n<div>\n{X}\n</div>\n",
            text.0,
            text.1,
        ),
        (
            "web/page.gohtml",
            "{{ define \"page\" }}\n<div>\n{X}\n</div>\n{{ end }}\n",
            text.0,
            text.1,
        ),
        (
            "lib/web/show.html.heex",
            "<div>\n{X}\n</div>\n",
            text.0,
            text.1,
        ),
        (
            "web/index.jsp",
            "<%@ page contentType=\"text/html\" %>\n<div>\n{X}\n</div>\n",
            text.0,
            text.1,
        ),
        (
            "List.vue",
            "<template>\n  <ul>\n{X}\n  </ul>\n</template>\n",
            "    <li :title=\"'Orders > 10 ship free'\">More</li>",
            "    <li :title=\"'Orders over 10 ship free'\">More</li>",
        ),
        (
            "page.html",
            "<p>\n{X}\n</p>\n",
            "  Orders > 10 ship free (see terms); others pay 5.",
            "  Orders over 10 ship free (see terms); others pay 5.",
        ),
        (
            "page.html",
            "<nav>\n{X}\n</nav>\n",
            "  Home > Shop > Shoes (new)",
            "  Home / Shop / Shoes (new)",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(!held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
}

// Audit round 17, L30, L28 residue, B23 and B24: a swap the other side
// wrote excuses that swap only, by where it stands; a section written in
// a deleted one's place takes none of its lines when they did not all
// carry over; a `return` chain reflowed over lines is the line; and a
// line a merge joined, edited again by a later commit, was taken in.
#[test]
fn r23_swaps_by_place_bodies_chains_and_later_edits() {
    let js = |l: &str| format!("function f(user, order) {{\n{l}\n  return done(user);\n}}\n");
    let base =
        js("  if (user.isActive && user.isVerified) notifyUser(user, user.isVip && order.isLate);");
    let main = js(
        "  if (user.isActive && user.isVerified) notifyUser(user, user.isVip && order.isLate, channel);",
    );
    let feat =
        js("  if (user.isActive || user.isVerified) notifyUser(user, user.isVip && order.isLate);");
    let joined = js(
        "  if (user.isActive || user.isVerified) notifyUser(user, user.isVip && order.isLate, channel);",
    );
    let o = own_then_merge("app.js", &base, &feat, &main, &joined);
    assert!(!held_for_drops(&o), "{o:#?}");
    for bad in [
        "  if (user.isActive || user.isVerified) notifyUser(user, user.isVip || order.isLate, channel);",
        "  if (user.isActive && user.isVerified) notifyUser(user, user.isVip || order.isLate, channel);",
    ] {
        let o = own_then_merge("app.js", &base, &feat, &main, &js(bad));
        assert!(held_for_drops(&o), "{bad:?}: {o:#?}");
    }
    refused_for(
        "app.js",
        (&base, &feat, &main),
        &js(
            "  if (user.isActive || user.isVerified) notifyUser(user, user.isVip || order.isLate, channel);",
        ),
        "channel",
    );
    let yb = "server:\n  host: example\nadmin:\n  enabled: true\n  users: [root]\nweb:\n  enabled: true\n  port: 80\n";
    let ym = yb.replace("  users: [root]\n", "  users: [root]\n  timeout: 30\n");
    let yf =
        "server:\n  host: example\nlogging:\n  enabled: true\nweb:\n  enabled: true\n  port: 80\n";
    refused_for(
        "config.yml",
        (yb, yf, &ym),
        &yf.replace(
            "  enabled: true\nweb",
            "  enabled: true\n  timeout: 30\nweb",
        ),
        "timeout: 30",
    );
    let cb = "async function f(id) {\n  load(id)\n}\n";
    let cf = "async function f(id) {\n  load(id)\n  log(id)\n}\n";
    let cm = "async function f(id) {\n  load(id)\n  return db.users.find(id).select(name)\n}\n";
    let cr = "async function f(id) {\n  load(id)\n  log(id)\n  return db.users\n    .find(id)\n    .select(name)\n}\n";
    let (t, job) = conflict("api.js", cb, cf, cm);
    finish_with(&t, &job, "api.js", cr).unwrap();
    let o = own_then_merge("api.js", cb, cf, cm, cr);
    assert!(!held_for_drops(&o), "{o:#?}");
    let py = |l: &str| format!("def f(user):\n    load(user)\n{l}\n    return done(user)\n");
    for later in [
        "    if not user.is_active: notify(user, channel=\"email\", retries=3)",
        "    if user.is_active: notify(user, channel=\"email\", retries=3)",
    ] {
        let o = commits_after_merge(
            "views.py",
            &py("    if user.is_active: notify(user)"),
            &py("    if not user.is_active: notify(user)"),
            &py("    if user.is_active: notify(user, channel=\"email\")"),
            &py("    if not user.is_active: notify(user, channel=\"email\")"),
            &py(later),
        );
        assert!(!held_for_drops(&o), "{later:?}: {o:#?}");
    }
}

/// `own_then_merge`, then one more commit on `feat/c` writing `later`.
fn commits_after_merge(
    path: &str,
    base: &str,
    own: &str,
    main: &str,
    merged: &str,
    later: &str,
) -> Outcome {
    let mut t = seeded();
    t.write(path, base);
    t.commit("base");
    t.branch("feat/c");
    t.write(path, own);
    t.commit("branch work");
    t.checkout("main");
    t.write(path, main);
    t.commit("main work");
    t.checkout("feat/c");
    t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
    t.write(path, merged);
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "--no-edit"]);
    t.write(path, later);
    t.commit("branch work after the merge");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    outcome(&r, "feat/c").clone()
}

// Audit round 18, L32, B26 and L27 residue 2: a `<script` tag over lines
// is code only from its `>`, and only when it does not close there; a
// typed script (`text/x-template`) holds markup; Razor's `@code` may
// open its block on the next line, and markup in a Razor block is text;
// htmx's `hx-on` holds code.
#[test]
fn r24_markup_regions_over_lines_types_and_razor() {
    let alpine = "<script\n  defer\n  src=\"/alpine.js\"\n></script>\n<div x-data=\"{ count: 0, max: 5 }\">\n{X}\n</div>\n";
    for (path, tmpl, main, merged) in [
        (
            "index.html",
            alpine,
            "  <p x-show=\"count > max\">Limit reached</p>",
            "  <p x-show=\"count < max\">Limit reached</p>",
        ),
        (
            "index.html",
            "<div id=\"app\"></div>\n<script type=\"text/x-template\" id=\"list\">\n  <ul>\n{X}\n  </ul>\n</script>\n",
            "    <li v-if=\"items.length > max\">More</li>",
            "    <li v-if=\"items.length < max\">More</li>",
        ),
        (
            "Pages/Counter.razor",
            "<p>@count</p>\n@code\n{\n    private int count;\n{X}\n}\n",
            "    private bool Big => count > max;",
            "    private bool Big => count < max;",
        ),
        (
            "index.html",
            "<div>\n{X}\n</div>\n",
            "  <button hx-on:click=\"if (count > max) stop()\">More</button>",
            "  <button hx-on:click=\"if (count < max) stop()\">More</button>",
        ),
    ] {
        let o = branch_merge(path, tmpl, main, &tmpl.replace("{X}", merged), &[]);
        assert!(held_for_drops(&o), "{path} {merged:?}: {o:#?}");
    }
    let (tx, to) = (
        "    <p>Orders > 10 ship free.</p>",
        "    <p>Orders over 10 ship free.</p>",
    );
    for (path, tmpl) in [
        (
            "index.html",
            "<div id=\"app\"></div>\n<script type=\"text/x-template\" id=\"tpl\">\n  <div>\n{X}\n  </div>\n</script>\n",
        ),
        (
            "index.html",
            "<script\n  type=\"module\"\n  src=\"/app.js\"></script>\n<div>\n{X}\n</div>\n",
        ),
        (
            "index.html",
            "<script\n  defer\n  src=\"/alpine.js\"\n></script>\n<div>\n{X}\n</div>\n",
        ),
        (
            "Pages/Index.cshtml",
            "@page\n@{\n    var items = Load();\n{X}\n}\n",
        ),
    ] {
        let o = branch_merge(path, tmpl, tx, &tmpl.replace("{X}", to), &[]);
        assert!(!held_for_drops(&o), "{path}: {o:#?}");
    }
}

// Audit round 18, L30 residue, B27, B25 and L31: an `&&` or `||` stands
// between the words on both sides of it; a condition reflowed over lines
// without brackets is the line; and the excuse for a line a merge took
// in comes only from a merge that took that very line in.
#[test]
fn r24_operators_between_words_conditions_and_a_stale_excuse() {
    let js = |l: &str| format!("function f(ctx, a, b) {{\n{l}\n  return done();\n}}\n");
    let base = js("  if (a != null && b != null) go(a, b);");
    let main = js("  if (ctx != null && a != null && b != null) go(a, b);");
    let feat = js("  if (a != null || b != null) go(a, b);");
    let right = js("  if (ctx != null && a != null || b != null) go(a, b);");
    let wrong = js("  if (ctx != null || a != null && b != null) go(a, b);");
    assert!(!held_for_drops(&own_then_merge(
        "app.js", &base, &feat, &main, &right
    )));
    assert!(held_for_drops(&own_then_merge(
        "app.js", &base, &feat, &main, &wrong
    )));
    let (t, job) = conflict("app.js", &base, &feat, &main);
    finish_with(&t, &job, "app.js", &right).unwrap();
    refused_for("app.js", (&base, &feat, &main), &wrong, "ctx != null");
    let cb = "async function f(id) {\n  load(id)\n}\n";
    let cf = "async function f(id) {\n  load(id)\n  log(id)\n}\n";
    let cm = "async function f(id) {\n  load(id)\n  const ok = user.isActive && user.isVerified && !user.isBanned\n}\n";
    let cr = "async function f(id) {\n  load(id)\n  log(id)\n  const ok = user.isActive &&\n    user.isVerified &&\n    !user.isBanned\n}\n";
    let (t, job) = conflict("api.js", cb, cf, cm);
    finish_with(&t, &job, "api.js", cr).unwrap();
    assert!(!held_for_drops(&own_then_merge("api.js", cb, cf, cm, cr)));
    let py = |l: &str| format!("def f(user):\n    load(user)\n{l}\n    return done(user)\n");
    let later = "    if not user.is_active: notify(user, channel=\"email\", retries=3)";
    for (main2, merge2, held) in [
        (
            "    if user.is_active: notify(user, channel=\"email\", audit=True)",
            "    if not user.is_active: notify(user, channel=\"email\", retries=3, audit=True)",
            false,
        ),
        (
            "    if user.is_active: notify(user, channel=\"email\", audit=True)",
            later,
            true,
        ),
        (
            "    if user.is_active: notify(user, channel=\"sms\")",
            later,
            true,
        ),
    ] {
        let mut t = seeded();
        t.write("views.py", &py("    if user.is_active: notify(user)"));
        t.commit("base");
        t.branch("feat/c");
        t.write("views.py", &py("    if not user.is_active: notify(user)"));
        t.commit("feat 1: invert");
        t.checkout("main");
        t.write(
            "views.py",
            &py("    if user.is_active: notify(user, channel=\"email\")"),
        );
        t.commit("main 1");
        t.checkout("feat/c");
        t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
        t.write(
            "views.py",
            &py("    if not user.is_active: notify(user, channel=\"email\")"),
        );
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "--no-edit"]);
        t.write("views.py", &py(later));
        t.commit("feat 2");
        t.checkout("main");
        t.write("views.py", &py(main2));
        t.commit("main 2");
        t.checkout("feat/c");
        t.git(&["merge", "-q", "-s", "ours", "--no-commit", "main"]);
        t.write("views.py", &py(merge2));
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "--no-edit"]);
        t.checkout("main");
        let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
        let o = outcome(&r, "feat/c").clone();
        assert_eq!(held_for_drops(&o), held, "{main2:?} {merge2:?}: {o:#?}");
    }
}
