//! Conflict-resolution jobs: what `finish` refuses and what it writes.

mod common;

use std::collections::BTreeMap;

use common::{TestRepo, seeded};
use gitgo_merge::resolve::{self, Aborted, FinishOptions, Pick, Prepared};
use gitgo_merge::train::{Outcome, TrainOptions, run};
use gitgo_merge::{Error, Policy};

fn policy() -> Policy {
    Policy::default()
}

/// `feat/c` and main both edit line 2 of base.txt; main also adds a line
/// at the end and a file of its own.
fn conflicted() -> TestRepo {
    let mut t = seeded();
    t.branch("feat/c");
    t.write(
        "base.txt",
        "one\nBRANCH version of the second line\nthree\n",
    );
    t.write("branch-only.txt", "x\n");
    t.commit("branch edit");
    t.checkout("main");
    t.write(
        "base.txt",
        "one\nMAIN version of the second line\nthree\nfour: an important line main added\n",
    );
    t.write("main-only.txt", "y\n");
    t.commit("main edit");
    t
}

fn job(t: &TestRepo) -> resolve::Job {
    match resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).unwrap() {
        Prepared::Job { job } => *job,
        other => panic!("{other:?}"),
    }
}

fn conflict_text(e: Error) -> String {
    match e {
        Error::Conflict(s) => s,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn prepare_writes_only_conflicted_files_with_base_and_labels() {
    let mut t = conflicted();
    let index_before = std::fs::read(t.path().join(".git/index")).unwrap();
    let head_before = t.git(&["rev-parse", "HEAD"]);
    let j = job(&t);
    assert_eq!(j.conflicts.len(), 1);
    let work = j.work_dir();
    let text = std::fs::read_to_string(work.join("base.txt")).unwrap();
    assert!(text.contains("<<<<<<< feat/c ("), "{text}");
    assert!(text.contains("||||||| "), "diff3 shows the base: {text}");
    assert!(text.contains(">>>>>>> main ("), "{text}");
    assert!(!work.join("branch-only.txt").exists());
    assert!(!work.join("main-only.txt").exists());
    assert!(j.dir.join("sides/base/base.txt").exists());
    // Nothing in the user's checkout changed.
    assert_eq!(
        std::fs::read(t.path().join(".git/index")).unwrap(),
        index_before
    );
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head_before);
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

#[test]
fn a_second_owner_cannot_take_a_fresh_job() {
    let t = conflicted();
    job(&t);
    let e = resolve::prepare(&t.repo(), &policy(), "feat/c", "someone-else", false).unwrap_err();
    assert!(conflict_text(e).contains("already has a job"));
    // The same owner (a retry) and a forced takeover are allowed.
    assert!(resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false).is_ok());
    assert!(resolve::prepare(&t.repo(), &policy(), "feat/c", "someone-else", true).is_ok());
}

#[test]
fn finish_refuses_leftover_markers() {
    let t = conflicted();
    let j = job(&t);
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("conflict marker left"));
    // A half-resolved file: the closing marker is still there.
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nboth\nthree\nfour: an important line main added\n>>>>>>> main\n",
    )
    .unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("line 5"));
}

/// The shell tool this replaces never looked at `=======`.
#[test]
fn finish_refuses_a_leftover_separator() {
    let t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line\n=======\nMAIN version of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("======="));
}

#[test]
fn finish_refuses_a_deleted_conflicted_file() {
    let t = conflicted();
    let j = job(&t);
    std::fs::remove_file(j.work_dir().join("base.txt")).unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("deleted"));
}

#[test]
fn finish_refuses_a_symlink_planted_in_the_job() {
    let t = conflicted();
    let j = job(&t);
    let f = j.work_dir().join("base.txt");
    std::fs::remove_file(&f).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", &f).unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("not a regular file"));
}

/// "Keep my side" throws away what main added: refused unless accepted.
#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "short-lived handles in one flow"
)]
fn finish_refuses_dropping_the_targets_lines_unless_accepted() {
    let mut t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line\nthree\n",
    )
    .unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    let msg = conflict_text(e);
    assert!(
        msg.contains("drops work from main") && msg.contains("four: an important line"),
        "{msg}"
    );
    let done = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            accept_drops: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    // Accepted: the train does not hold the result for those lines.
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let b = r.branches.iter().find(|b| b.branch == done.branch).unwrap();
    assert!(
        matches!(b.outcome, Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
    let _ = t.tip("main");
}

/// Joining both sides' edits into one line keeps both: not a drop.
#[test]
fn joining_both_sides_into_one_line_is_not_a_drop() {
    let t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH version of the second line; MAIN version of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert!(done.lost.is_empty(), "{:?}", done.lost);
}

#[test]
fn finish_refuses_when_the_branch_moved() {
    let mut t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    t.checkout("feat/c");
    t.write("later.txt", "pushed while the job ran\n");
    t.commit("later");
    t.checkout("main");
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(conflict_text(e).contains("moved"));
}

#[test]
fn a_good_resolution_lands_without_touching_the_branch() {
    let mut t = conflicted();
    let tip = t.tip("feat/c");
    let main = t.tip("main");
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN versions of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert_eq!(done.branch, format!("resolve/{}/feat/c", tip.short()));
    assert_eq!(t.tip("feat/c"), tip, "the branch itself is never rewritten");
    let parents = t.git(&["rev-list", "--parents", "-n", "1", &done.commit.to_string()]);
    assert_eq!(parents, format!("{} {main} {tip}", done.commit));
    // Every other file comes from the plain merge.
    assert_eq!(t.show(done.commit.as_str(), "branch-only.txt"), "x");
    assert_eq!(t.show(done.commit.as_str(), "main-only.txt"), "y");
    assert!(!j.dir.exists(), "job removed");
    // The train merges the resolution; the original branch is then merged too.
    let r = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let rb = r.branches.iter().find(|b| b.branch == done.branch).unwrap();
    assert!(
        matches!(rb.outcome, Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
    let again = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let ob = again
        .branches
        .iter()
        .find(|b| b.branch == "feat/c")
        .unwrap();
    assert!(
        matches!(ob.outcome, Outcome::AlreadyMerged),
        "{:#?}",
        again.branches
    );
}

/// Main moves again before the resolution lands: the next job starts from
/// the resolve branch and moves it forward; nothing is rewritten.
#[test]
fn a_second_job_builds_on_the_first_resolution() {
    let mut t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN versions of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let first = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    t.write(
        "base.txt",
        "one\nMAIN again changes the second line\nthree\nfour: an important line main added\n",
    );
    t.commit("main moves on");
    let j2 = job(&t);
    assert_eq!(j2.ours, first.commit);
    assert_eq!(j2.resolve_old.as_ref(), Some(&first.commit));
    std::fs::write(
        j2.work_dir().join("base.txt"),
        "one\nall three versions of the second line, merged: MAIN again changes it\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let second =
        resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert_eq!(second.branch, first.branch);
    let repo = t.repo();
    assert!(
        repo.is_ancestor(&first.commit, &second.commit).unwrap(),
        "moved forward, not rewritten"
    );
}

#[test]
fn binary_and_delete_conflicts_need_a_pick() {
    let mut t = seeded();
    t.write_bytes("logo.bin", b"\x00base");
    t.commit("logo");
    t.branch("feat/c");
    t.write_bytes("logo.bin", b"\x00branch");
    t.rm("shared.txt");
    t.commit("branch");
    t.checkout("main");
    t.write_bytes("logo.bin", b"\x00main");
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"alpha function body, edited on main\"); }\n",
    );
    t.commit("main");
    job(&t);
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    let msg = conflict_text(e);
    assert!(
        msg.contains("logo.bin: needs a pick") && msg.contains("shared.txt: needs a pick"),
        "{msg}"
    );
    // `delete` only where a side deleted it.
    let mut picks = BTreeMap::new();
    picks.insert("logo.bin".to_owned(), Pick::Delete);
    picks.insert("shared.txt".to_owned(), Pick::Theirs);
    let e = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            picks: picks.clone(),
            ..FinishOptions::default()
        },
    )
    .unwrap_err();
    assert!(conflict_text(e).contains("both sides kept this file"));
    picks.insert("logo.bin".to_owned(), Pick::Theirs);
    let done = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            picks,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        t.git(&["cat-file", "-p", &format!("{}:logo.bin", done.commit)])
            .as_bytes(),
        b"\x00main"
    );
    assert!(
        t.show(done.commit.as_str(), "shared.txt")
            .contains("edited on main")
    );
}

#[test]
fn clean_and_merged_branches_need_no_job() {
    let mut t = seeded();
    t.branch("feat/clean");
    t.write("c.txt", "c\n");
    t.commit("c");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    assert_eq!(
        resolve::prepare(&t.repo(), &policy(), "feat/clean", "t", false).unwrap(),
        Prepared::Clean
    );
    t.git(&["branch", "old", "main~1"]);
    assert_eq!(
        resolve::prepare(&t.repo(), &policy(), "old", "t", false).unwrap(),
        Prepared::AlreadyMerged
    );
}

#[test]
fn hooks_never_run() {
    let mut t = conflicted();
    let hooks = t.path().join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let canary = t.path().join("HOOK_RAN");
    for h in [
        "pre-commit",
        "commit-msg",
        "post-commit",
        "reference-transaction",
        "post-merge",
    ] {
        let p = hooks.join(h);
        std::fs::write(&p, format!("#!/bin/sh\ntouch '{}'\n", canary.display())).unwrap();
        std::os::unix::fs::PermissionsExt::set_mode(
            &mut std::fs::metadata(&p).unwrap().permissions(),
            0o755,
        );
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
        std::fs::set_permissions(&p, perm).unwrap();
    }
    t.git(&["config", "core.hooksPath", hooks.to_str().unwrap()]);
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN version of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    assert!(!canary.exists(), "a repository hook ran");
    let _ = t.tip("main");
}

/// Taking the target's side of a hunk loses the branch's lines: reported,
/// never blocking (the branch owner asked for the merge).
#[test]
fn taking_the_targets_side_is_reported_not_refused() {
    let t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nMAIN version of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert!(
        done.lost
            .iter()
            .any(|l| l.side == "branch" && l.sample.iter().any(|s| s.contains("BRANCH version"))),
        "{:?}",
        done.lost
    );
}

/// Deleting a line the target added outside the conflict hunks (git had
/// merged it automatically) is refused even when the hunk itself is fine.
#[test]
fn deleting_an_automerged_target_line_is_refused() {
    let t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN versions of the second line\nthree\n",
    )
    .unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    let msg = conflict_text(e);
    assert!(msg.contains("four: an important line"), "{msg}");
}

#[test]
fn check_only_writes_nothing() {
    let mut t = conflicted();
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("base.txt"),
        "one\nBRANCH and MAIN versions of the second line\nthree\nfour: an important line main added\n",
    )
    .unwrap();
    let refs_before = t.git(&["for-each-ref"]);
    resolve::finish(
        &t.repo(),
        &policy(),
        "feat/c",
        &FinishOptions {
            check_only: true,
            ..FinishOptions::default()
        },
    )
    .unwrap();
    assert_eq!(t.git(&["for-each-ref"]), refs_before);
    assert!(j.dir.join("job.json").exists(), "job kept");
}

const GOOD: &str =
    "one\nBRANCH and MAIN versions of the second line\nthree\nfour: an important line main added\n";

// Wave 2 M6. Markers were relabeled, and CRLF taken out, through lossy
// UTF-8: a Latin-1 file came out with U+FFFD in place of its letters.
#[test]
fn a_latin1_conflict_keeps_its_bytes() {
    let mut t = seeded();
    t.write_bytes("menu.txt", b"caf\xe9\nprix: 3\n");
    t.commit("menu");
    t.branch("feat/c");
    t.write_bytes("menu.txt", b"caf\xe9\nprix: 4\n");
    t.commit("branch price");
    t.checkout("main");
    t.write_bytes("menu.txt", b"caf\xe9\nprix: 5\n");
    t.commit("main price");
    let j = job(&t);
    let work = j.work_dir().join("menu.txt");
    let text = std::fs::read(&work).unwrap();
    assert!(
        text.starts_with(b"caf\xe9\n<<<<<<< feat/c ("),
        "{}",
        String::from_utf8_lossy(&text)
    );
    // Saved with CRLF, as a Windows editor might.
    std::fs::write(&work, b"caf\xe9\r\nprix: 5\r\n").unwrap();
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    let spec = format!("{}:menu.txt", done.commit);
    assert_eq!(
        t.git_raw(&["cat-file", "blob", &spec]).stdout,
        b"caf\xe9\nprix: 5\n"
    );
}

// Wave 2 L4. finish checked only the file itself for a link: a folder on
// its path replaced by a link made it read a file outside the job. The
// stray check caught most such links, but not one named like an editor's
// leftover (`.orig`, `~`).
#[cfg(unix)]
#[test]
fn finish_never_reads_through_a_linked_folder() {
    let mut t = seeded();
    t.write("sub.orig/x.txt", "one\ntwo\n");
    t.commit("x");
    t.branch("feat/c");
    t.write("sub.orig/x.txt", "one\nbranch\n");
    t.commit("branch x");
    t.checkout("main");
    t.write("sub.orig/x.txt", "one\nmain\n");
    t.commit("main x");
    let j = job(&t);
    let outside = std::env::temp_dir().join(format!(
        "gitgo-outside-{}-{}",
        std::process::id(),
        j.tip.short()
    ));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("x.txt"), "one\nmain\n").unwrap();
    let sub = j.work_dir().join("sub.orig");
    std::fs::remove_dir_all(&sub).unwrap();
    std::os::unix::fs::symlink(&outside, &sub).unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    let text = conflict_text(e);
    assert!(text.contains("is a link"), "{text}");
    std::fs::remove_dir_all(&outside).unwrap();
}

// Wave 2 C8. job.json is a plain file in `.git`: finish moved whatever ref
// it named, here the target.
#[test]
fn finish_refuses_a_job_that_names_another_ref() {
    let mut t = conflicted();
    let j = job(&t);
    std::fs::write(j.work_dir().join("base.txt"), GOOD).unwrap();
    let main_before = t.git(&["rev-parse", "main"]);
    let file = j.dir.join("job.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["resolve_ref"] = "refs/heads/main".into();
    v["resolve_old"] = main_before.clone().into();
    std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    assert!(e.to_string().contains("refs/heads/main"), "{e}");
    assert_eq!(t.git(&["rev-parse", "main"]), main_before);
}

// Wave 2 M1. finish checked the resolved tree, which has no commits, so the
// branch's commit messages and history were never read for credentials.
#[test]
fn finish_holds_a_credential_in_a_commit_message() {
    let mut t = conflicted();
    t.checkout("feat/c");
    // Built at run time so the test file itself holds no key-shaped text.
    let key = format!("AKIA{}", "Z7Q2W8E4R6T1Y3U5");
    t.write("note.txt", "n\n");
    t.commit(&format!("deploy with {key}"));
    t.checkout("main");
    let j = job(&t);
    std::fs::write(j.work_dir().join("base.txt"), GOOD).unwrap();
    let e = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap_err();
    let text = conflict_text(e);
    assert!(text.contains("secret_in_message"), "{text}");
    assert!(j.dir.exists(), "the job stays for another try");
}

// Class sweep D-11 (b). A file put at a pick-only conflict's path is work:
// abort keeps it. Before, only editable conflicts were compared.
#[test]
fn abort_keeps_a_file_put_at_a_pick_only_path() {
    let mut t = seeded();
    t.write_bytes("logo.bin", b"\x00base");
    t.commit("logo");
    t.branch("feat/c");
    t.write_bytes("logo.bin", b"\x00branch");
    t.commit("branch logo");
    t.checkout("main");
    t.write_bytes("logo.bin", b"\x00main");
    t.commit("main logo");
    let j = job(&t);
    assert_eq!(
        j.pick_only().count(),
        1,
        "precondition: a pick-only conflict"
    );
    std::fs::write(j.work_dir().join("logo.bin"), b"\x00made by hand").unwrap();
    match resolve::abort(&t.repo(), "feat/c").unwrap() {
        Aborted::SetAside { dir } => {
            assert_eq!(
                std::fs::read(dir.join("work/logo.bin")).unwrap(),
                b"\x00made by hand"
            );
            let files = resolve::unsaved_in(&t.repo(), &dir).unwrap();
            assert_eq!(files, vec!["work/logo.bin".to_owned()]);
        }
        other => panic!("{other:?}"),
    }
}

// Class sweep D-11 (c). An editor's save after abort compared the files and
// before it deleted them was lost. The folder is moved, read again, and
// kept when anything changed.
#[test]
fn abort_keeps_an_edit_saved_while_it_runs() {
    let t = conflicted();
    let j = job(&t);
    let work = j.work_dir().join("base.txt");
    resolve::before_delete(move |_| std::fs::write(&work, "saved just in time\n").unwrap());
    let aborted = resolve::abort(&t.repo(), "feat/c");
    resolve::before_delete(|_| {});
    match aborted.unwrap() {
        Aborted::SetAside { dir } => assert_eq!(
            std::fs::read_to_string(dir.join("work/base.txt")).unwrap(),
            "saved just in time\n"
        ),
        other => panic!("{other:?}"),
    }
}

// Class sweep D-12. Finish deleted the job folder minutes after it read the
// work files (the gate and drop checks run in between): a save then was
// lost. Now the folder is kept, and finish says which file.
#[test]
fn finish_keeps_an_edit_saved_while_it_runs() {
    let t = conflicted();
    let j = job(&t);
    let work = j.work_dir().join("base.txt");
    std::fs::write(&work, GOOD).unwrap();
    let late = work.clone();
    resolve::before_delete(move |_| std::fs::write(&late, "a later thought\n").unwrap());
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default());
    resolve::before_delete(|_| {});
    let done = done.unwrap();
    let kept = done.kept.expect("the job folder is kept");
    assert_eq!(
        std::fs::read_to_string(kept.join("work/base.txt")).unwrap(),
        "a later thought\n"
    );
    assert_eq!(done.unsaved, vec!["work/base.txt".to_owned()]);
    assert!(!j.dir.exists());
    // Without a late save the folder goes, as before.
    let t = conflicted();
    let j = job(&t);
    std::fs::write(j.work_dir().join("base.txt"), GOOD).unwrap();
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()).unwrap();
    assert_eq!(done.kept, None, "{:?}", done.unsaved);
    let aside = t.repo().common_dir().join("gitgo-merge/jobs-replaced");
    assert_eq!(std::fs::read_dir(aside).unwrap().count(), 0);
}

// Class sweep D-13. A job folder left without job.json (a crash) was
// reused, and the new job's files were written through a link planted in
// it, outside the job.
#[test]
fn a_new_job_never_writes_through_a_leftover_folder() {
    let t = conflicted();
    let j = job(&t);
    std::fs::remove_file(j.dir.join("job.json")).unwrap();
    let outside = t.path().join("outside.txt");
    std::fs::write(&outside, "not the job's\n").unwrap();
    let work = j.work_dir().join("base.txt");
    std::fs::remove_file(&work).unwrap();
    std::os::unix::fs::symlink(&outside, &work).unwrap();
    let again = job(&t);
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "not the job's\n"
    );
    let meta = std::fs::symlink_metadata(again.work_dir().join("base.txt")).unwrap();
    assert!(meta.file_type().is_file());
}

// Class sweep C6-6. A conflicted file over 64 MiB was written to the job
// as an empty file, and finishing committed it empty.
#[test]
fn a_conflict_too_big_to_read_is_refused() {
    let mut t = seeded();
    // 65 rows of 1 MiB: over the cap, and few enough lines that the merge
    // stays quick on a loaded machine.
    let pad = "x".repeat(1 << 20);
    let mut big = String::new();
    for i in 0..65 {
        use std::fmt::Write as _;
        let _ = writeln!(big, "INSERT INTO seed VALUES ({i}, '{pad}');");
    }
    t.write("seed.sql", &format!("-- base\n{big}"));
    t.commit("seed");
    t.branch("feat/c");
    t.write("seed.sql", &format!("-- branch header\n{big}"));
    t.commit("branch header");
    t.checkout("main");
    t.write("seed.sql", &format!("-- main header\n{big}"));
    t.commit("main header");
    drop(big);
    match resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false) {
        Err(Error::Conflict(msg)) => assert!(msg.contains("seed.sql"), "{msg}"),
        Ok(Prepared::Job { job }) => panic!(
            "a job with a stand-in of {} bytes",
            std::fs::metadata(job.work_dir().join("seed.sql")).map_or(0, |m| m.len())
        ),
        other => panic!("{other:?}"),
    }
}

/// `conflicted()` with the conflicted file named `name`.
fn conflicted_named(name: &str) -> TestRepo {
    let mut t = seeded();
    t.write(name, "one\ntwo\nthree\n");
    t.commit("the file");
    t.branch("feat/c");
    t.write(name, "one\nBRANCH version of the second line\nthree\n");
    t.commit("branch edit");
    t.checkout("main");
    t.write(
        name,
        "one\nMAIN version of the second line\nthree\nfour: an important line main added\n",
    );
    t.commit("main edit");
    t
}

// Build AL, R1-2. A conflicted file named like an editor's leftover
// (`nginx.conf.orig`, `CHANGELOG~`, `x.swp`) was skipped when abort looked
// for edits: the job read as unedited and its folder, with the person's
// resolution, was deleted. A file of the job is never a leftover.
#[test]
fn abort_keeps_edits_to_a_conflicted_file_named_like_a_leftover() {
    for name in ["nginx.conf.orig", "CHANGELOG~", "x.swp", "notes.swo"] {
        let t = conflicted_named(name);
        let j = job(&t);
        let work = j.work_dir().join(name);
        assert!(work.exists(), "precondition: {name} is in the job");
        std::fs::write(&work, "one\nMY RESOLUTION\nthree\n").unwrap();
        match resolve::abort(&t.repo(), "feat/c").unwrap() {
            Aborted::SetAside { dir } => {
                assert_eq!(
                    std::fs::read_to_string(dir.join("work").join(name)).unwrap(),
                    "one\nMY RESOLUTION\nthree\n",
                    "{name}"
                );
                let files = resolve::unsaved_in(&t.repo(), &dir).unwrap();
                assert_eq!(files, vec![format!("work/{name}")], "{name}");
            }
            other => panic!("{name}: the edit is gone: {other:?}"),
        }
    }
}

// Build AL, R1-2. Only a leftover of one of the job's own files beside it
// is not work (`base.txt.orig`, `base.txt~`, `.base.txt.swp`); any other
// file the job did not write, `.DS_Store` included, keeps the folder.
#[test]
fn only_a_leftover_of_a_job_file_is_not_work() {
    let t = conflicted();
    let j = job(&t);
    let work = j.work_dir();
    for leftover in [
        "base.txt.orig",
        "base.txt~",
        ".base.txt.swp",
        ".base.txt.swo",
    ] {
        std::fs::write(work.join(leftover), "an editor's copy\n").unwrap();
    }
    assert_eq!(
        resolve::abort(&t.repo(), "feat/c").unwrap(),
        Aborted::Dropped
    );
    for other in ["other.orig", ".DS_Store", "x~"] {
        let t = conflicted();
        let j = job(&t);
        std::fs::write(j.work_dir().join(other), "maybe work\n").unwrap();
        match resolve::abort(&t.repo(), "feat/c").unwrap() {
            Aborted::SetAside { dir } => assert_eq!(
                resolve::unsaved_in(&t.repo(), &dir).unwrap(),
                vec![format!("work/{other}")]
            ),
            other_outcome => panic!("{other}: {other_outcome:?}"),
        }
    }
}

// Build AL, R1-2. The same window in finish: an edit saved to a conflicted
// `*.orig` file after finish read it was deleted with the folder.
#[test]
fn finish_keeps_a_late_edit_to_a_file_named_like_a_leftover() {
    let t = conflicted_named("app.conf.orig");
    let j = job(&t);
    let work = j.work_dir().join("app.conf.orig");
    std::fs::write(&work, GOOD).unwrap();
    let late = work.clone();
    resolve::before_delete(move |_| std::fs::write(&late, "a later thought\n").unwrap());
    let done = resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default());
    resolve::before_delete(|_| {});
    let done = done.unwrap();
    let kept = done.kept.expect("the job folder is kept");
    assert_eq!(
        std::fs::read_to_string(kept.join("work/app.conf.orig")).unwrap(),
        "a later thought\n"
    );
    assert_eq!(done.unsaved, vec!["work/app.conf.orig".to_owned()]);
}

/// Runs git in `t` with `input` on stdin; its output, trimmed.
fn git_stdin(t: &TestRepo, args: &[&str], input: &[u8]) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new("git")
        .args(args)
        .current_dir(t.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.test")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.test")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A commit on `parent` whose tree also holds `<dir>/config` with `body`,
/// built from objects: no file system ever holds the name.
fn commit_with_config(t: &TestRepo, parent: &str, dir: &str, body: &str) -> String {
    let blob = git_stdin(t, &["hash-object", "-w", "--stdin"], body.as_bytes());
    let sub = git_stdin(
        t,
        &["mktree", "-z"],
        format!("100644 blob {blob}\tconfig\0").as_bytes(),
    );
    let listed = git_stdin(t, &["ls-tree", "-z", parent], b"");
    let mut entries: Vec<String> = listed
        .split('\0')
        .filter(|e| !e.is_empty() && !e.ends_with(&format!("\t{dir}")))
        .map(str::to_owned)
        .collect();
    entries.push(format!("040000 tree {sub}\t{dir}"));
    let mut input = String::new();
    for e in &entries {
        use std::fmt::Write as _;
        let _ = write!(input, "{e}\0");
    }
    let tree = git_stdin(t, &["mktree", "-z"], input.as_bytes());
    git_stdin(t, &["commit-tree", &tree, "-p", parent, "-m", dir], b"")
}

// Build AL, R1-5. safe_rel refused only a component equal to `.git` (ASCII
// case aside). NTFS reads `.git.`, `.git `, `.git::$INDEX_ALLOCATION` and
// the short name `git~1` as `.git`, and HFS+ ignores U+200C and folds
// `İ`; spoof spellings of `.gitmodules` (`.gitmodules.`, `gitmod~1`,
// `.gitmoduleſ`, `.git\u{200c}modules`) are refused too, while a genuine
// `.gitmodules` conflict can still be resolved.
#[test]
fn every_spelling_of_dot_git_is_refused() {
    for dir in [
        ".git.",
        ".git ",
        ".git::$INDEX_ALLOCATION",
        "git~1",
        ".G\u{130}T",
        ".g\u{200c}it",
        ".gitmodules.",
        ".gitmodules ",
        ".gitmodules::$DATA",
        "gitmod~1",
        ".gitmodule\u{17f}",
        ".git\u{200c}modules",
    ] {
        let mut t = seeded();
        t.git(&["checkout", "-q", "--detach"]);
        let main = t.git(&["rev-parse", "main"]);
        let base = commit_with_config(&t, &main, dir, "[core]\n\tbare = false\n");
        let branch = commit_with_config(&t, &base, dir, "[core]\n\tbare = false\n# branch\n");
        let target = commit_with_config(&t, &base, dir, "[core]\n\tbare = false\n# main\n");
        t.git(&["update-ref", "refs/heads/feat/c", &branch]);
        t.git(&["update-ref", "refs/heads/main", &target]);
        match resolve::prepare(&t.repo(), &policy(), "feat/c", "test", false) {
            Err(e) => assert!(e.to_string().contains("refusing path"), "{dir:?}: {e}"),
            Ok(p) => panic!("{dir:?}: not refused: {p:?}"),
        }
        let jobs = t.repo().common_dir().join("gitgo-merge/jobs");
        let found = std::process::Command::new("find")
            .arg(&jobs)
            .arg("-name")
            .arg("config")
            .output()
            .unwrap();
        assert!(
            found.stdout.is_empty(),
            "{dir:?}: written: {}",
            String::from_utf8_lossy(&found.stdout)
        );
    }
    // A genuine `.gitmodules` conflict is still allowed to be prepared.
    let t = conflicted_named(".gitmodules");
    let j = job(&t);
    assert!(j.work_dir().join(".gitmodules").exists());
}

// Build AL. A conflict whose other side is over 64 MiB while the merged
// file is small (the branch deleted the big part cleanly): the side was
// read as empty, so its lines were never judged and finish passed a
// resolution that dropped the target's line. Too big to read is refused.
#[test]
fn finish_refuses_when_a_side_is_too_big_to_judge() {
    let mut t = seeded();
    let pad = "x".repeat(1 << 20);
    let mut big = String::new();
    for i in 0..65 {
        use std::fmt::Write as _;
        let _ = writeln!(big, "INSERT INTO seed VALUES ({i}, '{pad}');");
    }
    let keep = "-- keep 1\n-- keep 2\n-- keep 3\n";
    t.write(
        "seed.sql",
        &format!("-- base header\n{keep}{big}-- footer\n"),
    );
    t.commit("seed");
    t.branch("feat/c");
    t.write("seed.sql", &format!("-- branch header\n{keep}-- footer\n"));
    t.commit("branch: header, rows moved out");
    t.checkout("main");
    t.write(
        "seed.sql",
        &format!("-- main header\n{keep}{big}-- footer\n"),
    );
    t.commit("main header");
    drop(big);
    let j = job(&t);
    std::fs::write(
        j.work_dir().join("seed.sql"),
        format!("-- branch header\n{keep}-- footer\n"),
    )
    .unwrap();
    match resolve::finish(&t.repo(), &policy(), "feat/c", &FinishOptions::default()) {
        Err(Error::Conflict(msg)) => {
            assert!(msg.contains("seed.sql") && msg.contains("64 MiB"), "{msg}");
        }
        other => panic!("{other:?}"),
    }
}

/// Combining main's Stripe `items.data[0]` migration with the branch's
/// `?? subscription.created` fallback on one line must pass `resolve::finish`
/// without `--accept-drops` and land cleanly on the train, while silently
/// dropping either side's edit must still be refused.
#[test]
fn finish_accepts_combined_single_line_resolution_and_rejects_silent_drops() {
    let mut t = seeded();
    let prefix = "export function toSubRow(subscription: Stripe.Subscription) {\n  return {\n";
    let suffix = "  };\n}\n";
    t.write(
        "utils/supabase/admin.ts",
        &format!(
            "{prefix}    current_period_start: toDateTime(subscription.current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end).toISOString(),\n{suffix}"
        ),
    );
    t.commit("base subscription mapping");

    t.branch("feat/fallback");
    t.write(
        "utils/supabase/admin.ts",
        &format!(
            "{prefix}    current_period_start: toDateTime(subscription.current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end ?? subscription.created).toISOString(),\n{suffix}"
        ),
    );
    t.commit("branch: fallback to subscription.created");

    t.checkout("main");
    t.write(
        "utils/supabase/admin.ts",
        &format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start).toISOString(),\n    current_period_end: toDateTime(subscription.items.data[0].current_period_end).toISOString(),\n{suffix}"
        ),
    );
    t.commit("main: Stripe items.data[0] period fields");

    let j = match resolve::prepare(&t.repo(), &policy(), "feat/fallback", "test", false).unwrap() {
        Prepared::Job { job } => *job,
        other => panic!("{other:?}"),
    };

    // 1) Silently dropping main's `items.data[0]` on `current_period_end` must be refused.
    std::fs::write(
        j.work_dir().join("utils/supabase/admin.ts"),
        format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.current_period_end || subscription.created).toISOString(),\n{suffix}"
        ),
    )
    .unwrap();
    let refused = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/fallback",
        &FinishOptions::default(),
    )
    .unwrap_err();
    let msg = conflict_text(refused);
    assert!(
        msg.contains("drops work from main") && msg.contains("current_period_end"),
        "expected drop refusal for current_period_end, got: {msg}"
    );

    // 2) Legitimately combining both sides on both lines passes without `--accept-drops`.
    std::fs::write(
        j.work_dir().join("utils/supabase/admin.ts"),
        format!(
            "{prefix}    current_period_start: toDateTime(subscription.items.data[0].current_period_start ?? subscription.created).toISOString(),\n    current_period_end: toDateTime(subscription.items.data[0].current_period_end ?? subscription.created).toISOString(),\n{suffix}"
        ),
    )
    .unwrap();
    let done = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/fallback",
        &FinishOptions::default(),
    )
    .expect("combined resolution should succeed without accept_drops");
    assert!(done.lost.is_empty(), "unexpected lost: {:?}", done.lost);

    // 3) And the merge train lands the resolution cleanly without holding it.
    let report = run(&t.repo(), &policy(), &TrainOptions::default()).unwrap();
    let rb = report
        .branches
        .iter()
        .find(|b| b.branch == done.branch)
        .unwrap();
    assert!(
        matches!(rb.outcome, Outcome::Merged { .. }),
        "expected resolved branch to merge cleanly: {:#?}",
        report.branches
    );
}

/// The real `utils/supabase/admin.ts` shape: an unbraced `throw` sits right
/// before the conflicted mapping. The lines after it are live code, so the
/// combined resolution must pass `resolve::finish` without `--accept-drops`,
/// replacement and keep-branch resolutions are refused as `side: "main"` loss,
/// and taking `main`'s side succeeds while reporting non-blocking
/// `side: "branch"` loss.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multi-scenario conflict resolution drop-refusal integration test"
)]
fn finish_combines_lines_after_unbraced_throw_and_refuses_drops() {
    let mut t = seeded();
    let prefix = "export function toSubRow(subscription: Stripe.Subscription, noCustomerError: boolean) {\n  if (noCustomerError)\n    throw new Error('no customer');\n  return {\n";
    let suffix = "  };\n}\n";
    let body = |start: &str, end: &str| {
        format!(
            "{prefix}    current_period_start: toDateTime({start}).toISOString(),\n    current_period_end: toDateTime({end}).toISOString(),\n{suffix}"
        )
    };
    t.write(
        "utils/supabase/admin.ts",
        &body(
            "subscription.current_period_start",
            "subscription.current_period_end",
        ),
    );
    t.commit("base subscription mapping");

    t.branch("feat/throw-fallback");
    t.write(
        "utils/supabase/admin.ts",
        &body(
            "subscription.current_period_start ?? subscription.created",
            "subscription.current_period_end ?? subscription.created",
        ),
    );
    t.commit("branch: fallback to subscription.created");
    t.branch("feat/throw-fallback-main");

    t.checkout("main");
    t.write(
        "utils/supabase/admin.ts",
        &body(
            "subscription.items.data[0].current_period_start",
            "subscription.items.data[0].current_period_end",
        ),
    );
    t.commit("main: Stripe items.data[0] period fields");

    let j = match resolve::prepare(&t.repo(), &policy(), "feat/throw-fallback", "test", false)
        .unwrap()
    {
        Prepared::Job { job } => *job,
        other => panic!("{other:?}"),
    };
    let path = j.work_dir().join("utils/supabase/admin.ts");
    let finish = || {
        resolve::finish(
            &t.repo(),
            &policy(),
            "feat/throw-fallback",
            &FinishOptions::default(),
        )
    };

    // Replacing main's `current_period_start` with `current_period_end` drops
    // main's field: refused.
    std::fs::write(
        &path,
        body(
            "subscription.items.data[0].current_period_end ?? subscription.created",
            "subscription.items.data[0].current_period_end ?? subscription.created",
        ),
    )
    .unwrap();
    let msg = conflict_text(finish().unwrap_err());
    assert!(msg.contains("drops work from main"), "{msg}");

    // Keep-branch: main's items.data[0] is lost -> refused.
    std::fs::write(
        &path,
        body(
            "subscription.current_period_start ?? subscription.created",
            "subscription.current_period_end ?? subscription.created",
        ),
    )
    .unwrap();
    let msg = conflict_text(finish().unwrap_err());
    assert!(msg.contains("drops work from main"), "{msg}");

    // Combined resolution passes without `--accept-drops` and loses nothing.
    std::fs::write(
        &path,
        body(
            "subscription.items.data[0].current_period_start ?? subscription.created",
            "subscription.items.data[0].current_period_end ?? subscription.created",
        ),
    )
    .unwrap();
    let done = finish().expect("combined resolution must pass without accept_drops");
    assert!(done.lost.is_empty(), "unexpected lost: {:?}", done.lost);

    // Keep-target: taking main's lines reports branch fallback loss (not blocking).
    let Prepared::Job { job: j2 } = resolve::prepare(
        &t.repo(),
        &policy(),
        "feat/throw-fallback-main",
        "test",
        false,
    )
    .unwrap() else {
        panic!("expected job");
    };
    std::fs::write(
        j2.work_dir().join("utils/supabase/admin.ts"),
        body(
            "subscription.items.data[0].current_period_start",
            "subscription.items.data[0].current_period_end",
        ),
    )
    .unwrap();
    let done_main = resolve::finish(
        &t.repo(),
        &policy(),
        "feat/throw-fallback-main",
        &FinishOptions::default(),
    )
    .expect("taking main's side reports branch loss rather than refusing");
    assert!(
        done_main
            .lost
            .iter()
            .any(|l| l.side == "branch"
                && l.sample.iter().any(|s| s.contains("subscription.created"))),
        "{:?}",
        done_main.lost
    );
}
