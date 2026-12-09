mod common;

use common::TestRepo;
use gitgo_merge::Policy;
use gitgo_merge::policy::{DEFAULT_CO_AUTHOR_TRAILER, append_co_author_trailer};
use gitgo_merge::resolve::{self, FinishOptions, Prepared};
use gitgo_merge::train::{self, Outcome, TrainOptions};

#[test]
fn train_appends_gitgo_co_author_by_default_and_respects_opt_out() {
    let mut t = TestRepo::new();
    t.write("base.txt", "base\n");
    t.commit("init");

    // Diverge `feat/a` and `main` so the train produces a true merge commit.
    t.branch("feat/a");
    t.write("a.txt", "feature a\n");
    t.commit("feat: add a\n\nCo-authored-by: Alice <alice@example.com>");

    t.checkout("main");
    t.write("main.txt", "main work\n");
    t.commit("chore: main update");

    // Default policy appends the verified gitgo-hq[bot] co-author trailer.
    let report = train::run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let merged = report
        .branches
        .iter()
        .find(|b| b.branch == "feat/a")
        .expect("feat/a result");
    let Outcome::Merged {
        commit,
        fast_forward: false,
    } = &merged.outcome
    else {
        panic!("expected non-ff merge commit, got {:?}", merged.outcome);
    };
    let merge_msg = t.git(&["log", "-1", "--format=%B", commit.as_str()]);
    assert!(
        merge_msg.contains(DEFAULT_CO_AUTHOR_TRAILER),
        "expected default co-author trailer in merge commit:\n{merge_msg}"
    );
    assert_eq!(
        merge_msg.matches(DEFAULT_CO_AUTHOR_TRAILER).count(),
        1,
        "trailer must appear exactly once:\n{merge_msg}"
    );
    // Joined directly to the Gitgo-Tip trailer block (no blank line between trailers).
    assert!(
        merge_msg.contains(&format!("\n{DEFAULT_CO_AUTHOR_TRAILER}")),
        "expected trailer joined to trailer block:\n{merge_msg}"
    );
    assert!(
        !merge_msg.contains(&format!("\n\n{DEFAULT_CO_AUTHOR_TRAILER}")),
        "unexpected blank line before trailer:\n{merge_msg}"
    );
    // Human Co-authored-by on the merged branch commit is preserved verbatim in history.
    let branch_msg = t.git(&["log", "-1", "--format=%B", "feat/a"]);
    assert!(
        branch_msg.contains("Co-authored-by: Alice <alice@example.com>"),
        "human co-author must be preserved:\n{branch_msg}"
    );

    // Opt-out (`co_author: None`) omits the trailer on the next merge commit.
    t.branch("feat/b");
    t.write("b.txt", "feature b\n");
    t.commit("feat: add b");

    t.checkout("main");
    t.write("main2.txt", "main work 2\n");
    t.commit("chore: second main update");

    let opt_out = Policy {
        co_author: None,
        ..Policy::default()
    };
    let report2 = train::run(&t.repo(), &opt_out, &TrainOptions::default()).unwrap();
    let merged2 = report2
        .branches
        .iter()
        .find(|b| b.branch == "feat/b")
        .expect("feat/b result");
    let Outcome::Merged {
        commit: commit2,
        fast_forward: false,
    } = &merged2.outcome
    else {
        panic!("expected non-ff merge commit, got {:?}", merged2.outcome);
    };
    let merge_msg2 = t.git(&["log", "-1", "--format=%B", commit2.as_str()]);
    assert!(
        !merge_msg2.contains("Co-authored-by:"),
        "opt-out merge commit must omit Co-authored-by:\n{merge_msg2}"
    );
}

#[test]
fn resolve_finish_appends_co_author_without_duplication_and_respects_opt_out() {
    let mut t = TestRepo::new();
    t.write("shared.txt", "line1\n");
    t.commit("init");

    t.branch("feat/conflict");
    t.write("shared.txt", "line1\nfrom-branch\n");
    t.commit("feat: branch line");

    t.checkout("main");
    t.write("shared.txt", "line1\nfrom-main\n");
    t.commit("chore: main line");

    let repo = t.repo();
    let policy = Policy::default();

    // First conflict resolution.
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy, "feat/conflict", "cli", false).unwrap()
    else {
        panic!("expected conflict job");
    };
    std::fs::write(
        job.work_dir().join("shared.txt"),
        "line1\nfrom-main\nfrom-branch\n",
    )
    .unwrap();
    let first =
        resolve::finish(&repo, &policy, "feat/conflict", &FinishOptions::default()).unwrap();
    let msg1 = t.git(&["log", "-1", "--format=%B", first.commit.as_str()]);
    assert_eq!(
        msg1.matches(DEFAULT_CO_AUTHOR_TRAILER).count(),
        1,
        "resolution commit must carry gitgo co-author once:\n{msg1}"
    );

    // Target moves again with another conflict on the same file; re-resolving on top of the
    // prior resolution commit must still emit the trailer exactly once.
    t.write("shared.txt", "line1\nfrom-main\nfrom-main-2\n");
    t.commit("chore: main line 2");

    let Prepared::Job { job: job2 } =
        resolve::prepare(&repo, &policy, "feat/conflict", "cli", false).unwrap()
    else {
        panic!("expected second conflict job");
    };
    std::fs::write(
        job2.work_dir().join("shared.txt"),
        "line1\nfrom-main\nfrom-main-2\nfrom-branch\n",
    )
    .unwrap();
    let second =
        resolve::finish(&repo, &policy, "feat/conflict", &FinishOptions::default()).unwrap();
    let msg2 = t.git(&["log", "-1", "--format=%B", second.commit.as_str()]);
    assert_eq!(
        msg2.matches(DEFAULT_CO_AUTHOR_TRAILER).count(),
        1,
        "chained resolution commit must never duplicate trailer:\n{msg2}"
    );

    // Opt-out via Policy { co_author: None } omits the trailer on redo resolution.
    let opt_out = Policy {
        co_author: None,
        ..Policy::default()
    };
    let Prepared::Job { job: job3 } =
        resolve::redo(&repo, &opt_out, "feat/conflict", "cli", true).unwrap()
    else {
        panic!("expected redo conflict job");
    };
    std::fs::write(
        job3.work_dir().join("shared.txt"),
        "line1\nfrom-main\nfrom-main-2\nfrom-branch\n",
    )
    .unwrap();
    let third =
        resolve::finish(&repo, &opt_out, "feat/conflict", &FinishOptions::default()).unwrap();
    let msg3 = t.git(&["log", "-1", "--format=%B", third.commit.as_str()]);
    assert!(
        !msg3.contains("Co-authored-by:"),
        "opt-out resolution commit must omit Co-authored-by:\n{msg3}"
    );
}

#[test]
fn append_co_author_trailer_preserves_humans_and_deduplicates() {
    let base = "feat: implement parser\n\nCo-authored-by: Alice <alice@example.com>\n";
    let once = append_co_author_trailer(base, DEFAULT_CO_AUTHOR_TRAILER);
    assert!(once.contains("Co-authored-by: Alice <alice@example.com>"));
    assert_eq!(once.matches(DEFAULT_CO_AUTHOR_TRAILER).count(), 1);
    let twice = append_co_author_trailer(&once, DEFAULT_CO_AUTHOR_TRAILER);
    assert_eq!(once, twice);
}
