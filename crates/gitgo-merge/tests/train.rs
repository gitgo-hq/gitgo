//! The merge train end to end on real repositories.

mod common;

use std::time::Duration;

use common::{TestRepo, seeded};
use gitgo_merge::holds::{Hold, Holds};
use gitgo_merge::sides::GREP_TIMEOUT_HOOK;
use gitgo_merge::train::{
    FILTER_TEST_HOOK, Outcome, SIDES_UNCHECKED, TargetMove, TrainOptions, TrainReport, UNCHECKED,
    run, run_check,
};
use gitgo_merge::{Error, Oid, Policy};

fn policy() -> Policy {
    Policy::default()
}

/// Runs the train from a bare clone of `t`, so `main` is not checked out.
fn bare(t: &TestRepo) -> TestRepo {
    let mut b = TestRepo::new();
    std::fs::remove_dir_all(&b.dir).unwrap();
    let src = t.path().to_string_lossy().into_owned();
    let dst = b.dir.to_string_lossy().into_owned();
    let out = std::process::Command::new("git")
        .args(["clone", "-q", "--bare", "--no-local", &src, &dst])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    b.clock = t.clock;
    b
}

fn outcome<'a>(r: &'a TrainReport, branch: &str) -> &'a Outcome {
    &r.branches
        .iter()
        .find(|b| b.branch == branch)
        .unwrap_or_else(|| panic!("{branch} not in report: {:#?}", r.branches))
        .outcome
}

fn held_reason(r: &TrainReport, branch: &str) -> String {
    match outcome(r, branch) {
        Outcome::Held { reason } => reason.clone(),
        other => panic!("{branch}: expected held, got {other:?}\n{:#?}", r.branches),
    }
}

fn moved_to(r: &TrainReport) -> Oid {
    match &r.target_move {
        TargetMove::Moved { to, .. } => to.clone(),
        other => panic!("target did not move: {other:?}\n{:#?}", r.branches),
    }
}

fn opts() -> TrainOptions {
    TrainOptions {
        update_checkout: true,
        ..TrainOptions::default()
    }
}

#[test]
fn merges_clean_branches_in_order_and_moves_main_by_cas() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("add a");
    t.checkout("main");
    t.branch("feat/b");
    t.write("b.txt", "b\n");
    t.commit("add b");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("main moves");
    let mut b = bare(&t);
    let repo = b.repo();
    let before = b.tip("main");
    let r = run(&repo, &policy(), &opts()).unwrap();
    let to = moved_to(&r);
    assert!(matches!(
        outcome(&r, "feat/a"),
        Outcome::Merged {
            fast_forward: false,
            ..
        }
    ));
    assert!(matches!(outcome(&r, "feat/b"), Outcome::Merged { .. }));
    assert_eq!(b.tip("main"), to);
    // First parent chain leads back to the old main; both tips are in.
    assert!(repo.is_ancestor(&before, &to).unwrap());
    assert!(repo.is_ancestor(&b.tip("feat/a"), &to).unwrap());
    assert!(repo.is_ancestor(&b.tip("feat/b"), &to).unwrap());
    let first_parent = b.git(&["rev-list", "--first-parent", "-n", "3", "main"]);
    assert!(first_parent.lines().any(|l| l == before.as_str()));
    // A second run has nothing to do.
    let again = run(&repo, &policy(), &opts()).unwrap();
    assert_eq!(again.target_move, TargetMove::Unchanged);
    assert!(matches!(outcome(&again, "feat/a"), Outcome::AlreadyMerged));
}

#[test]
fn fast_forwards_when_branch_contains_main() {
    let mut t = seeded();
    t.branch("feat/ff");
    t.write("ff.txt", "x\n");
    t.commit("ff");
    let mut b = bare(&t);
    let r = run(&b.repo(), &policy(), &opts()).unwrap();
    assert!(matches!(
        outcome(&r, "feat/ff"),
        Outcome::Merged {
            fast_forward: true,
            ..
        }
    ));
    assert_eq!(b.tip("main"), b.tip("feat/ff"));
}

#[test]
fn conflict_with_main_holds_at_that_tip_and_retries_a_new_tip() {
    let mut t = seeded();
    t.branch("feat/c");
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("branch edit");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main edit");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(held_reason(&r, "feat/c").contains("conflicts with main: base.txt"));
    // Held at that tip: the next run skips it.
    let r2 = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r2, "feat/c"), Outcome::Skipped { reason } if reason.starts_with("held:"))
    );
    // The owner merges main in and resolves: a new tip is tried again.
    t.checkout("feat/c");
    let _ = t.git_raw(&["merge", "-q", "main"]);
    t.write("base.txt", "one\nMAIN and BRANCH\nthree\n");
    t.commit("resolve");
    t.checkout("main");
    let r3 = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r3, "feat/c"), Outcome::Merged { .. }),
        "{:#?}",
        r3.branches
    );
    // The automatic hold is gone once merged.
    let holds = Holds::load(&t.repo()).unwrap().branches;
    assert!(holds.is_empty(), "{holds:?}");
}

#[test]
fn conflict_only_with_an_earlier_branch_in_the_run_is_deferred() {
    let mut t = seeded();
    t.branch("feat/first");
    t.write("new.txt", "first\n");
    t.commit("first");
    t.checkout("main");
    t.branch("feat/second");
    t.write("new.txt", "second\n");
    t.commit("second");
    t.checkout("main");
    let mut b = bare(&t);
    let r = run(&b.repo(), &policy(), &opts()).unwrap();
    assert!(matches!(outcome(&r, "feat/first"), Outcome::Merged { .. }));
    assert!(
        matches!(outcome(&r, "feat/second"), Outcome::Deferred { reason } if reason.contains("earlier in this run")),
        "{:#?}",
        r.branches
    );
    // Next run: now it conflicts with main itself, so it is held.
    let r2 = run(&b.repo(), &policy(), &opts()).unwrap();
    assert!(held_reason(&r2, "feat/second").starts_with("conflicts with main"));
    let _ = b.tip("main");
}

#[test]
fn excluded_draft_and_manually_held_branches_are_skipped() {
    let mut t = seeded();
    for (name, subject) in [
        ("wip/thing", "ok"),
        ("backup-old", "ok"),
        ("feat/draft", "fixup! base"),
        ("feat/held", "ok"),
    ] {
        t.checkout("main");
        t.branch(name);
        t.write(&format!("{}.txt", name.replace('/', "_")), "x\n");
        t.commit(subject);
    }
    t.checkout("main");
    let repo = t.repo();
    Holds::hold(&repo, "feat/held", "waiting for review").unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    for b in ["wip/thing", "backup-old", "feat/draft", "feat/held"] {
        assert!(
            matches!(outcome(&r, b), Outcome::Skipped { .. }),
            "{b}: {:?}",
            outcome(&r, b)
        );
    }
    assert_eq!(r.target_move, TargetMove::Unchanged);
    // A manual hold survives new commits.
    t.checkout("feat/held");
    t.write("more.txt", "y\n");
    t.commit("more");
    t.checkout("main");
    let r2 = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(outcome(&r2, "feat/held"), Outcome::Skipped { .. }));
    assert!(Holds::release(&repo, "feat/held").unwrap());
    let r3 = run(&repo, &policy(), &opts()).unwrap();
    assert!(matches!(outcome(&r3, "feat/held"), Outcome::Merged { .. }));
}

#[test]
fn a_branch_carrying_a_held_branchs_commits_is_skipped() {
    let mut t = seeded();
    t.branch("feat/held");
    t.write("held.txt", "under review\n");
    t.commit("held work");
    t.branch("feat/on-top");
    t.write("top.txt", "x\n");
    t.commit("built on held");
    t.checkout("main");
    let repo = t.repo();
    Holds::hold(&repo, "feat/held", "legal review").unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    match outcome(&r, "feat/on-top") {
        Outcome::Skipped { reason } => assert!(reason.contains("feat/held"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.target_move, TargetMove::Unchanged);
}

#[test]
fn stale_fork_is_held() {
    let mut t = TestRepo::new();
    t.clock = gitgo_merge::now() - 30 * 86_400;
    t.write("a.txt", "a\n");
    t.commit("old base");
    t.branch("feat/old");
    t.write("b.txt", "b\n");
    t.commit("old work");
    t.checkout("main");
    t.clock = gitgo_merge::now() - 20 * 86_400;
    t.write("c.txt", "c\n");
    t.commit("main moves on, 20 days ago");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(held_reason(&r, "feat/old").starts_with("stale:"));
    let mut p = policy();
    p.stale_days = None;
    Holds::update(&t.repo(), |h| h.branches.clear()).unwrap();
    let r2 = run(&t.repo(), &p, &opts()).unwrap();
    assert!(matches!(outcome(&r2, "feat/old"), Outcome::Merged { .. }));
}

#[test]
fn settling_tip_is_deferred() {
    let mut t = seeded();
    t.branch("feat/fresh");
    // Each git call moves the test clock a minute on: a few minutes ago.
    t.clock = gitgo_merge::now() - 300;
    t.write("f.txt", "x\n");
    t.commit("just now");
    t.checkout("main");
    let mut p = policy();
    p.settle_secs = 600;
    let r = run(&t.repo(), &p, &opts()).unwrap();
    assert!(matches!(
        outcome(&r, "feat/fresh"),
        Outcome::Deferred { .. }
    ));
}

#[test]
fn dirty_checked_out_main_is_never_moved_under_the_user() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("main");
    let before = t.tip("main");
    // Uncommitted work in the checkout that has main.
    t.write("base.txt", "one\ntwo\nthree\nlocal edit\n");
    let status_before = t.git(&["status", "--porcelain"]);
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { parked, why, .. } => {
            assert_eq!(parked, "refs/gitgo/train/main");
            assert!(why.contains("uncommitted"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    // Not on main: "ready", never "merged", in what a program reads.
    assert!(
        matches!(outcome(&r, "feat/a"), Outcome::Ready { .. }),
        "{r:#?}"
    );
    assert_eq!(
        t.tip("main"),
        before,
        "main must not move under a dirty checkout"
    );
    assert_eq!(t.git(&["status", "--porcelain"]), status_before);
    assert_eq!(t.read("base.txt"), "one\ntwo\nthree\nlocal edit\n");
}

#[test]
fn clean_checked_out_main_is_fast_forwarded_with_its_files() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    let to = moved_to(&r);
    assert_eq!(t.tip("main"), to);
    // Index and files moved with the ref: nothing looks reverted.
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert_eq!(t.read("a.txt"), "a\n");
}

#[test]
fn dry_run_writes_nothing() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    t.branch("feat/conflict");
    t.write("base.txt", "x\n");
    t.commit("x");
    t.checkout("main");
    t.write("base.txt", "y\n");
    t.commit("y");
    let before = t.tip("main");
    let o = TrainOptions {
        dry_run: true,
        ..opts()
    };
    let r = run(&t.repo(), &policy(), &o).unwrap();
    assert!(matches!(
        r.target_move,
        TargetMove::Moved { dry_run: true, .. }
    ));
    assert_eq!(t.tip("main"), before);
    assert!(
        Holds::load(&t.repo()).unwrap().branches.is_empty(),
        "dry run records no holds"
    );
}

// ---- gates -------------------------------------------------------------

fn gate_case(setup: impl FnOnce(&mut TestRepo)) -> (TestRepo, TrainReport) {
    let mut t = seeded();
    t.branch("feat/x");
    setup(&mut t);
    t.checkout("main");
    t.write("m.txt", "main moved\n");
    t.commit("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    (t, r)
}

#[test]
fn gate_blocks_credentials() {
    let (_t, r) = gate_case(|t| {
        t.write("config/.env.production", "KEY=1\n");
        let pem = format!("{}PRIVATE KEY-----\n", "-----BEGIN ");
        t.write("deploy/server.pem", &pem);
        t.write(".env.example", "KEY=\n");
        t.commit("oops");
    });
    let reason = held_reason(&r, "feat/x");
    assert!(reason.contains("secret_path"), "{reason}");
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    let paths: Vec<_> = b.problems.iter().filter_map(|p| p.path.clone()).collect();
    assert!(paths.contains(&"config/.env.production".into()));
    assert!(!paths.contains(&".env.example".into()), "{paths:?}");
}

#[test]
fn gate_blocks_credentials_inside_ordinary_files() {
    let (_t, r) = gate_case(|t| {
        // Built at run time so the test file itself holds no key-shaped text.
        let key = format!("AKIA{}", "Z7Q2W8E4R6T1Y3U5");
        t.write("src/config.rs", &format!("const AWS: &str = \"{key}\";\n"));
        let placeholder = format!("sk_live_{}", "x".repeat(25));
        t.write(
            "src/placeholder.rs",
            &format!("const KEY: &str = \"{placeholder}\";\n"),
        );
        t.commit("hardcode a key");
    });
    let reason = held_reason(&r, "feat/x");
    assert!(
        reason.contains("secret_content") && reason.contains("src/config.rs"),
        "{reason}"
    );
    assert!(!reason.contains("placeholder"), "{reason}");
}

#[test]
fn gate_blocks_committed_conflict_markers() {
    let (_t, r) = gate_case(|t| {
        t.write(
            "x.txt",
            "a\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> other\n",
        );
        t.commit("committed a conflict");
    });
    assert!(held_reason(&r, "feat/x").contains("conflict_markers"));
}

#[test]
fn gate_ignores_a_lone_separator_line() {
    let (_t, r) = gate_case(|t| {
        t.write("README.rst", "Title\n=======\n\ntext\n");
        t.commit("docs");
    });
    assert!(matches!(outcome(&r, "feat/x"), Outcome::Merged { .. }));
}

#[test]
fn gate_blocks_mass_delete() {
    let mut t = seeded();
    for i in 0..310 {
        t.write(&format!("many/{i}.txt"), "x\n");
    }
    t.commit("many");
    t.branch("feat/x");
    t.rm("many");
    t.commit("delete all");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(held_reason(&r, "feat/x").contains("mass_delete"));
}

#[test]
fn gate_blocks_node_modules_and_large_files() {
    let mut p = policy();
    p.max_file_bytes = 1000;
    let mut t = seeded();
    t.branch("feat/x");
    t.write(
        "web/node_modules/left-pad/index.js",
        "module.exports = 1;\n",
    );
    t.write("big.bin", &"x".repeat(2000));
    t.commit("junk");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    let r = run(&t.repo(), &p, &opts()).unwrap();
    let reason = held_reason(&r, "feat/x");
    assert!(
        reason.contains("node_modules") && reason.contains("too_large"),
        "{reason}"
    );
}

/// Two branches each add `mod billing;` at different places in lib.rs: git
/// merges cleanly, rustc then fails (E0428). Same for a route registered
/// twice (axum panics at startup).
#[test]
fn gate_blocks_duplicate_rust_items_from_two_branches() {
    let mut t = TestRepo::new();
    t.write("src/lib.rs", "mod a;\n\nmod b;\n\nmod c;\n");
    t.write("src/api.rs", "fn app() -> Router {\n    Router::new()\n        .route(\"/a\", get(a))\n        .route(\"/b\", get(b))\n}\n");
    t.commit("base");
    t.branch("feat/one");
    t.write("src/lib.rs", "mod a;\nmod billing;\n\nmod b;\n\nmod c;\n");
    t.write("src/api.rs", "fn app() -> Router {\n    Router::new()\n        .route(\"/billing\", get(billing))\n        .route(\"/a\", get(a))\n        .route(\"/b\", get(b))\n}\n");
    t.commit("billing one");
    t.checkout("main");
    t.branch("feat/two");
    t.write("src/lib.rs", "mod a;\n\nmod b;\n\nmod c;\nmod billing;\n");
    t.write("src/api.rs", "fn app() -> Router {\n    Router::new()\n        .route(\"/a\", get(a))\n        .route(\"/b\", get(b))\n        .route(\"/billing\", get(billing))\n}\n");
    t.commit("billing two");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/one"), Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
    let reason = held_reason(&r, "feat/two");
    assert!(reason.contains("duplicate_line"), "{reason}");
    assert!(
        reason.contains("mod billing;") || reason.contains("/billing"),
        "{reason}"
    );
}

#[test]
fn gate_blocks_duplicate_cargo_dependency() {
    let mut t = TestRepo::new();
    t.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\ntokio = \"1\"\nzstd = \"0.13\"\n",
    );
    t.commit("base");
    t.branch("feat/one");
    t.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\n\n[dependencies]\nregex = \"1\"\nserde = \"1\"\ntokio = \"1\"\nzstd = \"0.13\"\n",
    );
    t.commit("regex one");
    t.checkout("main");
    t.branch("feat/two");
    t.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\ntokio = \"1\"\nzstd = \"0.13\"\nregex = \"1.11\"\n",
    );
    t.commit("regex two");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    let reason = held_reason(&r, "feat/two");
    assert!(
        reason.contains("duplicate_key") && reason.contains("regex"),
        "{reason}"
    );
}

/// Two branches each take migration 1030: sqlx refuses to start.
#[test]
fn gate_blocks_migration_number_collision() {
    let mut t = TestRepo::new();
    t.write("crates/db/migrations/1029_init.sql", "create table a ();\n");
    t.commit("base");
    t.branch("feat/one");
    t.write(
        "crates/db/migrations/1030_push_checks.sql",
        "create table b ();\n",
    );
    t.commit("one");
    t.checkout("main");
    t.branch("feat/two");
    t.write(
        "crates/db/migrations/1030_repo_picker.sql",
        "create table c ();\n",
    );
    t.commit("two");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(matches!(outcome(&r, "feat/one"), Outcome::Merged { .. }));
    let reason = held_reason(&r, "feat/two");
    assert!(
        reason.contains("migration_number") && reason.contains("1030"),
        "{reason}"
    );
}

#[test]
fn gate_allows_up_and_down_migration_pairs() {
    let (_t, r) = gate_case(|t| {
        t.write("migrations/0002_x.up.sql", "a\n");
        t.write("migrations/0002_x.down.sql", "b\n");
        t.commit("pair");
    });
    assert!(
        matches!(outcome(&r, "feat/x"), Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
}

#[test]
fn gate_blocks_case_only_collisions() {
    let mut t = seeded();
    t.branch("feat/one");
    t.write("docs/Readme.md", "a\n");
    t.commit("one");
    t.checkout("main");
    t.branch("feat/two");
    t.write("docs/README.md", "b\n");
    t.commit("two");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(held_reason(&r, "feat/two").contains("case_collision"));
}

#[test]
fn gate_blocks_symlink_out_of_the_repository() {
    let (_t, r) = gate_case(|t| {
        std::os::unix::fs::symlink("../../../etc/passwd", t.path().join("link")).unwrap();
        std::os::unix::fs::symlink("base.txt", t.path().join("ok-link")).unwrap();
        t.commit("links");
    });
    let reason = held_reason(&r, "feat/x");
    assert!(
        reason.contains("symlink_escape") && reason.contains("(link)"),
        "{reason}"
    );
    assert!(!reason.contains("ok-link"), "{reason}");
}

#[test]
fn union_merge_driver_is_reported() {
    // Top-level `.gitattributes` is held as a top-level dotfile (`ci_change`,
    // Build AL R3-4) while still reporting `merge_attribute`.
    let (_t, r) = gate_case(|t| {
        t.write(".gitattributes", "*.txt merge=union\n");
        t.commit("attrs");
    });
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    assert!(matches!(b.outcome, Outcome::Held { .. }), "{b:#?}");
    assert!(
        b.problems.iter().any(|p| p.code == "ci_change"),
        "{:?}",
        b.problems
    );
    assert!(
        b.problems.iter().any(|p| p.code == "merge_attribute"),
        "{:?}",
        b.problems
    );
    // In a subdirectory (or with `--allow-ci`), the branch merges and still
    // reports `merge_attribute`.
    let (_t, r) = gate_case(|t| {
        t.write("src/.gitattributes", "*.txt merge=union\n");
        t.commit("sub attrs");
    });
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    assert!(matches!(b.outcome, Outcome::Merged { .. }), "{b:#?}");
    assert!(
        b.problems.iter().any(|p| p.code == "merge_attribute"),
        "{:?}",
        b.problems
    );
}

// ---- drop check ----------------------------------------------------------

/// The way work is lost without a conflict: the branch merges main in and
/// "resolves" by keeping its own side, so main's new lines vanish from the
/// branch; merging the branch into main is then clean and deletes them.
#[test]
fn drop_check_holds_a_branch_whose_merge_dropped_mains_lines() {
    let mut t = seeded();
    t.branch("feat/agent");
    t.write("shared.txt", "fn alpha() { println!(\"alpha function body\"); }\nfn beta() { println!(\"beta, rewritten by the agent\"); }\nfn gamma() { println!(\"gamma function body\"); }\n");
    t.commit("agent edits beta");
    t.checkout("main");
    t.write("shared.txt", "fn alpha() { println!(\"alpha function body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\nfn delta() { println!(\"delta landed by another branch\"); }\n");
    t.write(
        "base.txt",
        "one\ntwo\nthree\nfour: landed by another branch on main\n",
    );
    t.commit("other branch landed delta");
    t.checkout("feat/agent");
    // Merge main, keep "ours" for everything: delta and the base.txt line are
    // silently thrown away inside the merge commit.
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "-s", "ours", "main"]);
    t.git(&["commit", "-q", "-m", "Merge main into feat/agent"]);
    t.checkout("main");
    // git itself sees nothing wrong:
    let plain = t.git_raw(&["merge-tree", "--write-tree", "main", "feat/agent"]);
    assert!(plain.status.success());
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    let reason = held_reason(&r, "feat/agent");
    assert!(reason.starts_with("drops "), "{reason}");
    let b = r
        .branches
        .iter()
        .find(|b| b.branch == "feat/agent")
        .unwrap();
    let report = b.dropped.as_ref().unwrap();
    let paths: Vec<_> = report.files.iter().map(|f| f.path.as_str()).collect();
    assert!(
        paths.contains(&"shared.txt") && paths.contains(&"base.txt"),
        "{paths:?}"
    );
    assert!(
        report
            .files
            .iter()
            .any(|f| f.sample.iter().any(|l| l.contains("delta landed")))
    );
    assert_eq!(report.suspects.len(), 1);
    // The edited beta line is the branch's own change, not a drop.
    assert!(
        !report
            .files
            .iter()
            .any(|f| f.sample.iter().any(|l| l.contains("beta function body")))
    );
}

#[test]
fn deliberate_deletion_in_an_ordinary_commit_is_not_a_drop() {
    let mut t = seeded();
    t.branch("feat/cleanup");
    t.write("shared.txt", "fn alpha() { println!(\"alpha function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\n");
    t.commit("remove beta on purpose");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    t.checkout("feat/cleanup");
    t.git(&["merge", "-q", "--no-edit", "main"]);
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/cleanup"), Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
}

#[test]
fn moved_code_is_not_a_drop() {
    let mut t = seeded();
    t.branch("feat/move");
    t.write("x.txt", "x\n");
    t.commit("own work");
    t.checkout("main");
    t.write("shared.txt", "fn alpha() { println!(\"alpha function body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\nfn delta() { println!(\"delta landed by another branch\"); }\n");
    t.commit("delta lands");
    t.checkout("feat/move");
    // The merge resolution moves delta to another file.
    let _ = t.git_raw(&["merge", "-q", "--no-commit", "main"]);
    t.write("shared.txt", "fn alpha() { println!(\"alpha function body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\n");
    t.write(
        "delta.rs",
        "fn delta() { println!(\"delta landed by another branch\"); }\n",
    );
    t.commit("merge main, move delta");
    t.checkout("main");
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(
        matches!(outcome(&r, "feat/move"), Outcome::Merged { .. }),
        "{:#?}",
        r.branches
    );
}

// ---- check command and bisection ----------------------------------------

#[test]
fn bisection_holds_only_the_branch_that_breaks_the_check() {
    let mut t = seeded();
    for name in ["feat/a", "feat/b", "feat/c", "feat/d", "feat/e"] {
        t.checkout("main");
        t.branch(name);
        t.write(&format!("{}.txt", name.replace('/', "_")), "fine\n");
        if name == "feat/d" {
            t.write("BROKEN", "this breaks the build\n");
        }
        t.commit(name);
    }
    t.checkout("main");
    let mut b = bare(&t);
    let o = TrainOptions {
        check: Some("test ! -e BROKEN".into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    assert!(held_reason(&r, "feat/d").contains("fails once it is merged"));
    for name in ["feat/a", "feat/b", "feat/c", "feat/e"] {
        assert!(
            matches!(outcome(&r, name), Outcome::Merged { .. }),
            "{name}: {:#?}",
            r.branches
        );
    }
    let to = moved_to(&r);
    let repo = b.repo();
    assert!(!repo.is_ancestor(&b.tip("feat/d"), &to).unwrap());
    // 1 full run + 1 target check + log2 bisection + 2 to confirm the
    // culprit + 1 rerun.
    assert!(r.checks_run <= 9, "{}", r.checks_run);
}

#[test]
fn a_target_that_fails_the_check_blames_no_branch() {
    let mut t = seeded();
    t.write("BROKEN", "main itself is broken\n");
    t.commit("break main");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("m");
    let mut b = bare(&t);
    let before = b.tip("main");
    let o = TrainOptions {
        check: Some("test ! -e BROKEN".into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    assert!(matches!(r.target_move, TargetMove::TargetFailsCheck { .. }));
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Deferred { .. }));
    assert_eq!(b.tip("main"), before);
    let holds = Holds::load(&b.repo()).unwrap().branches;
    assert!(holds.is_empty(), "{holds:?}");
}

// ---- races -----------------------------------------------------------------

#[test]
fn cas_refuses_when_main_moved() {
    let mut t = seeded();
    let repo = t.repo();
    let main = t.tip("main");
    t.write("z.txt", "z\n");
    let other = t.commit("someone else moves main");
    // Someone else moved main after we read it: our CAS from the old tip fails.
    assert!(
        !repo
            .update_ref_cas("refs/heads/main", &main, Some(&main), "x")
            .unwrap()
    );
    assert_eq!(t.tip("main"), other);
    // Creating a ref that exists fails too.
    assert!(
        !repo
            .update_ref_cas("refs/heads/main", &main, None, "x")
            .unwrap()
    );
}

#[test]
fn branch_name_cannot_be_an_option_or_escape_refs() {
    let t = seeded();
    let repo = t.repo();
    assert!(gitgo_merge::git::branch_ref("--upload-pack=evil").is_err());
    assert!(gitgo_merge::git::branch_ref("HEAD").is_err());
    assert!(gitgo_merge::git::branch_ref("feat/ok-name").is_ok());
    assert!(gitgo_merge::git::branch_ref("a/../../HEAD").is_err());
    assert!(repo.commit("--all").is_err());
}

// ---- a checkout that switches branch while the target moves -----------------

/// A filter on `*.txt` that passes content through and, once armed, switches
/// the main checkout's HEAD to `other` while git runs it: `on` is `clean`
/// (a status reads the files) or `smudge` (a checkout writes them). Returns
/// the file that arms it, once. The train runs no filter from the
/// repository's config; a debug build runs the one [`FILTER_TEST_HOOK`]
/// names, as slow as an LFS download can be.
fn switch_head_in_filter(t: &mut TestRepo, on: &str) -> std::path::PathBuf {
    let git_dir = t.path().join(".git");
    let arm = git_dir.join("switch-armed");
    let script = git_dir.join("switch-filter.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$1\" = {on} ] && rm \"{arm}\" 2>/dev/null; then\n  git --git-dir=\"{gd}\" symbolic-ref HEAD refs/heads/other\nfi\nexec cat\n",
            arm = arm.display(),
            gd = git_dir.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let cmd = |what: &str| format!("\"{}\" {what}", script.display());
    t.git(&["config", "filter.sw.clean", &cmd("clean")]);
    t.git(&["config", "filter.sw.smudge", &cmd("smudge")]);
    std::fs::write(git_dir.join(FILTER_TEST_HOOK), "sw\n").unwrap();
    t.write(".gitattributes", "*.txt filter=sw\n");
    t.commit("attributes");
    arm
}

/// `main` checked out and clean, `other` at the same commit, `feat/a` one
/// commit ahead, and an automatic hold on `feat/a` that this run judges
/// again (kept unless `main` moves).
fn switch_case(on: &str) -> (TestRepo, std::path::PathBuf, Oid) {
    let mut t = seeded();
    let arm = switch_head_in_filter(&mut t, on);
    t.git(&["branch", "other"]);
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    let tip = t.commit("a");
    t.checkout("main");
    let from = t.tip("main");
    Holds::update(&t.repo(), |h| {
        h.branches.insert(
            "feat/a".into(),
            Hold {
                reason: "stale: judged again each run".into(),
                manual: false,
                tip: Some(tip),
                target: Some(from.clone()),
                at: 0,
            },
        );
    })
    .unwrap();
    (t, arm, from)
}

// The switch lands while the train reads the checkout's status (a slow
// clean filter): HEAD then names `other`, at the same commit as `main`.
// Before, the fast-forward moved `other`, the report said `moved` and the
// hold was cleared.
#[test]
fn a_checkout_that_switches_branch_before_the_fast_forward_moves_nothing() {
    let (mut t, arm, from) = switch_case("clean");
    // The status must hash `base.txt` again, through the filter.
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(t.path().join("base.txt"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    std::fs::write(&arm, "").unwrap();
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(!arm.exists(), "the filter never ran");
    match &r.target_move {
        TargetMove::Parked { why, .. } => {
            assert!(why.contains("switched from main to other"), "{why}");
        }
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert!(
        matches!(outcome(&r, "feat/a"), Outcome::Ready { .. }),
        "{r:#?}"
    );
    assert_eq!(t.tip("main"), from);
    assert_eq!(t.tip("other"), from);
    assert!(!t.path().join("a.txt").exists());
    assert!(
        Holds::load(&t.repo())
            .unwrap()
            .branches
            .contains_key("feat/a")
    );
}

// The switch lands while `git merge --ff-only` writes the files (a smudge
// filter): git then fast-forwards `other` instead of `main`. It is put
// back, files and all, and the report says nothing moved.
#[test]
fn a_branch_switched_to_during_the_fast_forward_is_put_back() {
    let (mut t, arm, from) = switch_case("smudge");
    std::fs::write(&arm, "").unwrap();
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    assert!(!arm.exists(), "the filter never ran");
    match &r.target_move {
        TargetMove::Parked { why, .. } => {
            assert!(why.contains("switched to other"), "{why}");
            assert!(why.contains("put back"), "{why}");
        }
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert!(
        matches!(outcome(&r, "feat/a"), Outcome::Ready { .. }),
        "{r:#?}"
    );
    assert_eq!(t.tip("main"), from);
    assert_eq!(t.tip("other"), from);
    // The user's switch stays; the checkout is `other` as it was.
    assert_eq!(t.git(&["symbolic-ref", "HEAD"]), "refs/heads/other");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert!(!t.path().join("a.txt").exists());
    assert!(
        Holds::load(&t.repo())
            .unwrap()
            .branches
            .contains_key("feat/a")
    );
}

// ---- checks that cannot finish ---------------------------------------------

// The search for names one side removed and the other uses runs out of
// time: before, a warning, and a merge that refers to a name nothing
// defines landed.
#[test]
fn a_name_search_that_runs_out_of_time_defers_the_branch() {
    let mut t = seeded();
    t.write("lib.rs", "pub fn helper() -> u32 {\n    1\n}\n");
    t.commit("helper");
    t.branch("feat/use");
    t.write(
        "app.rs",
        "fn main() {\n    let x = helper();\n    println!(\"{x}\");\n}\n",
    );
    t.commit("use helper");
    t.checkout("main");
    t.write("lib.rs", "pub fn assist() -> u32 {\n    1\n}\n");
    t.commit("rename helper");
    let mut b = bare(&t);
    let repo = b.repo();
    let before = b.tip("main");
    let hook = repo.common_dir().join(GREP_TIMEOUT_HOOK);
    std::fs::write(&hook, "").unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    match outcome(&r, "feat/use") {
        Outcome::Deferred { reason } => {
            assert!(reason.starts_with(SIDES_UNCHECKED), "{reason}");
        }
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert!(outcome(&r, "feat/use").needs_attention());
    assert_eq!(r.target_move, TargetMove::Unchanged);
    assert_eq!(b.tip("main"), before);
    // With time to search, the next run finds the name nothing defines.
    std::fs::remove_file(&hook).unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    assert!(
        held_reason(&r, "feat/use").contains("dangling_reference"),
        "{r:#?}"
    );
}

// AL R2-6. The search for deprecation marks runs out of time: before, an
//          empty set and no word of it, read as "nothing is deprecated".
#[test]
fn a_deprecation_search_that_runs_out_of_time_is_said() {
    let mut t = seeded();
    t.write(
        "src/old.rs",
        "#[deprecated(note = \"use fresh\")]\npub fn stale_api() -> u32 {\n    1\n}\n",
    );
    t.commit("old");
    t.branch("feat/use");
    t.write(
        "src/use.rs",
        "pub fn go() -> u32 {\n    crate::old::stale_api()\n}\n",
    );
    t.commit("use the old one");
    t.checkout("main");
    let b = bare(&t);
    let repo = b.repo();
    std::fs::write(repo.common_dir().join(GREP_TIMEOUT_HOOK), "").unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    let br = r.branches.iter().find(|x| x.branch == "feat/use").unwrap();
    assert!(
        br.problems.iter().any(|p| p.code == "not_checked"
            && p.detail.contains("could not search for deprecated uses")),
        "{r:#?}"
    );
}

// ---- the check directory -----------------------------------------------------

// A linked worktree whose repository record is gone (pruned while its
// volume was away, or the repository moved) looks like an old check
// worktree. It may hold someone's work: refused, never removed.
#[test]
fn a_check_dir_holding_a_worktree_whose_record_is_gone_is_never_removed() {
    let mut t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    t.git(&["branch", "trunk"]);
    t.git(&["worktree", "add", "-q", &dir.to_string_lossy(), "trunk"]);
    std::fs::write(dir.join("wip.txt"), "uncommitted\n").unwrap();
    std::fs::remove_dir_all(t.path().join(".git/worktrees")).unwrap();
    let r = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir);
    assert!(
        matches!(&r, Err(Error::Invalid(m)) if m.contains("never removed")),
        "{r:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("wip.txt")).unwrap(),
        "uncommitted\n"
    );
}

// A rebase state file that cannot be read may say the branch is being
// rebased: before, an error read as "not busy" and the branch merged.
#[test]
fn an_unreadable_rebase_state_skips_the_branch() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut t = seeded();
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let before = t.tip("main");
    let state = t.path().join(".git/rebase-merge");
    std::fs::create_dir_all(&state).unwrap();
    let head_name = state.join("head-name");
    std::fs::write(&head_name, "refs/heads/feat/a\n").unwrap();
    std::fs::set_permissions(&head_name, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&head_name).is_ok() {
        // Running as root: nothing is unreadable.
        return;
    }
    let r = run(&t.repo(), &policy(), &opts()).unwrap();
    std::fs::set_permissions(&head_name, std::fs::Permissions::from_mode(0o644)).unwrap();
    match outcome(&r, "feat/a") {
        Outcome::Skipped { reason } => assert!(reason.contains("cannot read"), "{reason}"),
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert_eq!(t.tip("main"), before);
}

// A structured file too big to read for structure: before, a warning, and
// whatever the merge broke in it landed.
#[test]
fn a_structured_file_too_big_to_check_defers_the_branch() {
    use std::fmt::Write as _;
    let mut t = seeded();
    t.branch("feat/big");
    let rows = (0..300_000).fold(String::new(), |mut s, i| {
        let _ = writeln!(s, "  {{\"id\": {i}}},");
        s
    });
    t.write("data/big.json", &format!("[\n{rows}  {{\"id\": -1}}\n]\n"));
    t.commit("big");
    t.checkout("main");
    t.write("m.txt", "m\n");
    t.commit("main");
    let mut b = bare(&t);
    let before = b.tip("main");
    let r = run(&b.repo(), &policy(), &opts()).unwrap();
    match outcome(&r, "feat/big") {
        Outcome::Deferred { reason } => assert!(
            reason.contains("not_scanned") && reason.contains("data/big.json"),
            "{reason}"
        ),
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert_eq!(b.tip("main"), before);
}

// ---- what runs, and on what --------------------------------------------------

/// A filter `x` on `*.txt` whose smudge leaves a file behind when it runs:
/// set in the repository's own config once the files are committed and
/// checked out. Returns the file it leaves.
fn filter_that_leaves_a_mark(t: &mut TestRepo) -> std::path::PathBuf {
    let ran = t.path().with_extension("ran");
    t.git(&[
        "config",
        "filter.x.smudge",
        &format!("touch \"{}\"; cat", ran.display()),
    ]);
    t.git(&["config", "filter.x.clean", "cat"]);
    ran
}

// A filter from the repository's config ran on the check clone's files,
// and the branch's `.gitattributes` picks the filter: before, `x` ran.
#[test]
fn a_filter_from_the_repository_config_never_runs_in_the_check_clone() {
    let mut t = seeded();
    t.write(".gitattributes", "*.txt filter=x\n");
    t.write("b.txt", "b\n");
    t.commit("attributes");
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let ran = filter_that_leaves_a_mark(&mut t);
    // Opened before the filter was set: a repository that sets one is
    // refused outright now.
    assert!(gitgo_merge::Repo::open(t.path()).is_err());
    let dir = t.path().with_extension("check");
    let (passed, out) = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir).unwrap();
    assert!(passed, "{out}");
    assert_eq!(std::fs::read_to_string(dir.join("b.txt")).unwrap(), "b\n");
    assert!(!ran.exists(), "filter `x` ran in the check clone");
}

// The fast-forward of a checked-out target runs the checkout's filters on
// the merged files: before, filter `x` ran and `main` moved. Parked, with
// the filter named; only LFS is run.
#[test]
fn a_checked_out_target_with_a_filter_other_than_lfs_is_parked() {
    let mut t = seeded();
    t.write(".gitattributes", "*.txt filter=x\n");
    t.commit("attributes");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let from = t.tip("main");
    let repo = t.repo();
    let ran = filter_that_leaves_a_mark(&mut t);
    let r = run(&repo, &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => assert!(why.contains("`filter.x."), "{why}"),
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert!(!ran.exists(), "filter `x` ran in the checkout");
    assert_eq!(t.tip("main"), from);
    assert!(!t.path().join("a.txt").exists());
}

/// Filter `lfs` on `*.txt` set in the repository's own config, its smudge a
/// program that leaves a file behind. Returns the file.
fn local_lfs_filter(t: &mut TestRepo) -> std::path::PathBuf {
    let ran = t.path().with_extension("ran");
    t.git(&[
        "config",
        "filter.lfs.smudge",
        &format!("touch \"{}\"; cat", ran.display()),
    ]);
    t.git(&["config", "filter.lfs.clean", "cat"]);
    t.git(&["config", "filter.lfs.required", "true"]);
    ran
}

// Filter `lfs` from the repository's config, not from the user's: before,
// the name alone let it run in the checkout, and `main` moved.
#[test]
fn a_local_lfs_filter_is_not_run_in_the_checkout() {
    let mut t = seeded();
    t.write(".gitattributes", "*.txt filter=lfs\n");
    t.commit("attributes");
    t.branch("feat/a");
    t.write("a.txt", "a\n");
    t.commit("a");
    t.checkout("main");
    let from = t.tip("main");
    let repo = t.repo();
    let ran = local_lfs_filter(&mut t);
    let r = run(&repo, &policy(), &opts()).unwrap();
    match &r.target_move {
        TargetMove::Parked { why, .. } => {
            assert!(
                why.contains("`filter.lfs.") && why.contains("local config"),
                "{why}"
            );
        }
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert!(!ran.exists(), "the local `lfs` filter ran in the checkout");
    assert_eq!(t.tip("main"), from);
}

// The same filter was copied into the check clone and ran there.
#[test]
fn a_local_lfs_filter_never_runs_in_the_check_clone() {
    let mut t = seeded();
    t.write(".gitattributes", "*.txt filter=lfs\n");
    t.write("b.txt", "b\n");
    t.commit("attributes");
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    let ran = local_lfs_filter(&mut t);
    let dir = t.path().with_extension("check");
    let (passed, out) = run_check(&repo, &tip, "true", Duration::from_secs(60), &dir).unwrap();
    assert!(passed, "{out}");
    assert!(
        !ran.exists(),
        "the local `lfs` filter ran in the check clone"
    );
}

// A branch held in an earlier run because its files were too big to check
// for dropped lines: before, a branch carrying its commits merged them on
// the next run, though the same run would have skipped it.
#[test]
fn a_branch_carrying_one_held_as_too_big_to_check_is_skipped() {
    let mut t = seeded();
    t.branch("feat/big");
    t.write("big.txt", "big\n");
    let big = t.commit("big");
    t.branch("feat/carrier");
    t.write("c.txt", "c\n");
    t.commit("carrier");
    t.checkout("main");
    let mut b = bare(&t);
    let repo = b.repo();
    let before = b.tip("main");
    Holds::update(&repo, |h| {
        h.branches.insert(
            "feat/big".into(),
            Hold {
                reason: format!("{UNCHECKED}big.txt"),
                manual: false,
                tip: Some(big),
                target: Some(before.clone()),
                at: 0,
            },
        );
    })
    .unwrap();
    let r = run(&repo, &policy(), &opts()).unwrap();
    match outcome(&r, "feat/carrier") {
        Outcome::Skipped { reason } => assert!(
            reason.contains("carries commits of held branch `feat/big`"),
            "{reason}"
        ),
        other => panic!("{other:?}\n{r:#?}"),
    }
    assert_eq!(b.tip("main"), before);
}

// A check that starts with `-`: before, `sh` read it as options and failed
// without running it.
#[test]
fn a_check_that_starts_with_a_dash_is_run_as_a_command() {
    let t = seeded();
    let tip = t.repo().commit("HEAD").unwrap();
    let dir = t.path().with_extension("check");
    let (passed, out) = run_check(
        &t.repo(),
        &tip,
        "-x 2>/dev/null; echo ran-it",
        Duration::from_secs(60),
        &dir,
    )
    .unwrap();
    assert!(passed && out.contains("ran-it"), "{out}");
}

// Ref names reach the check clone NUL-separated: one with a quote in it is
// copied, then removed, as it is.
#[test]
fn a_ref_name_with_a_quote_is_mirrored_into_the_check_clone() {
    let mut t = seeded();
    let repo = t.repo();
    let tip = repo.commit("HEAD").unwrap();
    t.git(&["update-ref", "refs/heads/a\"b", tip.as_str()]);
    let dir = t.path().with_extension("check");
    let has = "git rev-parse --verify --quiet 'refs/heads/a\"b'";
    let (passed, out) = run_check(&repo, &tip, has, Duration::from_secs(60), &dir).unwrap();
    assert!(passed, "{out}");
    t.git(&["update-ref", "-d", "refs/heads/a\"b"]);
    let (passed, out) = run_check(
        &repo,
        &tip,
        &format!("! {has}"),
        Duration::from_secs(60),
        &dir,
    )
    .unwrap();
    assert!(passed, "{out}");
}

// After `resolve finish <branch>`, running `train --only <branch>` must
// automatically pick up the fresh `resolve/<tip8>/<branch>` resolution
// (both in dry-run and real runs) and clear any automatic hold on `<branch>`.
#[test]
fn train_only_auto_picks_up_fresh_resolution_and_clears_hold() {
    use gitgo_merge::resolve::{self, FinishOptions, Prepared};

    let mut t = seeded();
    t.write("base.txt", "line1\nmain change\nline3\n");
    t.commit("main edit");
    t.branch("feat/a");
    t.git(&["reset", "-q", "--hard", "main~1"]);
    t.write("base.txt", "line1\nbranch change\nline3\n");
    let feat_tip = t.commit("branch edit");
    t.checkout("main");
    let mut b = bare(&t);
    let repo = b.repo();

    // First train run holds feat/a for conflict.
    let mut only_a = opts();
    only_a.only = vec!["feat/a".into()];
    let r1 = run(&repo, &policy(), &only_a).unwrap();
    assert!(held_reason(&r1, "feat/a").contains("conflicts with main"));
    assert!(Holds::load(&repo).unwrap().branches.contains_key("feat/a"));

    // Resolve the conflict with resolve::prepare + finish.
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/a", "tester", false).unwrap()
    else {
        panic!("expected a resolution job");
    };
    std::fs::write(
        job.work_dir().join("base.txt"),
        "line1\nmain change\nbranch change\nline3\n",
    )
    .unwrap();
    let fin = resolve::finish(&repo, &policy(), "feat/a", &FinishOptions::default()).unwrap();
    let res_name = resolve::resolve_branch("feat/a", &feat_tip);
    assert_eq!(fin.branch, res_name);

    // Dry-run with `--only feat/a` picks up the fresh resolution cleanly without moving main.
    let before = b.tip("main");
    let dry_opts = TrainOptions {
        dry_run: true,
        only: vec!["feat/a".into()],
        ..opts()
    };
    let r_dry = run(&repo, &policy(), &dry_opts).unwrap();
    assert!(
        matches!(outcome(&r_dry, &res_name), Outcome::Merged { .. }),
        "{r_dry:#?}"
    );
    assert_eq!(r_dry.branches.len(), 1, "{r_dry:#?}");
    assert_eq!(b.tip("main"), before);

    // Real run with `--only feat/a` lands the resolution onto main and clears feat/a's hold.
    let r2 = run(&repo, &policy(), &only_a).unwrap();
    assert!(
        matches!(outcome(&r2, &res_name), Outcome::Merged { .. }),
        "{r2:#?}"
    );
    let new_main = moved_to(&r2);
    assert_ne!(new_main, before);
    let content = b.git(&["show", "main:base.txt"]);
    assert!(content.contains("main change"), "{content}");
    assert!(content.contains("branch change"), "{content}");
    assert!(
        !Holds::load(&repo).unwrap().branches.contains_key("feat/a"),
        "stale hold on feat/a was not cleared after resolution landed"
    );
}

// Guardrails for `--only <branch>` resolution auto-pickup:
// - stale resolution (branch tip moved) is ignored
// - forged resolution (does not contain branch tip) is ignored
// - excluded `resolve/` prefix is respected
// - manual hold on `<branch>` blocks auto-pickup
// - `auto_resolve: false` disables substitution (used by `ship`)
// - explicit `resolve/...` in `only` disables auto-substitution for that branch
#[test]
#[allow(clippy::too_many_lines)]
fn train_only_auto_resolve_respects_all_guardrails() {
    use gitgo_merge::resolve::{self, FinishOptions, Prepared};

    let mut t = seeded();
    t.write("base.txt", "line1\nmain line\nline3\n");
    t.commit("main edit");

    // Helper to create a conflicting branch from main~1.
    let make_conflict = |t: &mut TestRepo, name: &str, line: &str| -> Oid {
        t.checkout("main");
        t.git(&["checkout", "-q", "-b", name, "main~1"]);
        t.write("base.txt", &format!("line1\n{line}\nline3\n"));
        t.commit(name)
    };
    let tip_stale = make_conflict(&mut t, "feat/stale", "stale branch");
    let tip_forged = make_conflict(&mut t, "feat/forged", "forged branch");
    let tip_excl = make_conflict(&mut t, "feat/excl", "excl branch");
    let tip_manual = make_conflict(&mut t, "feat/manual", "manual branch");
    let tip_off = make_conflict(&mut t, "feat/off", "off branch");
    let tip_explicit = make_conflict(&mut t, "feat/explicit", "explicit branch");
    t.checkout("main");
    let mut b = bare(&t);
    let repo = b.repo();

    let finish_resolution = |branch: &str, line: &str| -> String {
        let Prepared::Job { job } =
            resolve::prepare(&repo, &policy(), branch, "tester", false).unwrap()
        else {
            panic!("expected job for {branch}");
        };
        std::fs::write(
            job.work_dir().join("base.txt"),
            format!("line1\nmain line\n{line}\nline3\n"),
        )
        .unwrap();
        resolve::finish(&repo, &policy(), branch, &FinishOptions::default())
            .unwrap()
            .branch
    };

    // A) Stale: resolve at old tip, then advance feat/stale to a new commit.
    let stale_res = finish_resolution("feat/stale", "stale branch");
    assert_eq!(stale_res, resolve::resolve_branch("feat/stale", &tip_stale));
    let new_tree = repo.tree_of(&tip_stale).unwrap();
    let moved_tip = repo
        .commit_tree(&new_tree, &[&tip_stale], "advance stale branch")
        .unwrap();
    b.git(&["update-ref", "refs/heads/feat/stale", moved_tip.as_str()]);
    let r_stale = run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/stale".into()],
            ..opts()
        },
    )
    .unwrap();
    assert!(
        held_reason(&r_stale, "feat/stale").contains("conflicts with main"),
        "stale resolution must not be picked up: {r_stale:#?}"
    );

    // B) Forged: create `resolve/<tip8>/feat/forged` pointing at `main` (not containing tip_forged).
    let forged_res = resolve::resolve_branch("feat/forged", &tip_forged);
    let main_tip = b.tip("main");
    b.git(&[
        "update-ref",
        &format!("refs/heads/{forged_res}"),
        main_tip.as_str(),
    ]);
    let r_forged = run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/forged".into()],
            ..opts()
        },
    )
    .unwrap();
    assert!(
        held_reason(&r_forged, "feat/forged").contains("conflicts with main"),
        "forged resolution without branch tip must not be picked up: {r_forged:#?}"
    );

    // C) Excluded `resolve/` prefix.
    let _excl_res = finish_resolution("feat/excl", "excl branch");
    let _ = tip_excl;
    let mut excl_policy = policy();
    excl_policy.exclude_prefixes.push("resolve/".into());
    let r_excl = run(
        &repo,
        &excl_policy,
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/excl".into()],
            ..opts()
        },
    )
    .unwrap();
    assert!(
        held_reason(&r_excl, "feat/excl").contains("conflicts with main"),
        "excluded resolve/ prefix must block auto-pickup: {r_excl:#?}"
    );

    // D) Manual hold on `<branch>`.
    let _manual_res = finish_resolution("feat/manual", "manual branch");
    Holds::update(&repo, |h| {
        h.branches.insert(
            "feat/manual".into(),
            Hold {
                reason: "wait for review".into(),
                manual: true,
                tip: Some(tip_manual.clone()),
                target: None,
                at: 0,
            },
        );
    })
    .unwrap();
    let r_manual = run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/manual".into()],
            ..opts()
        },
    )
    .unwrap();
    match outcome(&r_manual, "feat/manual") {
        Outcome::Skipped { reason } => assert!(reason.contains("on hold: wait for review")),
        other => panic!("manual hold must block auto-pickup: {other:?}"),
    }

    // E) `auto_resolve: false` (strict pin mode used by `ship`).
    let _off_res = finish_resolution("feat/off", "off branch");
    let _ = tip_off;
    let r_off = run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/off".into()],
            auto_resolve: false,
            ..opts()
        },
    )
    .unwrap();
    assert!(
        held_reason(&r_off, "feat/off").contains("conflicts with main"),
        "auto_resolve: false must not substitute resolution: {r_off:#?}"
    );

    // F) Explicit conflicting `resolve/...` ref alongside `<branch>`.
    let _explicit_res = finish_resolution("feat/explicit", "explicit branch");
    let _ = tip_explicit;
    let other_res = "resolve/deadbeef/feat/explicit";
    b.git(&[
        "update-ref",
        &format!("refs/heads/{other_res}"),
        main_tip.as_str(),
    ]);
    let r_explicit = run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            only: vec!["feat/explicit".into(), other_res.into()],
            ..opts()
        },
    )
    .unwrap();
    assert!(
        held_reason(&r_explicit, "feat/explicit").contains("conflicts with main"),
        "explicit resolve/ ref must prevent substituting feat/explicit: {r_explicit:#?}"
    );
}

// Unicode and spaces in conflicted file paths work cleanly end-to-end through
// `resolve::prepare` -> `resolve::finish` -> `train --only <branch>`.
#[test]
fn resolve_and_train_only_handles_unicode_and_spaces_in_conflicted_paths() {
    use gitgo_merge::resolve::{self, FinishOptions, Prepared};

    let path = "docs/café notes/résumé v2.txt";
    let mut t = seeded();
    t.write(path, "header\noriginal line\nfooter\n");
    t.commit("add unicode file");
    t.branch("feat/unicode");
    t.write(path, "header\nbranch café line\nfooter\n");
    let tip = t.commit("branch unicode edit");
    t.checkout("main");
    t.write(path, "header\nmain café line\nfooter\n");
    t.commit("main unicode edit");
    let mut b = bare(&t);
    let repo = b.repo();

    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/unicode", "tester", false).unwrap()
    else {
        panic!("expected conflict job for unicode path");
    };
    assert_eq!(job.conflicts.len(), 1);
    assert_eq!(job.conflicts[0].path, path);
    std::fs::write(
        job.work_dir().join(path),
        "header\nmain café line\nbranch café line\nfooter\n",
    )
    .unwrap();
    let fin = resolve::finish(&repo, &policy(), "feat/unicode", &FinishOptions::default()).unwrap();
    assert_eq!(fin.branch, resolve::resolve_branch("feat/unicode", &tip));

    let r = run(
        &repo,
        &policy(),
        &TrainOptions {
            only: vec!["feat/unicode".into()],
            ..opts()
        },
    )
    .unwrap();
    assert!(
        matches!(outcome(&r, &fin.branch), Outcome::Merged { .. }),
        "{r:#?}"
    );
    moved_to(&r);
    let landed = b.git(&["show", &format!("main:{path}")]);
    assert!(landed.contains("main café line"), "{landed}");
    assert!(landed.contains("branch café line"), "{landed}");
}

// ---- built-in analysis and the build are counted apart --------------------

// The target's API impact is not checked (analysis exit 3) and a branch
// fails the build. With --allow-unchecked-api the target is not blamed:
// the branch is held.
#[test]
fn an_unchecked_api_on_the_target_does_not_fail_the_target_when_allowed() {
    let mut t = seeded();
    t.branch("feat/bad");
    t.write("bad.txt", "bad\n");
    t.commit("bad");
    t.checkout("main");
    let mut b = bare(&t);
    let repo = b.repo();
    let before = b.tip("main");
    let mut allowed = opts();
    allowed.analysis = Some("exit 3".into());
    allowed.check = Some("test ! -e bad.txt".into());
    allowed.allow_unchecked_api = true;
    let r = run(&repo, &policy(), &allowed).unwrap();
    assert!(
        !matches!(r.target_move, TargetMove::TargetFailsCheck { .. }),
        "{r:#?}"
    );
    assert!(
        held_reason(&r, "feat/bad").contains("fails once it is merged"),
        "{r:#?}"
    );
    assert_eq!(b.tip("main"), before);

    // Without the flag (on a clean repo where `feat/bad` isn't already held)
    // the unchecked target still stops the run.
    let b_strict = bare(&t);
    let mut strict = allowed;
    strict.allow_unchecked_api = false;
    let r = run(&b_strict.repo(), &policy(), &strict).unwrap();
    assert!(
        matches!(r.target_move, TargetMove::TargetFailsCheck { .. }),
        "{r:#?}"
    );
    assert_eq!(b.tip("main"), before);
}

/// `feat/a`, `feat/n` and `feat/b` each add a file; `feat/n` also adds
/// `NOTCHECKED`, which the analysis commands below look for.
fn three_branches_one_marked(t: &mut TestRepo) {
    for name in ["feat/a", "feat/n", "feat/b"] {
        t.checkout("main");
        t.branch(name);
        t.write(&format!("{}.txt", name.replace('/', "_")), "fine\n");
        if name == "feat/n" {
            t.write("NOTCHECKED", "x\n");
        }
        t.commit(name);
    }
    t.checkout("main");
}

/// An analysis that cannot compare an API impact (exit 3) when `NOTCHECKED`
/// is present.
const NOT_CHECKED: &str =
    "test ! -e NOTCHECKED || { echo 'no API description for 23.2.0' >&2; exit 3; }";

#[test]
fn analysis_that_cannot_compare_defers_the_branch_and_never_verifies() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let o = TrainOptions {
        analysis: Some(NOT_CHECKED.into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    match outcome(&r, "feat/n") {
        Outcome::Deferred { reason } => assert_eq!(
            reason, "API impact not checked: no API description for 23.2.0",
            "{:#?}",
            r.branches
        ),
        other => panic!("feat/n: {other:?}\n{:#?}", r.branches),
    }
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Merged { .. }));
    assert!(matches!(outcome(&r, "feat/b"), Outcome::Merged { .. }));
    assert_eq!(r.build_checks_run, 0, "no build ran");
    assert!(
        !r.build_verified,
        "analysis-only must never be build_verified"
    );
    assert!(r.analysis_runs >= 1);
    assert_eq!(r.checks_run, r.build_checks_run + r.analysis_runs);
    assert!(r.api_not_checked.is_none());
    assert!(Holds::load(&b.repo()).unwrap().branches.is_empty());
}

#[test]
fn allow_unchecked_api_merges_and_reports_the_unchecked_impact() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let o = TrainOptions {
        analysis: Some(NOT_CHECKED.into()),
        allow_unchecked_api: true,
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    for name in ["feat/a", "feat/n", "feat/b"] {
        assert!(
            matches!(outcome(&r, name), Outcome::Merged { .. }),
            "{name}"
        );
    }
    assert_eq!(
        r.api_not_checked.as_deref(),
        Some("no API description for 23.2.0")
    );
    assert_eq!(r.build_checks_run, 0);
    assert!(!r.build_verified);
}

#[test]
fn analysis_failure_holds_and_is_not_a_check_of_the_build() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let o = TrainOptions {
        analysis: Some("test ! -e NOTCHECKED || { echo 'breaking API' >&2; exit 1; }".into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    let reason = held_reason(&r, "feat/n");
    assert!(
        reason.starts_with("built-in checks fail once it is merged"),
        "{reason}"
    );
    assert!(reason.contains("breaking API"), "{reason}");
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Merged { .. }));
}

#[test]
fn build_failure_still_holds_with_the_analysis_passing_alongside() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let o = TrainOptions {
        check: Some("test ! -e NOTCHECKED".into()),
        analysis: Some("true".into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    assert!(held_reason(&r, "feat/n").starts_with("check `"));
    assert!(r.build_checks_run > 0);
    assert!(r.build_verified);
    assert!(r.analysis_runs > 0);
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Merged { .. }));
    assert!(
        r.branches
            .iter()
            .filter(|b| matches!(b.outcome, Outcome::Merged { .. }))
            .all(|b| !b.problems.iter().any(|p| p.code == "not_built"))
    );
}

#[test]
fn analysis_only_merges_say_nothing_was_built() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let o = TrainOptions {
        analysis: Some("true".into()),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Merged { .. }));
    assert_eq!(r.build_checks_run, 0);
    assert!(!r.build_verified);
    assert!(r.analysis_runs > 0);
    let branch_a = r.branches.iter().find(|br| br.branch == "feat/a").unwrap();
    assert!(
        branch_a.problems.iter().any(|p| p.code == "not_built"),
        "{:#?}",
        branch_a.problems
    );
}

#[test]
fn a_branch_deferred_before_the_run_is_not_merged() {
    let mut t = seeded();
    three_branches_one_marked(&mut t);
    let b = bare(&t);
    let reason = "dependency change not built or tested: left-pad (minor or major)";
    let o = TrainOptions {
        defer: std::collections::BTreeMap::from([("feat/n".to_owned(), reason.to_owned())]),
        check_dir: Some(b.path().with_extension("check")),
        ..opts()
    };
    let r = run(&b.repo(), &policy(), &o).unwrap();
    assert_eq!(
        outcome(&r, "feat/n"),
        &Outcome::Deferred {
            reason: reason.to_owned()
        }
    );
    assert!(matches!(outcome(&r, "feat/a"), Outcome::Merged { .. }));
    assert_eq!(r.analysis_runs, 0);
    assert_eq!(r.build_checks_run, 0);
}
