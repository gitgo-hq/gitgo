//! Integration tests for multi-worktree security hardening, detached-HEAD
//! worktree discovery, dirty-worktree merge protection, accurate cross-worktree
//! overlap detection (collapsed untracked dirs, >200 files, hunk overlap,
//! duplicate branches, `resolve/` normalization), truthful `dry_run` parking,
//! and conflict-resolution dirty-source warnings.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{TestRepo, seeded};
use gitgo_merge::Policy;
use gitgo_merge::gate::Severity;
use gitgo_merge::holds::Holds;
use gitgo_merge::map::{self, MapOptions, State};
use gitgo_merge::resolve::{self, Prepared};
use gitgo_merge::snapshot;
use gitgo_merge::train::{self, Outcome, TargetMove, TrainOptions};

fn policy() -> Policy {
    Policy::default()
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=tester", "-c", "user.email=t@example.test"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn add_worktree(t: &mut TestRepo, suffix: &str, args: &[&str]) -> PathBuf {
    let wt = t.path().with_extension(suffix);
    let wt_str = wt.to_string_lossy().into_owned();
    let mut cmd = vec!["worktree", "add", "-q"];
    let mut path_inserted = false;
    for a in args {
        if *a == "--PATH--" {
            cmd.push(&wt_str);
            path_inserted = true;
        } else {
            cmd.push(a);
        }
    }
    if !path_inserted {
        cmd.push(&wt_str);
    }
    t.git(&cmd);
    wt
}

fn opts() -> TrainOptions {
    TrainOptions {
        parallel_gates: false,
        ..TrainOptions::default()
    }
}

#[test]
fn linked_worktree_malicious_config_worktree_filter_never_executes_and_surfaces_error() {
    let mut t = seeded();
    t.branch("feat/evil");
    t.write("tracked.txt", "v1\n");
    t.commit("feat evil");
    t.checkout("main");

    let wt = add_worktree(&mut t, "wt-evil", &["--PATH--", "feat/evil"]);
    let marker = t.path().with_extension("rce-marker");
    assert!(!marker.exists());

    // Enable per-worktree config and plant a malicious clean filter in config.worktree
    // plus matching .gitattributes inside the linked worktree.
    git_in(t.path(), &["config", "extensions.worktreeConfig", "true"]);
    git_in(
        &wt,
        &[
            "config",
            "--worktree",
            "filter.evil.clean",
            &format!("touch '{}'; cat", marker.display()),
        ],
    );
    std::fs::write(wt.join(".gitattributes"), "tracked.txt filter=evil\n").unwrap();
    std::fs::write(wt.join("tracked.txt"), "modified\n").unwrap();

    let repo = t.repo();

    // 1. `map::build` must NEVER execute the filter and MUST surface an error.
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();
    assert!(
        !marker.exists(),
        "malicious config.worktree filter executed during map::build!"
    );
    assert!(m.uninspected_worktrees >= 1, "{m:#?}");
    let evil_wt = m
        .worktrees
        .iter()
        .find(|w| w.branch.as_deref() == Some("feat/evil"))
        .expect("feat/evil worktree recorded");
    assert!(
        evil_wt.error.is_some(),
        "config.worktree violation must be surfaced as WorktreeStatus.error: {evil_wt:?}"
    );
    let evil_branch = m
        .branches
        .iter()
        .find(|b| b.name == "feat/evil")
        .expect("feat/evil branch");
    assert!(
        evil_branch
            .worktree
            .as_ref()
            .is_some_and(|w| w.error.is_some()),
        "{evil_branch:?}"
    );

    // 2. `map::worktree_health` (doctor) must also never execute and surface error.
    let health = map::worktree_health(&repo, &policy()).unwrap();
    assert!(!marker.exists());
    assert!(health.uninspected_worktrees >= 1, "{health:#?}");

    // 3. `snapshot::worktrees` must reject the tainted linked worktree.
    let snap_wts = snapshot::worktrees(&repo).unwrap();
    assert!(!marker.exists());
    let evil_snap = snap_wts
        .iter()
        .find(|(p, _)| p.file_name() == wt.file_name())
        .expect("linked worktree listed");
    assert!(
        evil_snap.1.is_err(),
        "snapshot::worktrees must reject malicious config.worktree: {:?}",
        evil_snap.1
    );

    // 4. `train::run` must fail closed (defer with WORKTREE_UNINSPECTED, never hold in holds.json).
    let r = train::run(&repo, &policy(), &opts()).unwrap();
    assert!(!marker.exists());
    let br = r
        .branches
        .iter()
        .find(|b| b.branch == "feat/evil")
        .expect("feat/evil in train report");
    match &br.outcome {
        Outcome::Deferred { reason } => {
            assert!(
                reason.starts_with(train::WORKTREE_UNINSPECTED),
                "expected WORKTREE_UNINSPECTED defer, got: {reason}"
            );
            assert!(br.outcome.needs_attention());
        }
        other => panic!("expected fail-closed Deferred, got {other:?}"),
    }
    assert!(
        Holds::load(&repo).unwrap().branches.is_empty(),
        "uninspectable worktree defer must not persist to holds.json"
    );

    let _ = std::fs::remove_dir_all(&wt);
}

#[cfg(unix)]
#[test]
fn linked_worktree_leaf_symlink_is_rejected_without_following() {
    use std::os::unix::fs::symlink;

    let mut t = seeded();
    t.branch("feat/sym");
    t.write("s.txt", "s\n");
    t.commit("sym");
    t.checkout("main");

    let wt = add_worktree(&mut t, "wt-sym", &["--PATH--", "feat/sym"]);
    let real_copy = t.path().with_extension("wt-sym-real");
    std::fs::rename(&wt, &real_copy).unwrap();
    symlink(&real_copy, &wt).unwrap();

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();
    assert!(m.uninspected_worktrees >= 1, "{m:#?}");
    let sym_wt = m
        .worktrees
        .iter()
        .find(|w| w.branch.as_deref() == Some("feat/sym"))
        .expect("symlinked worktree listed");
    assert!(
        sym_wt
            .error
            .as_deref()
            .is_some_and(|e| e.contains("symlink")),
        "expected symlink error, got {sym_wt:?}"
    );

    let snap_wts = snapshot::worktrees(&repo).unwrap();
    let sym_snap = snap_wts
        .iter()
        .find(|(p, _)| p.file_name() == wt.file_name())
        .expect("symlinked worktree in snapshot::worktrees");
    assert!(
        sym_snap
            .1
            .as_ref()
            .is_err_and(|e| e.to_string().contains("symlink")),
        "{:?}",
        sym_snap.1
    );

    let _ = std::fs::remove_file(&wt);
    let _ = std::fs::remove_dir_all(&real_copy);
}

#[test]
fn detached_head_worktree_discovery_orphaned_commits_ahead_behind_and_trial_merge() {
    let mut t = seeded();
    t.write("shared.txt", "base line\n");
    t.commit("add shared");

    // Clean detached worktree at main (0 ahead, 0 orphaned).
    let wt_clean = add_worktree(&mut t, "wt-det-clean", &["--detach", "--PATH--", "main"]);
    // Dirty detached worktree with 2 orphaned commits conflicting with main on shared.txt.
    let wt_orphan = add_worktree(&mut t, "wt-det-orphan", &["--detach", "--PATH--", "main"]);
    std::fs::write(wt_orphan.join("shared.txt"), "detached edit\n").unwrap();
    git_in(&wt_orphan, &["add", "shared.txt"]);
    git_in(&wt_orphan, &["commit", "-q", "-m", "orphan 1"]);
    std::fs::write(wt_orphan.join("only_orphan.txt"), "orphan file\n").unwrap();
    git_in(&wt_orphan, &["add", "only_orphan.txt"]);
    git_in(&wt_orphan, &["commit", "-q", "-m", "orphan 2"]);
    std::fs::write(wt_orphan.join("untracked_orphan.txt"), "dirty\n").unwrap();

    // Advance main so shared.txt conflicts with wt_orphan.
    t.write("shared.txt", "main edit\n");
    t.commit("main advances shared");

    // Open branch also touching only_orphan.txt so detached committed overlap is checked.
    t.branch("feat/also-orphan");
    t.write("only_orphan.txt", "branch version\n");
    t.commit("branch touches only_orphan");
    t.checkout("main");

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();

    // Both clean AND dirty detached worktrees appear in `m.worktrees`.
    let clean_entry = m
        .worktrees
        .iter()
        .find(|w| w.path.ends_with("wt-det-clean"))
        .expect("clean detached worktree must be visible");
    assert!(clean_entry.detached);
    assert_eq!(clean_entry.orphaned_commits, 0);
    assert_eq!(clean_entry.total_dirty_files, 0);
    assert!(clean_entry.head.is_some());

    let orphan_entry = m
        .worktrees
        .iter()
        .find(|w| w.path.ends_with("wt-det-orphan"))
        .expect("orphaned detached worktree must be visible");
    assert!(orphan_entry.detached);
    assert_eq!(orphan_entry.orphaned_commits, 2);
    assert_eq!(orphan_entry.ahead, Some(2));
    assert_eq!(orphan_entry.behind, Some(1));
    assert_eq!(orphan_entry.total_dirty_files, 1);
    assert_eq!(orphan_entry.counts.untracked, 1);
    assert_eq!(orphan_entry.merge_state, Some(State::Conflicts));
    assert!(
        orphan_entry
            .conflicts
            .iter()
            .any(|c| c.path == "shared.txt"),
        "{orphan_entry:?}"
    );

    // Detached committed files participate in pairwise committed overlaps!
    assert!(
        m.overlaps.iter().any(|o| {
            (o.a.starts_with("detached:") || o.b.starts_with("detached:"))
                && o.files.iter().any(|f| f == "only_orphan.txt")
        }),
        "expected detached committed overlap on only_orphan.txt: {:#?}",
        m.overlaps
    );

    // `train::run` reports detached unmerged/orphaned worktrees in `detached_unmerged_worktrees`.
    let r = train::run(&repo, &policy(), &opts()).unwrap();
    assert!(
        r.detached_unmerged_worktrees
            .iter()
            .any(|d| d.path.ends_with("wt-det-orphan") && d.orphaned_commits == 2),
        "{:#?}",
        r.detached_unmerged_worktrees
    );

    let _ = std::fs::remove_dir_all(&wt_clean);
    let _ = std::fs::remove_dir_all(&wt_orphan);
}

#[test]
fn zero_ahead_dirty_branch_is_uncommitted_not_merged_and_train_skips_with_attention() {
    let mut t = seeded();
    let wt = add_worktree(&mut t, "wt-zero", &["-b", "feat/zero", "--PATH--", "main"]);
    std::fs::write(wt.join("base.txt"), "edited\n").unwrap();
    std::fs::write(wt.join("staged.txt"), "staged\n").unwrap();
    git_in(&wt, &["add", "staged.txt"]);
    std::fs::write(wt.join("untracked.txt"), "untracked\n").unwrap();

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();
    let zero = m
        .branches
        .iter()
        .find(|b| b.name == "feat/zero")
        .expect("feat/zero branch");
    assert_eq!(zero.ahead, 0);
    assert_eq!(
        zero.state,
        State::Uncommitted,
        "0-ahead dirty branch must be State::Uncommitted, never State::Merged: {zero:?}"
    );
    let bwt = zero.worktree.as_ref().expect("worktree summary attached");
    assert_eq!(bwt.total_dirty_files, 3);
    assert_eq!(bwt.counts.staged, 1);
    assert_eq!(bwt.counts.modified, 1);
    assert_eq!(bwt.counts.untracked, 1);

    // `train` must emit Outcome::Skipped with DIRTY_WORKTREE (needs_attention == true), NEVER AlreadyMerged.
    let r = train::run(&repo, &policy(), &opts()).unwrap();
    let br = r
        .branches
        .iter()
        .find(|b| b.branch == "feat/zero")
        .expect("feat/zero in train");
    match &br.outcome {
        Outcome::Skipped { reason } => {
            assert!(reason.starts_with(train::DIRTY_WORKTREE), "{reason}");
            assert!(br.outcome.needs_attention());
        }
        other => panic!("expected Skipped DIRTY_WORKTREE, got {other:?}"),
    }
    assert!(Holds::load(&repo).unwrap().branches.is_empty());

    let _ = std::fs::remove_dir_all(&wt);
}

#[test]
fn ahead_dirty_branch_defers_before_gates_and_warns_with_allow_dirty_branches() {
    let mut t = seeded();
    let wt = add_worktree(
        &mut t,
        "wt-ahead-dirty",
        &["-b", "feat/wip", "--PATH--", "main"],
    );
    std::fs::write(wt.join("committed.txt"), "committed\n").unwrap();
    git_in(&wt, &["add", "committed.txt"]);
    git_in(&wt, &["commit", "-q", "-m", "committed part"]);
    // Leave uncommitted changes in the linked worktree.
    std::fs::write(wt.join("in_progress.txt"), "uncommitted\n").unwrap();

    let repo = t.repo();
    let check_dir = t.path().with_extension("check");

    // 1. Default train defers BEFORE running expensive check gates and persists no hold.
    let r = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            check: Some("true".into()),
            check_dir: Some(check_dir.clone()),
            ..opts()
        },
    )
    .unwrap();
    assert_eq!(
        r.checks_run, 0,
        "dirty branch must be deferred BEFORE running check gates"
    );
    let br = r.branches.iter().find(|b| b.branch == "feat/wip").unwrap();
    match &br.outcome {
        Outcome::Deferred { reason } => {
            assert!(reason.starts_with(train::DIRTY_WORKTREE), "{reason}");
            assert!(br.outcome.needs_attention());
        }
        other => panic!("expected Deferred DIRTY_WORKTREE, got {other:?}"),
    }
    assert!(
        Holds::load(&repo).unwrap().branches.is_empty(),
        "dirty defer must never be written to holds.json"
    );

    // 2. With `allow_dirty_branches: true`, merges committed tip AND attaches warning.
    let r_allow = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            allow_dirty_branches: true,
            dry_run: true,
            ..opts()
        },
    )
    .unwrap();
    let br_allow = r_allow
        .branches
        .iter()
        .find(|b| b.branch == "feat/wip")
        .unwrap();
    assert!(
        matches!(br_allow.outcome, Outcome::Merged { .. }),
        "{br_allow:?}"
    );
    assert!(
        br_allow
            .problems
            .iter()
            .any(|p| p.code == "dirty_source_worktree" && p.severity == Severity::Warn),
        "expected dirty_source_worktree warning: {:#?}",
        br_allow.problems
    );

    // 3. Committing the uncommitted edits unblocks immediately without `release`.
    git_in(&wt, &["add", "in_progress.txt"]);
    git_in(&wt, &["commit", "-q", "-m", "finish wip"]);
    let r_clean = train::run(&repo, &policy(), &opts()).unwrap();
    let br_clean = r_clean
        .branches
        .iter()
        .find(|b| b.branch == "feat/wip")
        .unwrap();
    assert!(
        matches!(br_clean.outcome, Outcome::Merged { .. }),
        "{br_clean:?}"
    );
    assert!(matches!(
        r_clean.target_move,
        TargetMove::Moved { dry_run: false, .. }
    ));

    let _ = std::fs::remove_dir_all(&wt);
    let _ = std::fs::remove_dir_all(&check_dir);
}

#[test]
fn train_dry_run_truthfully_parks_when_target_is_dirty_and_moves_when_clean() {
    let mut t = seeded();
    t.branch("feat/clean");
    t.write("clean.txt", "clean\n");
    t.commit("add clean");
    t.checkout("main");
    let before = t.tip("main");

    // Make `main` dirty -> dry-run MUST report Parked { dry_run: true }, NOT Moved!
    t.write("base.txt", "dirty local edit on main\n");
    let repo = t.repo();
    let r_dirty = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            ..opts()
        },
    )
    .unwrap();
    match &r_dirty.target_move {
        TargetMove::Parked {
            parked,
            why,
            dry_run,
            ..
        } => {
            assert!(*dry_run, "expected dry_run: true on Parked");
            assert_eq!(parked, "refs/gitgo/train/main");
            assert!(why.contains("uncommitted changes"), "{why}");
        }
        other => panic!("expected dry-run Parked on dirty target, got {other:?}"),
    }
    assert_eq!(t.tip("main"), before);
    assert!(
        repo.ref_target("refs/gitgo/train/main").unwrap().is_none(),
        "dry-run must never create refs/gitgo/train/main"
    );

    // Restore `main` to clean -> dry-run reports Moved { dry_run: true }.
    git_in(t.path(), &["checkout", "--", "base.txt"]);
    let r_clean = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            ..opts()
        },
    )
    .unwrap();
    assert!(
        matches!(r_clean.target_move, TargetMove::Moved { dry_run: true, .. }),
        "{:#?}",
        r_clean.target_move
    );
    assert_eq!(t.tip("main"), before);
}

#[test]
fn resolve_start_warns_when_source_branch_is_checked_out_dirty() {
    let mut t = seeded();
    t.write("c.txt", "line1\n");
    t.commit("base c");
    let wt = add_worktree(&mut t, "wt-res", &["-b", "feat/res", "--PATH--", "main"]);
    std::fs::write(wt.join("c.txt"), "branch c\n").unwrap();
    git_in(&wt, &["add", "c.txt"]);
    git_in(&wt, &["commit", "-q", "-m", "branch c"]);
    // Leave an uncommitted edit in the linked worktree.
    std::fs::write(wt.join("extra.txt"), "uncommitted\n").unwrap();

    // Conflict on main.
    t.write("c.txt", "main c\n");
    t.commit("main c");

    let repo = t.repo();
    let Prepared::Job { job } =
        resolve::prepare(&repo, &policy(), "feat/res", "tester", false).unwrap()
    else {
        panic!("expected conflict job");
    };
    assert!(
        job.source_worktree_dirty
            .as_deref()
            .is_some_and(|w| w.contains("uncommitted") && w.contains("feat/res")),
        "expected source_worktree_dirty warning: {job:?}"
    );

    let _ = std::fs::remove_dir_all(&wt);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end verification of all five P0-4 overlap edge cases in real worktrees"
)]
fn dirty_overlap_handles_untracked_dirs_over_200_files_hunks_duplicate_branch_and_resolve() {
    use std::fmt::Write as _;
    let mut t = seeded();
    let long_doc = (1..=60).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "line {i}");
        acc
    });
    t.write("disjoint.txt", &long_doc);
    t.write("conflict_hunk.txt", &long_doc);
    t.write("resolve_target.txt", "base\n");
    t.commit("seed docs");

    // Worktree A (`main`):
    // - 215 untracked files `many/f000.txt..many/f214.txt` (tracked dir with >200 files)
    // - collapsed untracked dir `newdir/sub/shared.rs`
    // - disjoint edit at line 2 of `disjoint.txt`
    // - overlapping edit at line 10 of `conflict_hunk.txt`
    std::fs::create_dir_all(t.path().join("many")).unwrap();
    std::fs::write(t.path().join("many/.keep"), "keep\n").unwrap();
    t.git(&["add", "many/.keep"]);
    t.commit("add many dir");

    // Worktree B (`feat/b`):
    let wt_b = add_worktree(&mut t, "wt-b", &["-b", "feat/b", "--PATH--", "main"]);
    // Also create a second worktree on `feat/b` via `--force` to test duplicate-branch disambiguation!
    let wt_b2 = add_worktree(&mut t, "wt-b2", &["--force", "--PATH--", "feat/b"]);

    // Populate >200 dirty files in `main`, with `many/f214.txt` (past index 200!) overlapping `wt_b`.
    for i in 0..215usize {
        std::fs::write(t.path().join(format!("many/f{i:03}.txt")), "m\n").unwrap();
    }
    std::fs::write(wt_b.join("many/f214.txt"), "b\n").unwrap();

    // Collapsed untracked directory in `main` (`newdir/`), exact file in `wt_b` (tracked-staged)
    // AND committed in `feat/committed-newdir`.
    std::fs::create_dir_all(t.path().join("newdir/sub")).unwrap();
    std::fs::write(t.path().join("newdir/sub/shared.rs"), "from main\n").unwrap();
    std::fs::create_dir_all(wt_b.join("newdir/sub")).unwrap();
    std::fs::write(wt_b.join("newdir/sub/shared.rs"), "from b\n").unwrap();
    git_in(&wt_b, &["add", "newdir/sub/shared.rs"]);

    // Disjoint hunk edits: `main` edits line 2, `wt_b` edits line 55.
    let mut main_disjoint: Vec<String> = long_doc.lines().map(str::to_owned).collect();
    main_disjoint[1] = "line 2 MAIN".to_owned();
    t.write("disjoint.txt", &format!("{}\n", main_disjoint.join("\n")));
    let mut b_disjoint: Vec<String> = long_doc.lines().map(str::to_owned).collect();
    b_disjoint[54] = "line 55 B".to_owned();
    std::fs::write(
        wt_b.join("disjoint.txt"),
        format!("{}\n", b_disjoint.join("\n")),
    )
    .unwrap();

    // Overlapping/adjacent hunk edits: `main` edits line 10, `wt_b` edits line 11.
    let mut main_ov: Vec<String> = long_doc.lines().map(str::to_owned).collect();
    main_ov[9] = "line 10 MAIN".to_owned();
    t.write("conflict_hunk.txt", &format!("{}\n", main_ov.join("\n")));
    let mut b_ov: Vec<String> = long_doc.lines().map(str::to_owned).collect();
    b_ov[10] = "line 11 B".to_owned();
    std::fs::write(
        wt_b.join("conflict_hunk.txt"),
        format!("{}\n", b_ov.join("\n")),
    )
    .unwrap();

    // Duplicate-branch overlap: `wt_b` and `wt_b2` (both on `feat/b`) both edit `dup_only.txt`.
    std::fs::write(wt_b.join("dup_only.txt"), "from b1\n").unwrap();
    std::fs::write(wt_b2.join("dup_only.txt"), "from b2\n").unwrap();

    // Resolution branch normalization: `feat/r` checked out in `wt_r` editing `resolve_target.txt`,
    // plus `resolve/<tip8>/feat/r` committing `resolve_target.txt` must NOT self-overlap.
    let wt_r = add_worktree(&mut t, "wt-r", &["-b", "feat/r", "--PATH--", "main"]);
    std::fs::write(wt_r.join("resolve_target.txt"), "feat r commit\n").unwrap();
    git_in(&wt_r, &["add", "resolve_target.txt"]);
    git_in(&wt_r, &["commit", "-q", "-m", "feat r"]);
    let r_tip = gitgo_merge::Oid::parse(git_in(&wt_r, &["rev-parse", "HEAD"]).trim()).unwrap();
    let res_name = resolve::resolve_branch("feat/r", &r_tip);
    git_in(t.path(), &["branch", &res_name, r_tip.as_str()]);
    // Now dirty `resolve_target.txt` ONLY in `wt_r`.
    std::fs::write(wt_r.join("resolve_target.txt"), "feat r dirty\n").unwrap();

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();

    // 1. Display cap is 200, total_dirty_files > 200, truncated == true, AND `many/f214.txt` overlap found!
    let main_wt = m
        .worktrees
        .iter()
        .find(|w| w.branch.as_deref() == Some("main"))
        .unwrap();
    assert!(main_wt.total_dirty_files >= 218, "{main_wt:?}");
    assert_eq!(main_wt.dirty_files.len(), 200);
    assert!(main_wt.dirty_files_truncated);
    assert!(
        m.dirty_overlaps.iter().any(|o| o.file == "many/f214.txt"),
        "file past 200-file display cap must still be detected in dirty_overlaps: {:#?}",
        m.dirty_overlaps
    );

    // 2. Collapsed untracked dir `newdir/` resolved to exact overlap `newdir/sub/shared.rs`!
    let newdir_ov = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "newdir/sub/shared.rs")
        .expect("collapsed untracked dir overlap must be detected");
    assert_eq!(newdir_ov.hunk_overlap, Some(true), "{newdir_ov:?}");

    // 3. Bounded hunk overlap distinguishes disjoint vs overlapping hunks!
    let disjoint_ov = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "disjoint.txt")
        .expect("disjoint.txt overlap");
    assert_eq!(disjoint_ov.hunk_overlap, Some(false), "{disjoint_ov:?}");

    let conflict_ov = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "conflict_hunk.txt")
        .expect("conflict_hunk.txt overlap");
    assert_eq!(conflict_ov.hunk_overlap, Some(true), "{conflict_ov:?}");

    // 4. Duplicate-branch worktrees (`wt_b` + `wt_b2` on `feat/b`) get distinct labels and overlap!
    let dup_ov = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "dup_only.txt")
        .expect("duplicate-branch worktree overlap must not be silently dropped");
    assert_eq!(dup_ov.holders.len(), 2, "{dup_ov:?}");
    assert_ne!(dup_ov.holders[0], dup_ov.holders[1], "{dup_ov:?}");

    // 5. `resolve/<tip8>/feat/r` does NOT false-positive self-overlap with `worktree:feat/r`!
    assert!(
        !m.dirty_overlaps
            .iter()
            .any(|o| o.file == "resolve_target.txt"),
        "resolve/<tip>/branch must not self-overlap its source branch worktree: {:#?}",
        m.dirty_overlaps
    );

    let _ = std::fs::remove_dir_all(&wt_b);
    let _ = std::fs::remove_dir_all(&wt_b2);
    let _ = std::fs::remove_dir_all(&wt_r);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test covering dirty, deferred, allow-dirty, and uninspectable resolution guards"
)]
fn resolve_branch_cannot_bypass_dirty_uninspectable_or_deferred_source_branch() {
    let mut t = seeded();
    t.write("shared.txt", "base\n");
    t.commit("add shared");

    // `feat/a` edits `shared.txt`, `main` also edits `shared.txt` -> conflict.
    let wt_a = add_worktree(&mut t, "wt-res-a", &["-b", "feat/a", "--PATH--", "main"]);
    std::fs::write(wt_a.join("shared.txt"), "feat a v1\n").unwrap();
    git_in(&wt_a, &["add", "shared.txt"]);
    git_in(&wt_a, &["commit", "-q", "-m", "feat a"]);
    let a_tip = gitgo_merge::Oid::parse(git_in(&wt_a, &["rev-parse", "HEAD"]).trim()).unwrap();

    t.write("shared.txt", "main v2\n");
    t.commit("main edit");

    // Create a valid `resolve/<tip8>/feat/a` branch merging `feat/a` onto `main`.
    let res_name = resolve::resolve_branch("feat/a", &a_tip);
    git_in(t.path(), &["checkout", "-q", "-b", &res_name, "main"]);
    let _ = Command::new("git")
        .args([
            "-c",
            "user.name=tester",
            "-c",
            "user.email=t@example.test",
            "-c",
            "commit.gpgsign=false",
            "merge",
            "--no-commit",
            "--no-ff",
            "feat/a",
        ])
        .current_dir(t.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        t.path().join(".git/MERGE_HEAD").exists(),
        "conflicting merge must record MERGE_HEAD"
    );
    t.write("shared.txt", "main v2 + feat a v1\n");
    git_in(t.path(), &["add", "shared.txt"]);
    git_in(t.path(), &["commit", "-q", "-m", "resolved feat/a"]);
    t.checkout("main");

    // 1. Make `feat/a`'s worktree dirty. Neither full train nor explicit `--only resolve/...`
    // may land the stale pre-edit tip of `resolve/<tip8>/feat/a`!
    std::fs::write(wt_a.join("shared.txt"), "uncommitted edit in feat/a\n").unwrap();
    let repo = t.repo();

    let r_full = train::run(&repo, &policy(), &opts()).unwrap();
    let res_row = r_full
        .branches
        .iter()
        .find(|b| b.branch == res_name)
        .expect("resolution branch in full train report");
    assert!(
        matches!(&res_row.outcome, Outcome::Deferred { reason } if reason.starts_with(train::DIRTY_WORKTREE)),
        "resolve branch must defer when source branch worktree is dirty: {res_row:?}"
    );
    assert!(matches!(r_full.target_move, TargetMove::Unchanged));

    let r_only_res = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            only: vec![res_name.clone()],
            ..opts()
        },
    )
    .unwrap();
    let only_row = r_only_res
        .branches
        .iter()
        .find(|b| b.branch == res_name)
        .expect("explicit resolution branch in report");
    assert!(
        matches!(&only_row.outcome, Outcome::Deferred { reason } if reason.starts_with(train::DIRTY_WORKTREE)),
        "explicit --only resolve/... must still defer when source branch is dirty: {only_row:?}"
    );

    // 2. With `opts.defer` naming `feat/a`, `resolve/<tip8>/feat/a` must also be deferred
    // (even when `allow_dirty_branches: true`).
    let mut defer_map = std::collections::BTreeMap::new();
    defer_map.insert("feat/a".to_owned(), "unbuilt deps on feat/a".to_owned());
    let r_defer = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            allow_dirty_branches: true,
            defer: defer_map,
            only: vec![res_name.clone()],
            ..opts()
        },
    )
    .unwrap();
    let defer_row = r_defer
        .branches
        .iter()
        .find(|b| b.branch == res_name)
        .expect("resolution branch in deferred report");
    assert!(
        matches!(&defer_row.outcome, Outcome::Deferred { reason } if reason == "unbuilt deps on feat/a"),
        "opts.defer on source branch must defer its resolution branch: {defer_row:?}"
    );

    // 3. With `allow_dirty_branches: true` (and no defer), `resolve/<tip8>/feat/a` merges
    // in dry-run with a `dirty_source_worktree` warning.
    let r_allow = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            allow_dirty_branches: true,
            only: vec![res_name.clone()],
            ..opts()
        },
    )
    .unwrap();
    let allow_row = r_allow
        .branches
        .iter()
        .find(|b| b.branch == res_name)
        .expect("resolution branch in allow_dirty report");
    assert!(
        matches!(allow_row.outcome, Outcome::Merged { .. }),
        "{allow_row:?}"
    );
    assert!(
        allow_row
            .problems
            .iter()
            .any(|p| p.code == "dirty_source_worktree" && p.severity == Severity::Warn),
        "{allow_row:?}"
    );

    // 4. Uninspectable source worktree (bad config.worktree): NEVER allowed even with `allow_dirty_branches: true`.
    git_in(t.path(), &["config", "extensions.worktreeConfig", "true"]);
    git_in(&wt_a, &["config", "--worktree", "filter.bad.clean", "cat"]);
    let r_uninspected = train::run(
        &repo,
        &policy(),
        &TrainOptions {
            dry_run: true,
            allow_dirty_branches: true,
            only: vec![res_name.clone()],
            ..opts()
        },
    )
    .unwrap();
    let bad_row = r_uninspected
        .branches
        .iter()
        .find(|b| b.branch == res_name)
        .expect("resolution branch in uninspectable report");
    assert!(
        matches!(&bad_row.outcome, Outcome::Deferred { reason } if reason.starts_with(train::WORKTREE_UNINSPECTED)),
        "uninspectable source worktree must defer resolve branch even with allow_dirty_branches: {bad_row:?}"
    );

    let _ = std::fs::remove_dir_all(&wt_a);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "integration scenario covering budget priority, binary holder survival, staged rename, and oversized base"
)]
fn hunk_overlap_prioritizes_multi_worktree_handles_staged_rename_and_survives_unextractable_holder()
{
    use std::fmt::Write as _;
    let mut t = seeded();
    let mut doc = String::new();
    for i in 1..=30 {
        let _ = writeln!(doc, "line {i:02}");
    }
    t.write("z_multi.txt", &doc);
    t.write("rename_src.txt", "renamed body\n");
    t.write("three_way.txt", &doc);
    t.write("big_base.txt", &"x".repeat(2 * 1024 * 1024 + 64));
    t.commit("seed base");

    // Create 105 files on branch `feat/noise` alphabetically before `z_multi.txt`
    // so naive alphabetical hunk checking would exhaust MAX_HUNK_FILES (100) before
    // reaching `z_multi.txt`.
    t.branch("feat/noise");
    for i in 0..105 {
        t.write(&format!("a_noise_{i:03}.txt"), "branch noise\n");
    }
    // Also make `three_way.txt` binary on `feat/noise` so its hunk extraction returns `None`!
    std::fs::write(t.path().join("three_way.txt"), b"\x00\x01\x02binary\x00").unwrap();
    t.commit("noise branch");
    t.checkout("main");

    let wt_a = add_worktree(&mut t, "wt-prio-a", &["-b", "feat/a", "--PATH--", "main"]);
    let wt_b = add_worktree(&mut t, "wt-prio-b", &["-b", "feat/b", "--PATH--", "main"]);

    // Dirty all 105 noise files in `main` (single-worktree vs `feat/noise` branch overlaps).
    for i in 0..105 {
        t.write(&format!("a_noise_{i:03}.txt"), "main dirty noise\n");
    }

    // Live cross-worktree overlapping edit on `z_multi.txt` (alphabetically AFTER the 105 noise files!).
    let mut lines_a: Vec<String> = doc.lines().map(str::to_owned).collect();
    lines_a[4] = "line 05 WT_A".to_owned();
    std::fs::write(
        wt_a.join("z_multi.txt"),
        format!("{}\n", lines_a.join("\n")),
    )
    .unwrap();
    let mut lines_b: Vec<String> = doc.lines().map(str::to_owned).collect();
    lines_b[4] = "line 05 WT_B".to_owned();
    std::fs::write(
        wt_b.join("z_multi.txt"),
        format!("{}\n", lines_b.join("\n")),
    )
    .unwrap();

    // `three_way.txt`: `wt_a` and `wt_b` edit overlapping lines while `feat/noise` made it binary (`None`).
    std::fs::write(
        wt_a.join("three_way.txt"),
        format!("{}\n", lines_a.join("\n")),
    )
    .unwrap();
    std::fs::write(
        wt_b.join("three_way.txt"),
        format!("{}\n", lines_b.join("\n")),
    )
    .unwrap();

    // Staged rename (`R `) destination absent from HEAD colliding with untracked file in `wt_b`.
    git_in(&wt_a, &["mv", "rename_src.txt", "z_renamed_dest.txt"]);
    std::fs::write(wt_b.join("z_renamed_dest.txt"), "new untracked file\n").unwrap();

    // Oversized base blob (> 2 MiB) edited in both worktrees must NOT run unbounded diff (`hunk_overlap == None`).
    std::fs::write(wt_a.join("big_base.txt"), "small replacement a\n").unwrap();
    std::fs::write(wt_b.join("big_base.txt"), "small replacement b\n").unwrap();

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();

    // 1. Multi-worktree overlaps appear FIRST (before all 105 single-wt-vs-branch overlaps),
    // and `z_multi.txt` was NOT starved of the 100-file hunk check budget!
    let top_four: Vec<&str> = m
        .dirty_overlaps
        .iter()
        .take(4)
        .map(|o| o.file.as_str())
        .collect();
    assert!(
        top_four.contains(&"z_multi.txt")
            && top_four.contains(&"three_way.txt")
            && top_four.contains(&"z_renamed_dest.txt")
            && top_four.contains(&"big_base.txt"),
        "expected multi-worktree overlaps at top before single-wt-vs-branch noise, got: {top_four:?}"
    );

    let z_multi = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "z_multi.txt")
        .unwrap();
    assert_eq!(z_multi.hunk_overlap, Some(true), "{z_multi:?}");

    // 2. Unextractable binary branch `feat/noise` did NOT abort `three_way.txt` hunk detection!
    let three_way = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "three_way.txt")
        .unwrap();
    assert_eq!(three_way.hunk_overlap, Some(true), "{three_way:?}");

    // 3. Staged rename destination absent from HEAD detected as Added/Added collision (`Some(true)`).
    let renamed = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "z_renamed_dest.txt")
        .unwrap();
    assert_eq!(renamed.hunk_overlap, Some(true), "{renamed:?}");

    // 4. Oversized base blob (> 2 MiB) skipped safely (`None`), and sorted after `Some(true)` entries.
    let big = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "big_base.txt")
        .unwrap();
    assert_eq!(big.hunk_overlap, None, "{big:?}");
    let z_multi_pos = m
        .dirty_overlaps
        .iter()
        .position(|o| o.file == "z_multi.txt")
        .unwrap();
    let big_pos = m
        .dirty_overlaps
        .iter()
        .position(|o| o.file == "big_base.txt")
        .unwrap();
    assert!(z_multi_pos < big_pos, "{z_multi_pos} vs {big_pos}");

    let _ = std::fs::remove_dir_all(&wt_a);
    let _ = std::fs::remove_dir_all(&wt_b);
}

#[test]
fn detached_worktrees_sharing_basename_do_not_collide_in_overlaps() {
    let mut t = seeded();
    t.write("common.txt", "base\n");
    t.commit("base");

    // Two detached worktrees in different parent directories sharing identical basename `same`.
    let parent_a = t.path().with_extension("det-parent-a");
    let parent_b = t.path().with_extension("det-parent-b");
    std::fs::create_dir_all(&parent_a).unwrap();
    std::fs::create_dir_all(&parent_b).unwrap();
    let wt_a = parent_a.join("same");
    let wt_b = parent_b.join("same");
    t.git(&[
        "worktree",
        "add",
        "-q",
        "--detach",
        wt_a.to_str().unwrap(),
        "main",
    ]);
    t.git(&[
        "worktree",
        "add",
        "-q",
        "--detach",
        wt_b.to_str().unwrap(),
        "main",
    ]);

    std::fs::write(wt_a.join("common.txt"), "from a\n").unwrap();
    git_in(&wt_a, &["add", "common.txt"]);
    git_in(&wt_a, &["commit", "-q", "-m", "det a"]);

    std::fs::write(wt_b.join("common.txt"), "from b\n").unwrap();
    git_in(&wt_b, &["add", "common.txt"]);
    git_in(&wt_b, &["commit", "-q", "-m", "det b"]);

    // Dirty `common.txt` in `main` so both detached committed sources overlap with `main`.
    t.write("common.txt", "dirty main\n");

    let repo = t.repo();
    let m = map::build(&repo, &policy(), &MapOptions::default()).unwrap();

    let dirty_ov = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "common.txt")
        .expect("common.txt dirty overlap");
    let detached_holders: Vec<&str> = dirty_ov
        .holders
        .iter()
        .filter(|h| h.starts_with("detached:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        detached_holders.len(),
        2,
        "both detached worktrees sharing basename must appear with distinct labels: {dirty_ov:?}"
    );
    assert_ne!(detached_holders[0], detached_holders[1]);

    // Pairwise branch/detached overlap must also keep both distinct labels.
    assert!(
        m.overlaps.iter().any(|o| o.a != o.b
            && o.a.starts_with("detached:")
            && o.b.starts_with("detached:")
            && o.files.iter().any(|f| f == "common.txt")),
        "expected pairwise overlap between the two detached worktrees: {:?}",
        m.overlaps
    );

    let _ = std::fs::remove_dir_all(&parent_a);
    let _ = std::fs::remove_dir_all(&parent_b);
}
