//! Integration tests for repository capability detection, explicit opt-in
//! partial-clone hydration, colocated Jujutsu (`jj`) support, and speculative
//! parallel deterministic gate pre-validation.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{TestRepo, seeded};
use gitgo_merge::gate::{self, CheckScope};
use gitgo_merge::map::{self, MapOptions};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};
use gitgo_merge::train::{self, Outcome, TargetMove, TrainOptions, TrainReport};
use gitgo_merge::{Policy, Repo};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}{}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "gitgo-track3-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn bare_clone_of(t: &TestRepo) -> TestRepo {
    let mut b = TestRepo::new();
    std::fs::remove_dir_all(&b.dir).unwrap();
    let src = t.path().to_string_lossy().into_owned();
    let dst = b.dir.to_string_lossy().into_owned();
    let out = Command::new("git")
        .args(["clone", "-q", "--bare", "--no-local", &src, &dst])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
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

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix of standard, shallow, partial, and colocated jj repos"
)]
fn capabilities_detects_normal_partial_shallow_and_jj_colocated() {
    let root = scratch_dir("caps");

    // 1. Standard full clone: capabilities.is_standard() == true and omitted from JSON.
    let mut t = seeded();
    t.write("more.txt", "second commit\n");
    t.commit("second");
    let repo = t.repo();
    let caps = repo.capabilities();
    assert!(caps.is_standard(), "{caps:?}");
    assert!(!caps.partial_clone);
    assert_eq!(caps.partial_filter, None);
    assert!(!caps.shallow);
    assert!(!caps.jj_colocated);

    let m = map::build(&repo, &Policy::default(), &MapOptions::default()).unwrap();
    let map_json = serde_json::to_value(&m).unwrap();
    assert!(
        map_json.get("capabilities").is_none(),
        "standard repo should omit capabilities from map JSON: {map_json}"
    );
    let tr = train::run(&repo, &Policy::default(), &TrainOptions::default()).unwrap();
    let train_json = serde_json::to_value(&tr).unwrap();
    assert!(
        train_json.get("capabilities").is_none(),
        "standard repo should omit capabilities from train JSON: {train_json}"
    );
    assert!(
        train_json.get("hydrated_objects").is_none(),
        "zero hydrated_objects should be omitted from train JSON: {train_json}"
    );

    // 2. Bare upstream for shallow and partial clones.
    let upstream = root.join("upstream.git");
    run_git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            t.path().to_str().unwrap(),
            upstream.to_str().unwrap(),
        ],
    );
    run_git(&upstream, &["config", "uploadpack.allowfilter", "true"]);
    let file_url = format!("file://{}", upstream.display());

    // 3. Shallow clone.
    let shallow_dir = root.join("shallow");
    run_git(
        &root,
        &[
            "clone",
            "-q",
            "--depth=1",
            &file_url,
            shallow_dir.to_str().unwrap(),
        ],
    );
    let shallow_repo = Repo::open(&shallow_dir).unwrap();
    let shallow_caps = shallow_repo.capabilities();
    assert!(shallow_caps.shallow, "{shallow_caps:?}");
    assert!(!shallow_caps.partial_clone, "{shallow_caps:?}");
    assert!(!shallow_caps.jj_colocated, "{shallow_caps:?}");
    assert!(!shallow_caps.is_standard());
    let shallow_map =
        map::build(&shallow_repo, &Policy::default(), &MapOptions::default()).unwrap();
    let shallow_json = serde_json::to_value(&shallow_map).unwrap();
    assert_eq!(shallow_json["capabilities"]["shallow"], true);

    // 4. Partial clone (`--filter=blob:none`).
    let partial_dir = root.join("partial");
    run_git(
        &root,
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            &file_url,
            partial_dir.to_str().unwrap(),
        ],
    );
    let partial_repo = Repo::open(&partial_dir).unwrap();
    let partial_caps = partial_repo.capabilities();
    assert!(partial_caps.partial_clone, "{partial_caps:?}");
    assert_eq!(partial_caps.partial_filter.as_deref(), Some("blob:none"));
    assert!(!partial_caps.shallow, "{partial_caps:?}");
    assert!(!partial_caps.jj_colocated, "{partial_caps:?}");
    let partial_map =
        map::build(&partial_repo, &Policy::default(), &MapOptions::default()).unwrap();
    let partial_json = serde_json::to_value(&partial_map).unwrap();
    assert_eq!(partial_json["capabilities"]["partial_clone"], true);
    assert_eq!(partial_json["capabilities"]["partial_filter"], "blob:none");

    // 5. Colocated `.jj/` directory (and symlink `.jj` MUST NOT be followed).
    #[cfg(unix)]
    {
        let decoy = root.join("decoy-jj");
        std::fs::create_dir_all(&decoy).unwrap();
        std::os::unix::fs::symlink(&decoy, t.path().join(".jj")).unwrap();
        assert!(
            !repo.capabilities().jj_colocated,
            "symlink .jj must not be reported as jj_colocated"
        );
        std::fs::remove_file(t.path().join(".jj")).unwrap();
    }
    std::fs::create_dir_all(t.path().join(".jj/repo")).unwrap();
    let jj_caps = repo.capabilities();
    assert!(jj_caps.jj_colocated, "{jj_caps:?}");
    assert!(!jj_caps.is_standard());

    // Linked worktree of a colocated main checkout also surfaces `jj_colocated: true`.
    let wt_dir = root.join("linked-wt");
    run_git(
        t.path(),
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt/branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    let wt_repo = Repo::open(&wt_dir).unwrap();
    assert!(wt_repo.capabilities().jj_colocated);

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn hydrate_partial_opt_in_lands_missing_branch_while_default_stays_offline() {
    let root = scratch_dir("hydrate-e2e");
    let mut src = seeded();
    // Create a branch that modifies `base.txt` (needs merge-base blob too),
    // adds a new file, and removes an intermediate file (needs history blob).
    src.branch("feat/partial");
    src.write("ephemeral.txt", "intermediate commit contents\n");
    src.commit("add ephemeral");
    src.rm("ephemeral.txt");
    src.write("base.txt", "one\ntwo\nTHREE\n");
    src.write("feature.txt", "new feature payload\n");
    src.commit("finish feature");
    src.checkout("main");
    src.write("base.txt", "ONE\ntwo\nthree\n");
    src.commit("main advances");

    let upstream = root.join("upstream.git");
    run_git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            src.path().to_str().unwrap(),
            upstream.to_str().unwrap(),
        ],
    );
    run_git(&upstream, &["config", "uploadpack.allowfilter", "true"]);

    let partial = root.join("partial");
    run_git(
        &root,
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            &format!("file://{}", upstream.display()),
            partial.to_str().unwrap(),
        ],
    );
    run_git(&partial, &["branch", "feat/partial", "origin/feat/partial"]);
    // Detach HEAD so `main` is not checked out and moves cleanly via CAS.
    run_git(&partial, &["checkout", "-q", "--detach", "HEAD"]);

    let repo = Repo::open(&partial).unwrap();
    assert!(repo.capabilities().partial_clone);
    let main_before = repo.commit("main").unwrap();

    // Default run (`hydrate_partial: false`): stays 100% offline, hydrates 0 objects,
    // and cannot merge/scan missing promisor objects.
    let offline = train::run(&repo, &Policy::default(), &TrainOptions::default());
    match offline {
        Ok(r) => {
            assert_eq!(r.hydrated_objects, 0);
            assert_eq!(r.target_move, TargetMove::Unchanged);
            assert!(
                matches!(outcome(&r, "feat/partial"), Outcome::Deferred { .. }),
                "expected deferred without hydration, got {:#?}",
                r.branches
            );
        }
        Err(e) => {
            // If `merge-tree` fails directly because base/feature blobs are missing
            // under GIT_NO_LAZY_FETCH=1, main still must not move.
            assert_eq!(repo.commit("main").unwrap(), main_before, "{e}");
        }
    }
    assert_eq!(repo.commit("main").unwrap(), main_before);

    // Explicit opt-in run (`hydrate_partial: true`): hydrates missing objects and lands!
    let hydrated = train::run(
        &repo,
        &Policy::default(),
        &TrainOptions {
            hydrate_partial: true,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    assert!(
        hydrated.hydrated_objects >= 3,
        "expected >= 3 hydrated objects (base, feature, intermediate), got {}",
        hydrated.hydrated_objects
    );
    assert!(hydrated.capabilities.partial_clone);
    assert!(
        matches!(outcome(&hydrated, "feat/partial"), Outcome::Merged { .. }),
        "{:#?}",
        hydrated.branches
    );
    assert!(
        matches!(
            hydrated.target_move,
            TargetMove::Moved { dry_run: false, .. }
        ),
        "{:?}",
        hydrated.target_move
    );
    let json = serde_json::to_value(&hydrated).unwrap();
    assert_eq!(
        json["hydrated_objects"].as_u64(),
        Some(hydrated.hydrated_objects as u64)
    );
    let merged_base = run_git(&partial, &["show", "main:base.txt"]);
    assert_eq!(merged_base, "ONE\ntwo\nTHREE");
    let merged_feat = run_git(&partial, &["show", "main:feature.txt"]);
    assert_eq!(merged_feat, "new feature payload");

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end colocated jj coverage across map, check, snapshot, and train"
)]
fn colocated_jj_snapshot_excludes_dot_jj_and_gate_blocks_committing_dot_jj() {
    let mut t = seeded();
    // Simulate a colocated Jujutsu `.jj/` directory WITHOUT `.jj/.gitignore` so
    // git sees `.jj/` as untracked unless excluded by GitGo itself.
    t.write(".jj/repo/op_store/op001", "local jj operation log\n");
    t.write(".jj/working_copy/checkout", "local jj working copy\n");
    t.write("base.txt", "one\ntwo\nthree\nedited\n");
    t.write("untracked.txt", "real user work\n");

    let repo = t.repo();
    assert!(repo.capabilities().jj_colocated);

    // 1. `map::build` surfaces `jj_colocated: true` and excludes `.jj/` from dirty worktrees.
    let m = map::build(&repo, &Policy::default(), &MapOptions::default()).unwrap();
    assert!(m.capabilities.jj_colocated);
    for wt in &m.dirty_worktrees {
        assert!(
            !wt.files.iter().any(|f| f.contains(".jj")),
            "dirty_worktrees leaked .jj: {wt:?}"
        );
    }

    // 2. Working-tree check ignores untracked `.jj/` metadata on disk.
    let wt_check = gate::check_scope(&repo, &Policy::default(), CheckScope::WorkingTree).unwrap();
    assert_eq!(
        wt_check.blocking, 0,
        "untracked .jj/ on disk must not break check_scope(WorkingTree): {wt_check:#?}"
    );

    // 3. Snapshot saves real edits/untracked files while excluding `.jj/**`.
    let snap = snapshot::take(&repo, &SnapshotOptions::default()).unwrap();
    let commit = match snap {
        Snapshot::Saved {
            commit, left_out, ..
        } => {
            assert!(
                left_out.is_empty(),
                "colocated .jj/ must not show up as credential left_out: {left_out:?}"
            );
            commit
        }
        other @ Snapshot::Unchanged { .. } => panic!("expected Snapshot::Saved, got {other:?}"),
    };
    let tree_files = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(
        tree_files.lines().any(|l| l == "untracked.txt"),
        "{tree_files}"
    );
    assert!(
        !tree_files
            .lines()
            .any(|l| l == ".jj" || l.starts_with(".jj/")),
        "snapshot leaked .jj/: {tree_files}"
    );

    // Even if `.gitignore` explicitly negates `!.jj/`, snapshot STILL excludes `.jj/**`.
    t.write(".gitignore", "!.jj/\n");
    t.write("untracked.txt", "real user work v2\n");
    let snap2 = snapshot::take(&repo, &SnapshotOptions::default()).unwrap();
    let commit2 = match snap2 {
        Snapshot::Saved { commit, .. } => commit,
        other @ Snapshot::Unchanged { .. } => panic!("expected Snapshot::Saved, got {other:?}"),
    };
    let tree_files2 = t.git(&["ls-tree", "-r", "--name-only", commit2.as_str()]);
    assert!(
        !tree_files2
            .lines()
            .any(|l| l == ".jj" || l.starts_with(".jj/")),
        "snapshot leaked .jj/ with !.jj/ gitignore: {tree_files2}"
    );

    // Clean up working-tree edits before testing branch commits and staged checks.
    std::fs::remove_file(t.path().join(".gitignore")).unwrap();
    std::fs::remove_file(t.path().join("untracked.txt")).unwrap();
    t.git(&["checkout", "--", "base.txt"]);

    // 4. Staging a `.jj/` path is blocked by `check_scope(Staged)` with `jj_path`.
    t.git(&["add", "-f", ".jj/repo/op_store/op001"]);
    let staged_check = gate::check_scope(&repo, &Policy::default(), CheckScope::Staged).unwrap();
    assert!(
        staged_check
            .problems
            .iter()
            .any(|p| p.code == "jj_path" && p.severity == gate::Severity::Block),
        "expected jj_path block on staged .jj/: {staged_check:#?}"
    );
    t.git(&["reset", "-q", "HEAD", "--", ".jj/repo/op_store/op001"]);

    // 5. A branch attempting to commit `.jj/` (or a symlink into `.jj/`) is held
    //    by `train::run` EVEN with `allow_ci: true`, while a clean `jj` bookmark
    //    lands cleanly and `refs/jj/*` is ignored in check clones.
    t.branch("feat/bad-jj");
    t.git(&["add", "-f", ".jj/repo/op_store/op001"]);
    t.git(&["commit", "-q", "-m", "leak jj metadata"]);
    t.checkout("main");

    #[cfg(unix)]
    {
        t.branch("feat/bad-jj-link");
        std::os::unix::fs::symlink(".jj/repo/op_store/op001", t.path().join("jj-link")).unwrap();
        t.git(&["add", "jj-link"]);
        t.git(&["commit", "-q", "-m", "link into jj"]);
        t.checkout("main");
    }

    t.branch("jj-bookmark-clean");
    t.write("clean.txt", "clean jj bookmark work\n");
    t.git(&["add", "clean.txt"]);
    t.git(&["commit", "-q", "-m", "clean bookmark"]);
    t.checkout("main");
    let main_tip = t.tip("main");
    t.git(&["update-ref", "refs/jj/keep/01234567", main_tip.as_str()]);
    // Detach HEAD so train moves `main` via CAS while `.jj/` stays on disk.
    t.git(&["checkout", "-q", "--detach", "HEAD"]);

    let allow_ci = Policy {
        allow_ci: true,
        ..Policy::default()
    };
    let check_dir = t.path().with_extension("check");
    let tr = train::run(
        &repo,
        &allow_ci,
        &TrainOptions {
            check: Some("true".into()),
            check_dir: Some(check_dir.clone()),
            ..TrainOptions::default()
        },
    )
    .unwrap();
    assert!(tr.capabilities.jj_colocated);
    match outcome(&tr, "feat/bad-jj") {
        Outcome::Held { reason } => {
            assert!(
                reason.contains("jj_path"),
                "expected jj_path hold: {reason}"
            );
        }
        other => panic!("expected feat/bad-jj to be held, got {other:?}"),
    }
    #[cfg(unix)]
    match outcome(&tr, "feat/bad-jj-link") {
        Outcome::Held { reason } => {
            assert!(
                reason.contains("jj_path"),
                "expected jj_path hold on symlink: {reason}"
            );
        }
        other => panic!("expected feat/bad-jj-link to be held, got {other:?}"),
    }
    assert!(
        matches!(outcome(&tr, "jj-bookmark-clean"), Outcome::Merged { .. }),
        "{:#?}",
        tr.branches
    );
    // Internal `refs/jj/*` must not be mirrored into the check clone.
    let check_refs = run_git(&check_dir, &["for-each-ref", "--format=%(refname)"]);
    assert!(
        !check_refs.lines().any(|r| r.starts_with("refs/jj/")),
        "check clone mirrored refs/jj/*: {check_refs}"
    );
}

fn normalized_outcomes(
    r: &TrainReport,
) -> Vec<(
    String,
    String,
    Vec<gate::Problem>,
    Option<gitgo_merge::drop::DropReport>,
)> {
    r.branches
        .iter()
        .map(|b| {
            let tag = match &b.outcome {
                Outcome::Merged { fast_forward, .. } => format!("merged:{fast_forward}"),
                Outcome::Ready { fast_forward, .. } => format!("ready:{fast_forward}"),
                Outcome::AlreadyMerged => "already_merged".to_owned(),
                Outcome::Skipped { reason } => format!("skipped:{reason}"),
                Outcome::Deferred { reason } => format!("deferred:{reason}"),
                Outcome::Held { reason } => format!("held:{reason}"),
            };
            (b.branch.clone(), tag, b.problems.clone(), b.dropped.clone())
        })
        .collect()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "multi-branch train setup covering conflicts, holds, drops, and clean merges"
)]
fn parallel_gates_matches_serial_exactly_across_clean_conflicts_holds_and_drops() {
    let mut t = seeded();
    t.write(
        "drop_target.rs",
        "pub fn alpha() { println!(\"keep alpha line intact\"); }\npub fn beta() { println!(\"keep beta line intact\"); }\n",
    );
    t.commit("seed drop_target");

    // Branch 1 (oldest): conflicts with main on `shared.txt`.
    t.branch("feat/01-conflict");
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"branch conflict body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\n",
    );
    t.commit("conflict edit");
    t.checkout("main");

    // Branch 2: immutable hold (hardcoded GitHub PAT credential).
    t.branch("feat/02-secret");
    t.write(
        "creds.rs",
        "pub const TOKEN: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\";\n",
    );
    t.commit("add secret");
    t.checkout("main");

    // Branch 3: clean landing (moves accumulator `acc` forward!).
    t.branch("feat/03-clean-a");
    t.write("clean_a.txt", "clean feature a\n");
    t.write("overlap.txt", "owned by clean-a\n");
    t.commit("clean a");
    t.checkout("main");

    // Branch 4: clean against initial main, but conflicts with `feat/03-clean-a` -> Deferred!
    t.branch("feat/04-overlap-a");
    t.write("overlap.txt", "conflicting version from overlap-a\n");
    t.commit("overlap a");
    t.checkout("main");

    // Branch 5: merges main later and silently drops a line main added -> Held for drop!
    t.branch("feat/05-drop");
    t.write("feat_drop_extra.txt", "some feature work\n");
    t.commit("feature work before drop");
    t.checkout("main");

    // Advance main with conflicting edit + a line `feat/05-drop` will silently drop.
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"main conflict body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\n",
    );
    t.write(
        "drop_target.rs",
        "pub fn alpha() { println!(\"keep alpha line intact\"); }\npub fn main_guard() { verify_authorization_token(); }\npub fn beta() { println!(\"keep beta line intact\"); }\n",
    );
    t.commit("main updates");

    // Have `feat/05-drop` merge `main` but drop `main_guard()`.
    t.checkout("feat/05-drop");
    t.git(&["merge", "--no-commit", "--no-ff", "main"]);
    t.write(
        "drop_target.rs",
        "pub fn alpha() { println!(\"keep alpha line intact\"); }\npub fn beta() { println!(\"keep beta line intact\"); }\n",
    );
    t.git(&["add", "drop_target.rs"]);
    t.git(&["commit", "-q", "-m", "merge main (dropped guard)"]);
    t.checkout("main");

    // Branch 6: clean landing after `acc` has moved.
    t.branch("feat/06-clean-b");
    t.write("clean_b.txt", "clean feature b\n");
    t.commit("clean b");
    t.checkout("main");

    // Clone into two identical bare repositories: run serial on one, parallel on the other.
    let b_serial = bare_clone_of(&t);
    let b_parallel = bare_clone_of(&t);
    let repo_serial = b_serial.repo();
    let repo_parallel = b_parallel.repo();

    let r_serial = train::run(
        &repo_serial,
        &Policy::default(),
        &TrainOptions {
            parallel_gates: false,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    let r_parallel = train::run(
        &repo_parallel,
        &Policy::default(),
        &TrainOptions {
            parallel_gates: true,
            ..TrainOptions::default()
        },
    )
    .unwrap();

    // Verify every expected outcome class actually triggered!
    assert!(matches!(
        outcome(&r_parallel, "feat/01-conflict"),
        Outcome::Held { .. }
    ));
    assert!(matches!(
        outcome(&r_parallel, "feat/02-secret"),
        Outcome::Held { .. }
    ));
    assert!(matches!(
        outcome(&r_parallel, "feat/03-clean-a"),
        Outcome::Merged { .. }
    ));
    assert!(matches!(
        outcome(&r_parallel, "feat/04-overlap-a"),
        Outcome::Deferred { .. }
    ));
    assert!(matches!(
        outcome(&r_parallel, "feat/05-drop"),
        Outcome::Held { .. }
    ));
    assert!(matches!(
        outcome(&r_parallel, "feat/06-clean-b"),
        Outcome::Merged { .. }
    ));

    // Assert 100% identical branch order, outcomes, reasons, problems, and drop reports!
    assert_eq!(
        normalized_outcomes(&r_parallel),
        normalized_outcomes(&r_serial)
    );

    // Assert 100% identical final merged tree on `main`!
    let to_serial = match &r_serial.target_move {
        TargetMove::Moved { to, .. } => to,
        other => panic!("serial did not move: {other:?}"),
    };
    let to_parallel = match &r_parallel.target_move {
        TargetMove::Moved { to, .. } => to,
        other => panic!("parallel did not move: {other:?}"),
    };
    assert_eq!(
        repo_parallel.tree_of(to_parallel).unwrap(),
        repo_serial.tree_of(to_serial).unwrap(),
        "parallel and serial trains must produce identical merged trees"
    );
}

#[test]
fn parallel_gates_still_catches_cross_branch_migration_collision() {
    let mut t = seeded();
    t.write("migrations/0001_init.sql", "CREATE TABLE t1 (id INT);\n");
    t.commit("init migration");

    t.branch("feat/mig-a");
    t.write(
        "migrations/0002_users.sql",
        "CREATE TABLE users (id INT);\n",
    );
    t.commit("add 0002 users");
    t.checkout("main");

    t.branch("feat/mig-b");
    t.write(
        "migrations/0002_orders.sql",
        "CREATE TABLE orders (id INT);\n",
    );
    t.commit("add 0002 orders");
    t.checkout("main");

    let b_serial = bare_clone_of(&t);
    let b_parallel = bare_clone_of(&t);

    let r_serial = train::run(
        &b_serial.repo(),
        &Policy::default(),
        &TrainOptions {
            parallel_gates: false,
            ..TrainOptions::default()
        },
    )
    .unwrap();
    let r_parallel = train::run(
        &b_parallel.repo(),
        &Policy::default(),
        &TrainOptions {
            parallel_gates: true,
            ..TrainOptions::default()
        },
    )
    .unwrap();

    assert!(matches!(
        outcome(&r_parallel, "feat/mig-a"),
        Outcome::Merged { .. }
    ));
    match outcome(&r_parallel, "feat/mig-b") {
        Outcome::Held { reason } => assert!(
            reason.contains("migration_number"),
            "expected migration_number hold: {reason}"
        ),
        other => panic!("expected feat/mig-b held for migration collision, got {other:?}"),
    }
    assert_eq!(
        normalized_outcomes(&r_parallel),
        normalized_outcomes(&r_serial)
    );
}
