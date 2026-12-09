//! The branch map.

mod common;

use common::seeded;
use gitgo_merge::Policy;
use gitgo_merge::map::{MapOptions, State, build};

#[test]
fn every_state_and_pairwise_conflicts() {
    let mut t = seeded();
    t.branch("feat/clean");
    t.write("clean.txt", "c\n");
    t.commit("clean");
    t.checkout("main");
    t.branch("feat/a");
    t.write("shared.txt", "A rewrites shared\n");
    t.commit("a");
    t.checkout("main");
    t.branch("feat/b");
    t.write("shared.txt", "B rewrites shared too\n");
    t.commit("b");
    t.checkout("main");
    t.branch("wip/try");
    t.write("w.txt", "w\n");
    t.commit("w");
    t.checkout("main");
    t.git(&["branch", "old-merged", "main"]);
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main moves");
    t.branch("feat/conflict");
    t.git(&["reset", "-q", "--hard", "main~1"]);
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("conflicting");
    t.checkout("main");

    let m = build(&t.repo(), &Policy::default(), &MapOptions::default()).unwrap();
    let state = |name: &str| {
        m.branches
            .iter()
            .find(|b| b.name == name)
            .unwrap()
            .state
            .clone()
    };
    assert_eq!(state("feat/clean"), State::Clean);
    assert_eq!(state("old-merged"), State::Merged);
    assert_eq!(state("feat/conflict"), State::Conflicts);
    assert!(matches!(state("wip/try"), State::Excluded { .. }));
    let c = m
        .branches
        .iter()
        .find(|b| b.name == "feat/conflict")
        .unwrap();
    assert_eq!(c.conflicts[0].path, "base.txt");
    assert_eq!((c.ahead, c.behind), (1, 1));
    // feat/a and feat/b both rewrite shared.txt: they merge with main but
    // not with each other.
    let o = m
        .overlaps
        .iter()
        .find(|o| {
            (o.a.as_str(), o.b.as_str()) == ("feat/a", "feat/b")
                || (o.a.as_str(), o.b.as_str()) == ("feat/b", "feat/a")
        })
        .unwrap_or_else(|| panic!("{:#?}", m.overlaps));
    assert_eq!(o.files, vec!["shared.txt".to_owned()]);
    assert_eq!(o.conflicts.as_deref(), Some(&["shared.txt".to_owned()][..]));
    assert!(!m.shallow);
    // Nothing in the checkout changed.
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

#[test]
fn nested_branches_never_conflict() {
    let mut t = seeded();
    t.branch("feat/base");
    t.write("shared.txt", "v1\n");
    t.commit("v1");
    t.branch("feat/stacked");
    t.write("shared.txt", "v2\n");
    t.commit("v2");
    t.checkout("main");
    let m = build(&t.repo(), &Policy::default(), &MapOptions::default()).unwrap();
    let o = &m.overlaps[0];
    assert_eq!(o.conflicts.as_deref(), Some(&[][..]));
}

// A bare repository with linked worktrees must still surface dirty worktrees,
// and a staged rename (`git mv shared.txt renamed.txt`) must record `shared.txt`
// so an uncommitted edit to `shared.txt` in another worktree is flagged as a
// dirty overlap.
#[test]
fn bare_repo_linked_worktrees_catch_rename_modify_dirty_overlap() {
    let mut t = seeded();
    t.write("shared.txt", "hello\n");
    t.commit("add shared");

    // Clone to a bare hub repo and attach two linked worktrees.
    let hub = common::TestRepo::new();
    std::fs::remove_dir_all(&hub.dir).unwrap();
    let status = std::process::Command::new("git")
        .args([
            "clone",
            "-q",
            "--bare",
            "--no-local",
            t.path().to_str().unwrap(),
            hub.path().to_str().unwrap(),
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success());

    let wt_ren = hub.path().with_extension("wt-ren");
    let wt_mod = hub.path().with_extension("wt-mod");
    let git_in = |dir: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git_in(
        hub.path(),
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/ren",
            wt_ren.to_str().unwrap(),
            "main",
        ],
    );
    git_in(
        hub.path(),
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/mod",
            wt_mod.to_str().unwrap(),
            "main",
        ],
    );

    // Worktree 1 stages a rename of shared.txt -> renamed.txt.
    git_in(&wt_ren, &["mv", "shared.txt", "renamed.txt"]);
    // Worktree 2 edits shared.txt in place (uncommitted).
    std::fs::write(wt_mod.join("shared.txt"), "hello edited\n").unwrap();

    let repo = gitgo_merge::Repo::open(hub.path()).unwrap();
    assert!(repo.is_bare());
    let m = build(&repo, &Policy::default(), &MapOptions::default()).unwrap();
    assert_eq!(m.dirty_worktrees.len(), 2, "{:#?}", m.dirty_worktrees);
    let overlap = m
        .dirty_overlaps
        .iter()
        .find(|o| o.file == "shared.txt")
        .unwrap_or_else(|| {
            panic!(
                "expected dirty overlap on shared.txt: {:#?}",
                m.dirty_overlaps
            )
        });
    assert!(
        overlap.holders.iter().any(|h| h == "worktree:feat/ren")
            && overlap.holders.iter().any(|h| h == "worktree:feat/mod"),
        "{overlap:#?}"
    );

    let _ = std::fs::remove_dir_all(&wt_ren);
    let _ = std::fs::remove_dir_all(&wt_mod);
}

// `check_local(Staged)` must honour `policy.max_file_bytes` instead of
// falsely blocking files between 4 MiB (`MAX_TEXT`) and `policy.max_file_bytes`,
// and `check_local(WorkingTree)` must never traverse a symlinked parent
// directory to read files outside the repository.
#[test]
fn local_gate_respects_max_file_bytes_and_skips_symlink_ancestors() {
    use gitgo_merge::gate::{CheckScope, check_scope};

    let mut t = seeded();
    // 1. Staged 4.5 MiB binary-safe file under the 50 MiB default policy limit.
    let big = vec![b'a'; (4 << 20) + (512 << 10)];
    std::fs::write(t.path().join("blob.bin"), &big).unwrap();
    t.git(&["add", "blob.bin"]);
    let repo = t.repo();

    let default_policy = Policy::default();
    let report_ok = check_scope(&repo, &default_policy, CheckScope::Staged).unwrap();
    assert!(
        !report_ok.problems.iter().any(|p| p.code == "too_large"),
        "4.5 MiB file should not be blocked under 50 MiB limit: {:#?}",
        report_ok.problems
    );

    let tight_policy = Policy {
        max_file_bytes: 1 << 20,
        ..Policy::default()
    };
    let report_big = check_scope(&repo, &tight_policy, CheckScope::Staged).unwrap();
    assert!(
        report_big.problems.iter().any(|p| p.code == "too_large"),
        "4.5 MiB file should be blocked under 1 MiB limit: {:#?}",
        report_big.problems
    );
    t.git(&["reset", "-q", "HEAD", "blob.bin"]);
    std::fs::remove_file(t.path().join("blob.bin")).unwrap();

    // 2. Working tree: a tracked file's parent directory swapped with a symlink
    // pointing outside the repo must never be read through the symlink.
    #[cfg(unix)]
    {
        t.write("sub/file.txt", "safe\n");
        t.commit("add sub/file.txt");

        let outside = t.path().with_extension("outside");
        std::fs::create_dir_all(&outside).unwrap();
        // Put a marker string inside outside/file.txt that would trigger
        // conflict_marker if `check_working_tree` ever traversed the symlink.
        std::fs::write(
            outside.join("file.txt"),
            "<<<<<<< HEAD\noutside\n=======\ntheirs\n>>>>>>> branch\n",
        )
        .unwrap();

        std::fs::remove_dir_all(t.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(&outside, t.path().join("sub")).unwrap();

        let wt_report = check_scope(&repo, &default_policy, CheckScope::WorkingTree).unwrap();
        assert!(
            wt_report
                .problems
                .iter()
                .any(|p| p.code == "symlink_escape"),
            "expected symlink_escape for escaping parent symlink: {:#?}",
            wt_report.problems
        );
        assert!(
            !wt_report
                .problems
                .iter()
                .any(|p| p.code == "conflict_marker"),
            "must not read files behind an escaping symlinked directory: {:#?}",
            wt_report.problems
        );

        let _ = std::fs::remove_dir_all(&outside);
    }
}
