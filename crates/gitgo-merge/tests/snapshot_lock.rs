//! One snapshot run per repository at a time, submodules included.

mod common;

use common::{TestRepo, seeded};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};

// R3-10: the single-instance lock is `<git dir>/gitgo-merge/
// snapshot.lock`, but a superproject's run snapshotted each submodule
// without that submodule's own lock, so it raced a run started inside the
// submodule. A submodule whose lock is held is now skipped, with a note,
// and the run holding it is asked for one more pass.
#[test]
fn a_submodule_another_run_is_saving_is_skipped_with_a_note() {
    let mut lib = TestRepo::new();
    lib.write("a.txt", "a\n");
    lib.commit("lib");
    let mut app = seeded();
    let url = lib.path().display().to_string();
    app.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "-q",
        "add",
        &url,
        "lib",
    ]);
    app.commit("add lib");
    std::fs::write(app.path().join("lib/a.txt"), "a, edited\n").unwrap();
    let sub = app.path().join("lib");
    let common = std::process::Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(&sub)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    let common = std::path::PathBuf::from(String::from_utf8(common.stdout).unwrap().trim());
    let state = common.join("gitgo-merge");
    std::fs::create_dir_all(&state).unwrap();
    // Stands in for `gitgo merge --repo app/lib snapshot`, running.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state.join("snapshot.lock"))
        .unwrap();
    held.try_lock().unwrap();
    let refs = |dir: &std::path::Path| {
        let out = std::process::Command::new("git")
            .args(["for-each-ref", "--format=%(refname)", "refs/gitgo/"])
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let results = snapshot::take_with_submodules(&app.repo(), &SnapshotOptions::default());
    let (_, r) = results
        .iter()
        .find(|(d, _)| d.ends_with("lib"))
        .unwrap_or_else(|| panic!("{results:?}"));
    match r {
        Ok(Snapshot::Unchanged {
            skipped: Some(note),
            ..
        }) => assert_eq!(note, snapshot::BUSY),
        other => panic!("expected a skip, got {other:?}"),
    }
    assert_eq!(
        refs(&sub),
        "",
        "the submodule was snapshotted under its lock"
    );
    assert!(state.join("snapshot.pending").exists());
    // Let go, the next run saves it.
    held.unlock().unwrap();
    let results = snapshot::take_with_submodules(&app.repo(), &SnapshotOptions::default());
    let (_, r) = results.iter().find(|(d, _)| d.ends_with("lib")).unwrap();
    assert!(matches!(r, Ok(Snapshot::Saved { .. })), "{r:?}");
    assert_eq!(refs(&sub), "refs/gitgo/snapshots/heads/main\n");
}
