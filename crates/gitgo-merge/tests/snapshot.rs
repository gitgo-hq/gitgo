//! Snapshots save work without touching the index, HEAD or files.

mod common;

use common::{TestRepo, seeded};
use gitgo_merge::snapshot::{self, Snapshot, SnapshotOptions};

fn take(t: &TestRepo) -> Snapshot {
    snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap()
}

fn saved(s: Snapshot) -> (String, gitgo_merge::Oid, Vec<String>) {
    match s {
        Snapshot::Saved {
            refname,
            commit,
            left_out,
            ..
        } => (refname, commit, left_out),
        other @ Snapshot::Unchanged { .. } => panic!("expected a snapshot, got {other:?}"),
    }
}

#[test]
fn saves_tracked_and_untracked_work_and_changes_nothing() {
    let mut t = seeded();
    t.write(".gitignore", "target/\n");
    t.commit("ignore");
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    t.write("new/untracked.rs", "fn new() {}\n");
    t.write("staged.txt", "staged\n");
    t.git(&["add", "staged.txt"]);
    t.write("target/debug/huge.o", "build output\n");
    let index = std::fs::read(t.path().join(".git/index")).unwrap();
    let status = t.git(&["status", "--porcelain=v1", "-uall"]);
    let head = t.git(&["rev-parse", "HEAD"]);

    let (refname, commit, _) = saved(take(&t));
    assert_eq!(refname, "refs/gitgo/snapshots/heads/main");
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, edited\nthree"
    );
    assert_eq!(t.show(commit.as_str(), "new/untracked.rs"), "fn new() {}");
    assert_eq!(t.show(commit.as_str(), "staged.txt"), "staged");
    assert_ne!(
        t.git_raw(&["cat-file", "-e", &format!("{commit}:target/debug/huge.o")])
            .status
            .code(),
        Some(0)
    );

    assert_eq!(
        std::fs::read(t.path().join(".git/index")).unwrap(),
        index,
        "index untouched"
    );
    assert_eq!(
        t.git(&["status", "--porcelain=v1", "-uall"]),
        status,
        "status untouched"
    );
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head, "HEAD untouched");
    let parents = t.git(&["rev-list", "--parents", "-n", "1", commit.as_str()]);
    assert!(
        parents.ends_with(&head),
        "first parent is the checked-out commit"
    );
}

#[test]
fn unchanged_work_is_not_saved_twice_and_history_chains() {
    let mut t = seeded();
    t.write("a.txt", "1\n");
    let (_, first, _) = saved(take(&t));
    assert!(matches!(take(&t), Snapshot::Unchanged { .. }));
    t.write("a.txt", "2\n");
    let (_, second, _) = saved(take(&t));
    let parents = t.git(&["rev-list", "--parents", "-n", "1", second.as_str()]);
    assert!(
        parents.contains(first.as_str()),
        "previous snapshot is a parent"
    );
    // The first one stays reachable from the ref.
    assert!(
        t.git_raw(&[
            "merge-base",
            "--is-ancestor",
            first.as_str(),
            "refs/gitgo/snapshots/heads/main"
        ])
        .status
        .success()
    );
}

#[test]
fn a_clean_tree_has_nothing_to_save() {
    let t = seeded();
    assert!(matches!(take(&t), Snapshot::Unchanged { .. }));
}

#[test]
fn credentials_and_large_files_are_left_out() {
    let mut t = seeded();
    t.write(".env", "STRIPE_KEY=sk_live_x\n");
    let pem = format!("{}PRIVATE KEY-----\n", "-----BEGIN ");
    t.write("deploy/key.pem", &pem);
    t.write(".env.example", "STRIPE_KEY=\n");
    t.write("web/node_modules/x/index.js", "1\n");
    t.write("big.bin", &"x".repeat(5000));
    t.write("ok.txt", "fine\n");
    let opts = SnapshotOptions {
        max_file_bytes: 1000,
        ..SnapshotOptions::default()
    };
    let (_, commit, left_out) = match snapshot::take(&t.repo(), &opts).unwrap() {
        Snapshot::Saved {
            refname,
            commit,
            left_out,
            ..
        } => (refname, commit, left_out),
        other @ Snapshot::Unchanged { .. } => panic!("{other:?}"),
    };
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(
        tree.contains("ok.txt") && tree.contains(".env.example"),
        "{tree}"
    );
    for bad in [".env\n", "key.pem", "node_modules", "big.bin"] {
        assert!(!format!("{tree}\n").contains(bad), "{bad} saved: {tree}");
    }
    assert!(
        left_out.iter().any(|l| l.contains("big.bin")),
        "{left_out:?}"
    );
}

/// The case the shell tool needed a stale-lock reaper for: another process
/// holds `index.lock`. A snapshot never takes it, so it still works.
#[test]
fn works_while_another_process_holds_index_lock() {
    let t = seeded();
    t.write("base.txt", "edited while git is busy\n");
    let lock = t.path().join(".git/index.lock");
    std::fs::write(&lock, b"").unwrap();
    let (_, commit, _) = saved(take(&t));
    assert!(lock.exists(), "someone else's lock is left alone");
    std::fs::remove_file(&lock).unwrap();
    let _ = commit;
}

#[test]
fn works_in_the_middle_of_a_conflicted_merge() {
    let mut t = seeded();
    t.branch("other");
    t.write("base.txt", "one\nOTHER\nthree\n");
    t.commit("other");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main");
    let out = t.git_raw(&["merge", "other"]);
    assert!(!out.status.success(), "precondition: conflicted merge");
    let index = std::fs::read(t.path().join(".git/index")).unwrap();
    let (_, commit, _) = saved(take(&t));
    assert!(t.show(commit.as_str(), "base.txt").contains("<<<<<<<"));
    assert_eq!(std::fs::read(t.path().join(".git/index")).unwrap(), index);
    assert!(
        t.path().join(".git/MERGE_HEAD").exists(),
        "the merge is still in progress"
    );
    assert!(
        t.git(&["ls-files", "-u"]).contains("base.txt"),
        "still unmerged in the real index"
    );
}

#[test]
fn detached_head_and_linked_worktrees() {
    let mut t = seeded();
    let wt = t.path().with_extension("wt");
    let wt_s = wt.to_string_lossy().into_owned();
    t.git(&["worktree", "add", "-q", "-b", "feat/wt", &wt_s]);
    std::fs::write(wt.join("wt.txt"), "in the linked worktree\n").unwrap();
    t.git(&["checkout", "-q", "--detach", "HEAD"]);
    t.write("detached.txt", "on a detached head\n");
    let results = snapshot::take_all(&t.repo(), &SnapshotOptions::default()).unwrap();
    assert_eq!(results.len(), 2);
    for (_, r) in &results {
        assert!(matches!(r, Ok(Snapshot::Saved { .. })), "{r:?}");
    }
    let refs: Vec<String> = snapshot::list(&t.repo())
        .unwrap()
        .into_iter()
        .map(|(r, _, _)| r)
        .collect();
    assert!(
        refs.contains(&"refs/gitgo/snapshots/heads/feat/wt".to_owned()),
        "{refs:?}"
    );
    assert!(
        refs.iter()
            .any(|r| r.starts_with("refs/gitgo/snapshots/detached/")),
        "{refs:?}"
    );
    let _ = std::fs::remove_dir_all(&wt);
}

#[test]
fn unborn_branch() {
    let t = TestRepo::new();
    t.write("first.txt", "before any commit\n");
    let (_, commit, _) = saved(take(&t));
    let mut t = t;
    assert_eq!(t.show(commit.as_str(), "first.txt"), "before any commit");
}

#[test]
fn deleted_tracked_files_are_recorded() {
    let mut t = seeded();
    std::fs::remove_file(t.path().join("base.txt")).unwrap();
    let (_, commit, _) = saved(take(&t));
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(!tree.contains("base.txt"));
    // And the file is still in HEAD and recoverable.
    assert_eq!(t.show("HEAD", "base.txt"), "one\ntwo\nthree");
}

/// Round 25, repro-141: a tracked directory replaced by a symlink to its
/// new name. git records the paths under the link as deleted; a token in a
/// file reached through it is not read there or named in a pathspec (that
/// stopped `git add`: "beyond a symbolic link"). The file under its real
/// name is still checked and left out.
#[cfg(unix)]
#[test]
fn a_tracked_directory_replaced_by_a_symlink_is_saved() {
    let mut t = seeded();
    t.write("old/src/a.rs", "fn a() {}\n");
    t.write("old/b.rs", "fn b() {}\n");
    t.commit("old");
    std::fs::rename(t.path().join("old"), t.path().join("new")).unwrap();
    std::os::unix::fs::symlink("new", t.path().join("old")).unwrap();
    let token = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
    t.write("new/src/a.rs", &format!("const K: &str = \"{token}\";\n"));
    let (_, commit, left_out) = saved(take(&t));
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(
        tree.contains("new/b.rs") && tree.lines().any(|l| l == "old"),
        "{tree}"
    );
    assert!(!tree.contains("src/a.rs"), "{tree}");
    assert!(
        left_out.iter().any(|l| l.contains("new/src/a.rs")),
        "{left_out:?}"
    );
}

// Round 26, repro-147: a file too big to read for credentials is left out,
// not saved unread (a token at the top of a 9 MB log).
#[test]
fn a_file_too_big_to_read_for_credentials_is_left_out() {
    let mut t = seeded();
    let token = ["ghp_", "Vq7pLz2nRx9tKw4mHb3kQw8zYt6uJp1sDf5g"].concat();
    t.write(
        "debug.log",
        &format!("auth {token}\n{}\n", "x".repeat(9 << 20)),
    );
    t.write("notes.txt", &format!("token {token}\n"));
    t.write("ok.txt", "fine\n");
    let (_, commit, left_out) = saved(take(&t));
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(tree.contains("ok.txt"), "{tree}");
    assert!(
        !tree.contains("debug.log") && !tree.contains("notes.txt"),
        "{tree}"
    );
    assert!(
        left_out
            .iter()
            .any(|l| l.starts_with("debug.log (not read for credentials")),
        "{left_out:?}"
    );
    assert!(
        left_out
            .iter()
            .any(|l| l
                == "notes.txt (holds a credential; untracked: the file on disk is its only copy)"),
        "{left_out:?}"
    );
}

// Round 27, repro-151: data files that sort first never use up the reads a
// small source file after them needs: the smallest are read first, and
// what is past the limit is left out unread.
#[test]
fn small_files_are_read_first_within_the_read_limit() {
    let mut t = seeded();
    for i in 0..6 {
        t.write(&format!("chunks/c{i}.bin"), &"y".repeat(4000));
    }
    t.write("src/feature.rs", "fn feature() {}\n");
    let opts = SnapshotOptions {
        read_bytes: 10_000,
        ..SnapshotOptions::default()
    };
    let (_, commit, left_out) = saved(snapshot::take(&t.repo(), &opts).unwrap());
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(tree.contains("src/feature.rs"), "{tree}");
    let unread: Vec<&String> = left_out
        .iter()
        .filter(|l| l.contains("not read for credentials: past the snapshot's read limit"))
        .collect();
    assert_eq!(unread.len(), 4, "{left_out:?}");
    assert!(
        unread.iter().all(|l| l.starts_with("chunks/")),
        "{left_out:?}"
    );
}

// A credential the checked-out commit already holds kept every later edit
// of the file out of the snapshot: only an edit that adds one does now.
#[test]
fn an_edit_to_a_file_with_a_committed_credential_is_saved() {
    let mut t = seeded();
    let key = ["Zq8v", "Lm3nKp7rTx2wYb5d"].concat();
    t.write(
        "config.yaml",
        &format!("name: app\napi_key: \"{key}\"\nport: 80\n"),
    );
    t.commit("config");
    t.write(
        "config.yaml",
        &format!("name: app\napi_key: \"{key}\"\nport: 8080\n"),
    );
    let (_, commit, left_out) = saved(take(&t));
    assert!(
        t.show(commit.as_str(), "config.yaml")
            .contains("port: 8080"),
        "{left_out:?}"
    );
    assert!(left_out.is_empty(), "{left_out:?}");
    // An edit that adds one (here a second key) is left out, and the
    // committed version kept.
    let token = ["ghp_", "Vq7pLz2nRx9tKw4mHb3kQw8zYt6uJp1sDf5g"].concat();
    t.write(
        "config.yaml",
        &format!("name: app\napi_key: \"{key}\"\nport: 8080\ngh: {token}\n"),
    );
    t.write("notes.md", "more\n");
    let (_, commit, left_out) = saved(take(&t));
    assert!(
        left_out.contains(&"config.yaml (adds a credential)".to_owned()),
        "{left_out:?}"
    );
    assert!(
        t.show(commit.as_str(), "config.yaml").ends_with("port: 80"),
        "{left_out:?}"
    );
}

// `git add` read the files with the repository's config and attributes: a
// `filter.<name>.clean` its config names, switched on by a
// `.gitattributes`, ran on every snapshot (a Stop hook runs one after
// every turn). Files are saved as their own bytes, and no filter runs.
#[test]
fn a_clean_filter_the_repository_names_never_runs() {
    let mut t = seeded();
    t.write(".gitattributes", "* filter=x\n");
    t.commit("attributes");
    let ran = t.path().join(".git").join("ran");
    // Opened before the filter is set: a repository that sets one is
    // refused outright (the snapshot says so and saves nothing).
    let repo = t.repo();
    t.git(&[
        "config",
        "filter.x.clean",
        &format!("touch '{}'; tr a-z A-Z", ran.display()),
    ]);
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    t.write("new.txt", "lower case\n");
    assert!(gitgo_merge::Repo::open(t.path()).is_err());
    let (_, commit, _) = saved(snapshot::take(&repo, &SnapshotOptions::default()).unwrap());
    assert!(!ran.exists(), "the clean filter ran");
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, edited\nthree"
    );
    assert_eq!(t.show(commit.as_str(), "new.txt"), "lower case");
}

// The repository's own `core.excludesFile` was read as the user's, after
// the built-in rules: a `!.env` there brought `.env` into the object store.
#[test]
fn a_negation_in_the_repository_excludes_file_brings_no_env_file_in() {
    let mut t = seeded();
    let list = t.path().join(".git").join("my-excludes");
    std::fs::write(&list, "!.env\n").unwrap();
    t.git(&["config", "core.excludesFile", &list.to_string_lossy()]);
    t.write(".env", "APP_MODE=development-7f3a91\n");
    t.write("notes.md", "more\n");
    let blob = t.git(&["hash-object", ".env"]);
    let _ = take(&t);
    assert!(
        !t.git_raw(&["cat-file", "-e", &blob]).status.success(),
        "`.env` was hashed into the object store"
    );
}

/// Whether the object store holds, loose or packed, a blob with the bytes
/// of the file at `path` as it is on disk now (its id from `git
/// hash-object`, which writes nothing).
fn stored(t: &mut TestRepo, path: &str) -> bool {
    let oid = t.git(&["hash-object", "--no-filters", "--", path]);
    t.git(&[
        "cat-file",
        "--batch-all-objects",
        "--batch-check=%(objectname)",
    ])
    .lines()
    .any(|l| l == oid)
}

// R3-2: credential files that `secret_path` names but the built-in
// excludes did not (`.pgpass`, `credentials.json`, `prod.env`, ...), and
// a tracked `.env` filled in locally, were hashed into the object store by
// `git add` before a filter dropped them from the snapshot by name. They
// are now dropped before anything reads them.
#[test]
fn r3_2_credential_files_are_never_hashed_into_the_object_store() {
    let mut t = seeded();
    t.write(".env", "MAILGUN=\n");
    t.commit("defaults");
    let g_sec = ["GOCSPX", "-q8Zk2LmN4pQ7rS1tU9vW3xY5zA"].concat();
    let mg_prod = ["key-", "3ax6xnjp29jd6fds4gc373sgvjxteol0"].concat();
    let mg_env = ["key-", "9bx7ymkq30ke7gft5hd484thkwyufpm1"].concat();
    let vault = ["hvs.", "CAESIJr32xxxxxxxxxxxxxxxxxxxxxxxxx"].concat();
    let creds_json = format!(
        "{{\"installed\":{{\"client_id\":\"1234-abc.apps.googleusercontent.com\",\"client_secret\":\"{g_sec}\"}}}}\n"
    );
    let prod_env = format!("MAILGUN={mg_prod}\n");
    let vault_tok = format!("{vault}\n");
    let local_env = format!("MAILGUN={mg_env}\n");
    let files: [(&str, &str); 8] = [
        (
            ".pgpass",
            "db.prod.internal:5432:app:app:Sup3rS3cretPw-r32\n",
        ),
        ("credentials.json", &creds_json),
        ("prod.env", &prod_env),
        (".vault-token", &vault_tok),
        (
            "infra/prod.tfstate",
            "{\"outputs\":{\"db_password\":\"r32-tfstate\"}}\n",
        ),
        (
            ".docker/config.json",
            "{\"auths\":{\"r32.example\":{\"auth\":\"dTpw\"}}}\n",
        ),
        ("htpasswd", "admin:$apr1$r32$abcdefghijklmnopqrstu.\n"),
        (".env", &local_env),
    ];
    for (path, content) in files {
        t.write(path, content);
    }
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    let (_, commit, left_out) = saved(take(&t));
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, edited\nthree"
    );
    for (path, _) in files {
        assert!(!stored(&mut t, path), "{path} is in the object store");
        assert!(
            left_out.iter().any(|l| l.starts_with(&format!("{path} ("))),
            "{path} not said: {left_out:?}"
        );
    }
}

// R3-3: a tracked `.gitignore` with `!.env` outranked the built-in rules,
// which reached git only as `core.excludesFile`; `.env` was listed,
// hashed, and only then dropped by name.
#[test]
fn r3_3_a_gitignore_negation_brings_no_env_file_into_the_object_store() {
    let mut t = seeded();
    t.write(".gitignore", "node_modules/\n!.env\n");
    t.commit("ignore");
    let sg = ["SG.", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    t.write(
        ".env",
        &format!("SENDGRID={sg}\nDATABASE=postgres://app:Sup3rS3cretPw@localhost/app\n"),
    );
    t.write("notes.txt", "x\n");
    let (_, commit, left_out) = saved(take(&t));
    assert_eq!(t.show(commit.as_str(), "notes.txt"), "x");
    assert!(!stored(&mut t, ".env"), ".env is in the object store");
    assert!(
        left_out
            .iter()
            .any(|l| l.starts_with(".env (credential-like")),
        "{left_out:?}"
    );
}

// R3-5: the snapshot vetted the files it listed, then ran `git add` with
// pathspec `.`: a tracked file edited, or a new file written, after the
// listing went in unread. A watcher writes both once the listing is done
// (the snapshot's `.user` excludes file appears after it); neither may
// reach the snapshot or the object store.
#[test]
fn r3_5_a_file_changed_after_the_listing_is_not_saved_unread() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut t = seeded();
    t.write("config.py", "DEBUG = False\n");
    t.commit("config");
    t.write("work.txt", "in progress\n");
    let token = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let state = t.path().join(".git").join("gitgo-merge");
    let done = Arc::new(AtomicBool::new(false));
    let fired = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (dir, state, done, fired, token) = (
            t.path().to_path_buf(),
            state.clone(),
            done.clone(),
            fired.clone(),
            token.clone(),
        );
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let listed = std::fs::read_dir(&state).is_ok_and(|d| {
                    d.flatten()
                        .any(|e| e.file_name().to_string_lossy().ends_with(".user"))
                });
                if listed {
                    std::fs::write(
                        dir.join("config.py"),
                        format!("DEBUG = False\nGITHUB = '{token}'\n"),
                    )
                    .unwrap();
                    std::fs::write(dir.join("late.txt"), format!("token: {token}\n")).unwrap();
                    fired.store(true, Ordering::SeqCst);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    let result = take(&t);
    done.store(true, Ordering::SeqCst);
    watcher.join().unwrap();
    assert!(
        fired.load(Ordering::SeqCst),
        "the watcher never saw the listing end"
    );
    let (_, commit, _) = saved(result);
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(!tree.contains("late.txt"), "{tree}");
    assert!(
        !t.show(commit.as_str(), "config.py").contains("ghp_"),
        "config.py with the token is in the snapshot"
    );
    assert!(
        !stored(&mut t, "config.py"),
        "config.py with the token is in the object store"
    );
    assert!(
        !stored(&mut t, "late.txt"),
        "late.txt is in the object store"
    );
}

// R3-9: an excludes file read as UTF-8 text: one non-UTF-8 byte (a Latin-1
// comment) made it "no excludes", silently, and what it ignores was saved.
// It is read as bytes now; one too big to read saves nothing, and says so.
#[test]
fn r3_9_an_excludes_file_is_read_as_bytes_and_one_too_big_saves_nothing() {
    let mut t = seeded();
    std::fs::write(
        t.path().join(".git/info/exclude"),
        b"# notes caf\xe9 (Latin-1)\nprivate/\n",
    )
    .unwrap();
    t.write(
        "private/key.txt",
        "vendor login: ops / Hunter2-Hunter2-r39\n",
    );
    t.write("base.txt", "one\ntwo, edited\nthree\n");
    let (_, commit, _) = saved(take(&t));
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(!tree.contains("private/"), "{tree}");
    assert!(!stored(&mut t, "private/key.txt"));
    let mut big = b"private/\n".to_vec();
    big.resize((1 << 20) + 10, b'#');
    std::fs::write(t.path().join(".git/info/exclude"), &big).unwrap();
    t.write("base.txt", "one\ntwo, edited again\nthree\n");
    let refs = t.git(&["for-each-ref", "--format=%(objectname)", "refs/gitgo/"]);
    let err = snapshot::take(&t.repo(), &SnapshotOptions::default()).unwrap_err();
    assert!(err.to_string().contains("nothing saved"), "{err}");
    assert!(err.to_string().contains("over 1 MiB"), "{err}");
    assert_eq!(
        t.git(&["for-each-ref", "--format=%(objectname)", "refs/gitgo/"]),
        refs
    );
}

// Staged edits to a tracked credential-like path (`.env`) trigger `git reset`
// on the private index under `plain_git_dir`; `GIT_WORK_TREE=.` must be set so
// mixed `git reset` succeeds while `no_attributes: true` keeps filters off.
#[test]
fn staged_tracked_env_edit_resets_to_head_under_plain_git_dir() {
    let mut t = seeded();
    t.write(".env", "MODE=placeholder\n");
    t.commit("commit placeholder .env");
    t.write(".env", "MODE=edited-secret-value\n");
    t.git(&["add", ".env"]);
    t.write("base.txt", "one\ntwo, edited\nthree\n");

    let (_, commit, left_out) = saved(take(&t));
    assert!(
        left_out.iter().any(|l| l.starts_with(".env (")),
        "expected .env in left_out: {left_out:?}"
    );
    assert_eq!(
        t.show(commit.as_str(), ".env"),
        "MODE=placeholder",
        "staged edit to tracked .env must be reset back to HEAD in snapshot"
    );
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, edited\nthree"
    );
}

// Already-staged files matching disk are omitted by `ls-files --modified/--others`,
// so `snapshot::take` must also scan staged blobs from `diff-index --cached`
// for credentials before committing the snapshot tree.
#[test]
fn already_staged_files_are_scanned_for_credentials() {
    let mut t = seeded();
    t.write("tracked_cfg.py", "DEBUG = False\n");
    t.commit("add clean tracked_cfg.py");

    let token_new = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let token_mod = ["ghp_", "Z9yX7wV5uT3sR1qP9nM7kJ5hG3fE1dC9bA7x"].concat();

    // Newly staged file holding a credential.
    t.write("config.py", &format!("TOKEN = '{token_new}'\n"));
    t.git(&["add", "config.py"]);
    // Tracked file edited with a credential and staged.
    t.write(
        "tracked_cfg.py",
        &format!("DEBUG = False\nTOKEN = '{token_mod}'\n"),
    );
    t.git(&["add", "tracked_cfg.py"]);
    // Unrelated clean work so the snapshot still commits.
    t.write("base.txt", "one\ntwo, clean work\nthree\n");

    let (_, commit, left_out) = saved(take(&t));
    let tree = t.git(&["ls-tree", "-r", "--name-only", commit.as_str()]);
    assert!(
        !tree.contains("config.py"),
        "newly staged secret file must not be in snapshot tree: {tree}"
    );
    assert!(
        left_out
            .iter()
            .any(|l| l.contains("config.py") && l.contains("credential")),
        "expected config.py in left_out: {left_out:?}"
    );
    assert_eq!(
        t.show(commit.as_str(), "tracked_cfg.py"),
        "DEBUG = False",
        "staged secret edit on tracked file must be reset back to HEAD in snapshot"
    );
    assert!(
        left_out
            .iter()
            .any(|l| l.contains("tracked_cfg.py") && l.contains("credential")),
        "expected tracked_cfg.py in left_out: {left_out:?}"
    );
    assert_eq!(
        t.show(commit.as_str(), "base.txt"),
        "one\ntwo, clean work\nthree"
    );
}
