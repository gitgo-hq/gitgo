//! `merge-tree` results for every kind of conflict, and the attribute trap.

mod common;

use common::{TestRepo, seeded};
use gitgo_merge::tree::{ConflictKind, NoMerge, merge_tree};

fn kinds_of(t: &mut TestRepo, path: &str) -> (Vec<ConflictKind>, bool) {
    let repo = t.repo();
    let (main, br) = (t.tip("main"), t.tip("br"));
    let m = merge_tree(&repo, &main, &br).unwrap().unwrap();
    assert!(!m.clean, "expected a conflict");
    let c = m
        .conflicts
        .iter()
        .find(|c| c.path == path)
        .unwrap_or_else(|| panic!("{path} not in {:?}", m.conflict_paths()));
    (c.kinds.clone(), c.editable())
}

#[test]
fn clean_merge() {
    let mut t = seeded();
    t.branch("br");
    t.write("new.txt", "x\n");
    t.commit("br");
    t.checkout("main");
    t.write("other.txt", "y\n");
    t.commit("main");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(m.clean);
    assert_eq!(m.conflicts, [] as [gitgo_merge::ConflictFile; 0]);
}

#[test]
fn content_conflict_is_editable() {
    let mut t = seeded();
    t.branch("br");
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("br");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main");
    let (kinds, editable) = kinds_of(&mut t, "base.txt");
    assert_eq!(kinds, vec![ConflictKind::Content]);
    assert!(editable);
}

#[test]
fn add_add_is_editable() {
    let mut t = seeded();
    t.branch("br");
    t.write("new.txt", "branch\n");
    t.commit("br");
    t.checkout("main");
    t.write("new.txt", "main\n");
    t.commit("main");
    let (kinds, editable) = kinds_of(&mut t, "new.txt");
    assert!(kinds.contains(&ConflictKind::AddAdd), "{kinds:?}");
    assert!(editable);
}

#[test]
fn modify_delete_is_not_editable() {
    let mut t = seeded();
    t.branch("br");
    t.rm("base.txt");
    t.commit("br deletes");
    t.checkout("main");
    t.write("base.txt", "one\nchanged\nthree\n");
    t.commit("main edits");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    let c = &m.conflicts[0];
    assert!(c.deleted_on_one_side());
    assert!(c.theirs.is_none() && c.ours.is_some());
    assert!(c.kinds.contains(&ConflictKind::ModifyDelete));
    assert!(!c.editable());
}

#[test]
fn binary_conflict_is_not_editable() {
    let mut t = seeded();
    t.write_bytes("img.bin", b"\x00\x01base");
    t.commit("bin");
    t.branch("br");
    t.write_bytes("img.bin", b"\x00\x01branch");
    t.commit("br");
    t.checkout("main");
    t.write_bytes("img.bin", b"\x00\x01main");
    t.commit("main");
    let (kinds, editable) = kinds_of(&mut t, "img.bin");
    assert!(kinds.contains(&ConflictKind::Binary), "{kinds:?}");
    assert!(!editable, "a binary conflict has no markers to edit");
}

#[test]
fn file_directory_conflict() {
    let mut t = seeded();
    t.branch("br");
    t.write("thing", "a file\n");
    t.commit("file");
    t.checkout("main");
    t.write("thing/inner.txt", "a dir\n");
    t.commit("dir");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean);
    assert!(
        m.conflicts
            .iter()
            .any(|c| c.kinds.contains(&ConflictKind::FileDirectory)),
        "{:?}",
        m.conflicts
    );
    assert!(m.conflicts.iter().all(|c| !c.editable()));
}

#[test]
fn rename_delete_conflict() {
    let mut t = seeded();
    t.branch("br");
    t.git(&["mv", "base.txt", "moved.txt"]);
    t.commit("rename");
    t.checkout("main");
    t.rm("base.txt");
    t.commit("delete");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean);
    assert!(
        m.conflicts
            .iter()
            .all(|c| c.deleted_on_one_side() && !c.editable()),
        "{:?}",
        m.conflicts
    );
}

#[test]
fn mode_conflict_on_top_of_content() {
    let mut t = seeded();
    t.branch("br");
    t.write("base.txt", "one\nBR\nthree\n");
    let p = t.path().join("base.txt");
    let mut perm = std::fs::metadata(&p).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
    std::fs::set_permissions(&p, perm).unwrap();
    t.commit("exec + edit");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("edit");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean);
    let c = &m.conflicts[0];
    assert_eq!(c.theirs.as_ref().unwrap().mode, "100755");
}

#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "three commit ids and their sides"
)]
fn submodule_conflict_is_not_editable() {
    let mut t = seeded();
    let a = "1111111111111111111111111111111111111111";
    let b = "2222222222222222222222222222222222222222";
    let c0 = "3333333333333333333333333333333333333333";
    t.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{c0},sub"),
    ]);
    t.git(&["commit", "-q", "-m", "sub"]);
    t.branch("br");
    t.git(&["update-index", "--cacheinfo", &format!("160000,{a},sub")]);
    t.git(&["commit", "-q", "-m", "sub a"]);
    t.checkout("main");
    t.git(&["update-index", "--cacheinfo", &format!("160000,{b},sub")]);
    t.git(&["commit", "-q", "-m", "sub b"]);
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean);
    let c = m.conflicts.iter().find(|c| c.path == "sub").unwrap();
    assert!(c.kinds.contains(&ConflictKind::Submodule), "{:?}", c.kinds);
    assert!(!c.editable());
}

#[test]
fn unrelated_histories() {
    let mut t = seeded();
    t.git(&["checkout", "-q", "--orphan", "br"]);
    t.git(&["rm", "-rfq", "."]);
    t.write("other.txt", "x\n");
    t.commit("orphan");
    let repo = t.repo();
    let r = merge_tree(&repo, &t.tip("main"), &t.tip("br")).unwrap();
    assert_eq!(r, Err(NoMerge::Unrelated));
}

/// The gap in the shell tool this replaces: in a checkout, `git merge-tree`
/// follows `.gitattributes` from the working tree, so `* merge=union` makes
/// a real conflict come out "clean" with both sides glued together.
#[test]
fn union_attribute_cannot_hide_a_conflict() {
    let mut t = seeded();
    t.write(".gitattributes", "* merge=union\n");
    t.commit("attrs");
    t.branch("br");
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("br");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main");
    // Plain git in this checkout says clean:
    let plain = t.git_raw(&["merge-tree", "--write-tree", "main", "br"]);
    assert!(
        plain.status.success(),
        "precondition: git itself merges with union here"
    );
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean, "gitgo-merge must report the conflict");
    assert_eq!(m.conflict_paths(), vec!["base.txt"]);
}

/// An uncommitted `.gitattributes` in the checkout must not change merges
/// either.
#[test]
fn uncommitted_attributes_do_not_change_merges() {
    let mut t = seeded();
    t.branch("br");
    t.write("base.txt", "one\nBRANCH\nthree\n");
    t.commit("br");
    t.checkout("main");
    t.write("base.txt", "one\nMAIN\nthree\n");
    t.commit("main");
    t.write(".gitattributes", "*.txt merge=union\n");
    let repo = t.repo();
    let m = merge_tree(&repo, &t.tip("main"), &t.tip("br"))
        .unwrap()
        .unwrap();
    assert!(!m.clean);
}

/// `GIT_DIR`, `GIT_INDEX_FILE` and friends inherited from the calling
/// process (a hook, an editor) never redirect gitgo-merge to another
/// repository. Runs this test binary again with a hostile environment.
#[test]
fn inherited_git_env_is_ignored() {
    let mut t = seeded();
    t.branch("only-here");
    t.commit("marker");
    let decoy = TestRepo::new();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "env_child", "--nocapture"])
        .env("GITGO_MERGE_CHILD_REPO", t.path())
        .env("GIT_DIR", decoy.path().join(".git"))
        .env("GIT_WORK_TREE", decoy.path())
        .env("GIT_INDEX_FILE", decoy.path().join("bogus-index"))
        .env("GIT_CONFIG_PARAMETERS", "'core.hooksPath'='/tmp/evil'")
        .env("GIT_EXTERNAL_DIFF", "/bin/false")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("child-ok"));
}

#[test]
fn env_child() {
    let Some(dir) = std::env::var_os("GITGO_MERGE_CHILD_REPO") else {
        return;
    };
    let repo = gitgo_merge::Repo::open(&dir).unwrap();
    let names: Vec<String> = repo
        .branches()
        .unwrap()
        .into_iter()
        .map(|b| b.name)
        .collect();
    assert!(names.contains(&"only-here".to_owned()), "{names:?}");
    println!("child-ok");
}
