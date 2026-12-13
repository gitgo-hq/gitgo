//! Snapshots of uncommitted work.
//!
//! [`take`] commits everything in a working tree, untracked files included,
//! to `refs/gitgo/snapshots/heads/<branch>`, and changes nothing else:
//!
//! * the user's index is copied, never written, so `index.lock` is never
//!   taken and a concurrent `git add` or `git commit` cannot collide with
//!   it;
//! * `HEAD`, the branch and the files on disk are untouched;
//! * ignored files stay out, and so do credential-like files, files over the
//!   size limit and `node_modules`, even when not ignored;
//! * a snapshot whose tree matches the previous one is not written again.
//!
//! Each snapshot's parents are the commit checked out and the previous
//! snapshot, so the whole history of saves stays reachable from one ref (and
//! its reflog). Restore a file with
//! `git restore --source=refs/gitgo/snapshots/heads/<branch> -- <path>`.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::checked::Checked;
use crate::git::{Opts, check_refname, clip};
use crate::policy::{jj_dir, node_modules, secret_path};
use crate::worktree::{slug, state_dir};
use crate::{Error, Oid, Repo, now};

/// Snapshot ref namespace.
pub const PREFIX: &str = "refs/gitgo/snapshots/";

/// Monotonic suffix so concurrent snapshots within the same process never
/// collide on the same `<pid>.<ts>` temporary index file.
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum snapshot passes run while holding a submodule snapshot lock when
/// another caller marks `snapshot.pending`.
const SNAPSHOT_PASSES: usize = 3;

/// Default maximum snapshots returned per ref by [`list`] and [`list_chain`].
pub const DEFAULT_LIST_LIMIT: usize = 20;

/// One snapshot commit in a snapshot ref's chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub refname: String,
    pub commit: Oid,
    pub timestamp: i64,
    pub subject: String,
}

/// File-name rules git lists files with, so it never walks into what is
/// dropped anyway. Not what keeps a file out: [`never_saved`] decides that
/// by name before anything is read, and holds every path git lists to
/// these rules too, whatever a `.gitignore` brings back in.
const EXCLUDES: &str = "node_modules/\n.env\n.env.*\n.envrc\n.dev.vars\n.npmrc\n.pypirc\n*.pem\n*.key\n*.p12\n*.pfx\n*.jks\n*.keystore\nid_rsa\nid_dsa\nid_ecdsa\nid_ed25519\n.netrc\n.git-credentials\n!*.example\n!*.sample\n!*.template\n";

/// Untracked files past this count are left out (only tracked changes are
/// saved) and the snapshot says so.
const MAX_UNTRACKED: usize = 5000;

/// A file larger than this is not read for credentials, so not saved.
const READ_MAX: u64 = 8 << 20;

/// An excludes file (`core.excludesFile`, `info/exclude`) larger than this
/// is not read, and nothing is saved: what it ignores cannot be told.
const EXCLUDES_MAX: u64 = 1 << 20;

/// Bytes of file contents handed to one `git fast-import`.
const BLOB_BATCH: usize = 32 << 20;

/// Said of an untracked file left out: nothing else holds it.
const ONLY_COPY: &str = "untracked: the file on disk is its only copy";
const ONLY_COPY_CREDENTIAL_LIKE: &str =
    "credential-like; untracked: the file on disk is its only copy";

#[derive(Debug, Clone)]
pub struct SnapshotOptions {
    /// Files larger than this are left out.
    pub max_file_bytes: u64,
    /// Files read for credentials, at most this much in all, the smallest
    /// first; a file past it is left out unread.
    pub read_bytes: u64,
    /// Save untracked (not ignored) files too.
    pub untracked: bool,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: 50 * 1024 * 1024,
            read_bytes: 256 << 20,
            untracked: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Snapshot {
    /// A new snapshot.
    Saved {
        refname: String,
        commit: Oid,
        /// Paths that differ from the checked-out commit.
        changed: usize,
        /// Paths left out (credentials, size, `node_modules`, too many
        /// untracked files).
        left_out: Vec<String>,
    },
    /// Nothing changed since the last snapshot (or nothing to save).
    Unchanged {
        refname: String,
        /// Paths still left out: "nothing new" is not "everything saved".
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        left_out: Vec<String>,
        /// Not taken, and why: another run holds this repository's
        /// snapshot lock (a submodule a run inside it is saving). That run
        /// takes another pass.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skipped: Option<String>,
    },
}

/// Snapshots the working tree `repo` runs in.
///
/// Only bytes read and vetted here reach the object store. The candidate
/// files are listed; every path that [`never_saved`] names (credentials,
/// `node_modules`, the built-in excludes) is dropped by its name before
/// anything is read, whatever a `.gitignore` says; each file left is read
/// once, scanned, and exactly those bytes are written as a blob
/// ([`BlobWriter`]); the private index is then built from the vetted
/// (mode, blob, path) list. There is no `git add`: git never hashes a file
/// from the disk on its own, so a file changed after it was read, or
/// written after the listing, is not saved unread.
#[allow(
    clippy::too_many_lines,
    reason = "one pass: index copy, list, vet, write, filter, write-tree, commit, CAS"
)]
pub fn take(repo: &Repo, opts: &SnapshotOptions) -> Result<Snapshot, Error> {
    if repo.is_bare() {
        return Err(Error::Invalid(
            "a bare repository has no working tree to snapshot".into(),
        ));
    }
    let head = repo.ref_target("HEAD")?;
    let refname = snapshot_ref(repo)?;
    let prev = repo.ref_target(&refname)?;

    // A private copy of the index, which only this run writes. Copying is
    // safe while others write the index: git replaces it by rename, so a
    // reader sees a whole old file or a whole new one.
    let dir = state_dir(repo)?;
    let ts = now();
    sweep_stale_scratch(&dir, ts);
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let scratch = dir.join(format!(
        "snapshot-index.{}.{}.{seq}",
        std::process::id(),
        ts
    ));
    let real_index = repo.git_dir().join("index");
    let _cleanup = Cleanup(scratch.clone());
    // Git trusts an entry's file times only when the file is older than the
    // index. A copy written now looks newer than the real index, so an edit
    // made in the same second as the last index write would look clean: the
    // copy keeps the real index's time, after every write. Read before the
    // copy: an index replaced in between only looks older, which is safe.
    let index_time = fs::metadata(&real_index).and_then(|m| m.modified()).ok();
    let keep_index_time = || {
        index_time.is_some_and(|t| {
            fs::OpenOptions::new()
                .write(true)
                .open(&scratch)
                .and_then(|f| f.set_modified(t))
                .is_ok()
        })
    };
    let copied = match fs::copy(&real_index, &scratch) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let env = vec![("GIT_INDEX_FILE", scratch.to_string_lossy().into_owned())];
    // Calls that need a work tree (`ls-files`, `update-index --no-assume-unchanged`
    // / `--no-skip-worktree`, and `reset`) still run with `no_attributes: true`
    // (pointing `GIT_DIR` at the bare `plain_git_dir` so repository config and
    // clean filters never run) and pass `GIT_WORK_TREE=.` explicitly so git
    // does not treat the stand-in git directory as bare.
    let mut disk_env = env.clone();
    disk_env.push(("GIT_WORK_TREE", ".".to_owned()));
    // The files on disk are listed without the repository's git directory
    // (see `disk` below), so the copy must stand alone: a split index's
    // shared part lives there (`no_attributes: false` so git sees the real
    // git dir to read `sharedindex.*`; `--no-split-index` runs no filter).
    // One that cannot be made whole, or whose time cannot be kept, is
    // started again from the commit.
    let copied = copied
        && keep_index_time()
        && repo
            .run_with(
                &["update-index", "--no-split-index"],
                &Opts {
                    no_attributes: false,
                    ..Opts::index(&env, None)
                },
            )?
            .success()
        && keep_index_time();
    if !copied {
        let _ = fs::remove_file(&scratch);
        from_head(repo, &env, head.as_ref())?;
    }
    // `assume-unchanged` and `skip-worktree` hide an edited file from the
    // listing; it would be silently missing from the snapshot. Clear them
    // in the copy, keeping skip-worktree only on paths not on disk
    // (outside a sparse checkout's cone).
    unhide(repo, &disk_env)?;
    // `unhide` may have written the copy again.
    if copied && !keep_index_time() {
        let _ = fs::remove_file(&scratch);
        from_head(repo, &env, head.as_ref())?;
        unhide(repo, &disk_env)?;
    }
    // Conflicted entries (a merge or rebase in progress) become plain files
    // with their markers: that is the work as it stands.
    let mut left_out = Vec::new();
    let excludes = scratch.with_file_name(format!(
        "{}.exclude",
        scratch
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    ));
    let _cleanup_excludes = Cleanup(excludes.clone());
    // Overriding `core.excludesFile` drops the user's own global ignores,
    // and listing without the git directory drops its `info/exclude`;
    // carry both over, as bytes, or the snapshot keeps what they hide. One
    // that cannot be read is not "nothing ignored": nothing is saved.
    // The built-in rules come last; they only keep git from listing what
    // [`never_saved`] drops anyway, which is decided by name below.
    let mut user = match user_excludes(repo) {
        Checked::Checked(b) => b,
        Checked::NotChecked(why) => return Err(nothing_saved(&why)),
    };
    match repo_excludes(repo) {
        Checked::Checked(b) => {
            user.push(b'\n');
            user.extend_from_slice(&b);
        }
        Checked::NotChecked(why) => return Err(nothing_saved(&why)),
    }
    user.push(b'\n');
    // Colocated Jujutsu metadata (`.jj/`) lives next to `.git/` in the
    // working tree and must never be walked or swept into snapshots, nor
    // falsely reported as a credential in `left_out`.
    user.extend_from_slice(b".jj/\n");
    fs::write(&excludes, [user.as_slice(), EXCLUDES.as_bytes()].concat())?;
    // What lists the files on disk (`ls-files`) runs with none of the
    // repository's config or attributes: a `filter.<name>.clean` or
    // `process` command its config names, switched on by a `.gitattributes`
    // a branch brought, would run on every save. Files are saved as their
    // raw bytes. The work tree is named via `disk_env`, as git otherwise
    // takes the stand-in git directory as bare.
    let fs_pins = file_system_pins(repo)?;
    let filemode = !fs_pins.iter().any(|p| p == "core.filemode=false");
    let symlinks = !fs_pins.iter().any(|p| p == "core.symlinks=false");
    let disk = |excludes: &std::path::Path| Opts {
        env: disk_env.clone(),
        no_attributes: true,
        config: fs_pins
            .iter()
            .cloned()
            .chain([format!("core.excludesFile={}", excludes.display())])
            .collect(),
        ..Opts::default()
    };
    // Names as git listed them, for the few that are not UTF-8 (Linux): the
    // file on disk and the index need the bytes, not the lossy name shown.
    let raw_names: std::cell::RefCell<std::collections::HashMap<String, Vec<u8>>> =
        std::cell::RefCell::default();
    let listed_with = |args: &[&str], excludes: &std::path::Path| -> Result<Vec<String>, Error> {
        let out = repo.ok_with(args, &disk(excludes))?;
        Ok(out
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let name = String::from_utf8_lossy(p).into_owned();
                if std::str::from_utf8(p).is_err() {
                    raw_names.borrow_mut().insert(name.clone(), p.to_vec());
                }
                name
            })
            .collect())
    };
    let raw = |path: &str| -> Vec<u8> {
        raw_names
            .borrow()
            .get(path)
            .cloned()
            .unwrap_or_else(|| path.as_bytes().to_vec())
    };
    let listed = |args: &[&str]| listed_with(args, &excludes);
    let full = |path: &str| {
        #[cfg(unix)]
        let rel = {
            use std::os::unix::ffi::OsStrExt as _;
            std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&raw(path)))
        };
        #[cfg(not(unix))]
        let rel = std::path::PathBuf::from(path);
        repo.dir().join(rel)
    };
    // A tracked path under a directory that is now a symlink: git records
    // it as deleted, and so does the snapshot. Never read through the link.
    let beyond_link = |path: &str| {
        let abs = full(path);
        let rel = abs.strip_prefix(repo.dir()).unwrap_or(&abs).to_path_buf();
        rel.ancestors()
            .skip(1)
            .filter(|a| !a.as_os_str().is_empty())
            .any(|a| {
                fs::symlink_metadata(repo.dir().join(a)).is_ok_and(|m| m.file_type().is_symlink())
            })
    };
    // Tracked files that differ from the index copy (deleted ones too).
    let mut modified = match listed(&["ls-files", "-z", "--modified"]) {
        Ok(m) => m,
        Err(Error::Git(e)) if index_unreadable(&e) => {
            // A copied index git cannot read here (a split index whose
            // shared part lives elsewhere): start from the commit instead.
            let _ = fs::remove_file(&scratch);
            from_head(repo, &env, head.as_ref())?;
            unhide(repo, &disk_env)?;
            listed(&["ls-files", "-z", "--modified"])?
        }
        Err(e) => return Err(e),
    };
    // An unmerged path is listed once per stage.
    modified.dedup();
    let others = if opts.untracked {
        listed(&["ls-files", "-z", "--others", "--exclude-standard"])?
    } else {
        Vec::new()
    };
    // The mode each tracked path has in the index copy.
    let index_modes: std::collections::HashMap<Vec<u8>, String> = {
        let out = repo.ok_with(&["ls-files", "-z", "--stage"], &Opts::index(&env, None))?;
        out.split(|b| *b == 0)
            .filter_map(|rec| {
                let tab = rec.iter().position(|b| *b == b'\t')?;
                let mode = String::from_utf8_lossy(rec[..tab].split(|b| *b == b' ').next()?);
                Some((rec[tab + 1..].to_vec(), mode.into_owned()))
            })
            .collect()
    };
    if opts.untracked {
        // Kept out by the rules above though the repository does not ignore
        // them: said, or a `.env` someone relies on is lost unseen.
        let user_only = excludes.with_extension("user");
        let _cleanup_user = Cleanup(user_only.clone());
        fs::write(&user_only, &user)?;
        let ignored = [
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ];
        let anyway: std::collections::BTreeSet<String> =
            listed_with(&ignored, &user_only)?.into_iter().collect();
        let kept_out: Vec<String> = listed_with(&ignored, &excludes)?
            .into_iter()
            .filter(|p| !anyway.contains(p) && !jj_dir(p.trim_end_matches('/')))
            .collect();
        for p in kept_out.iter().take(50) {
            let why = if node_modules(p.trim_end_matches('/')) {
                "node_modules"
            } else {
                ONLY_COPY_CREDENTIAL_LIKE
            };
            left_out.push(format!("{p} ({why})"));
        }
        if kept_out.len() > 50 {
            left_out.push(format!(
                "{} more path(s) kept out by name ({ONLY_COPY_CREDENTIAL_LIKE} or node_modules)",
                kept_out.len() - 50
            ));
        }
    }
    // Decided by name and `lstat` alone: nothing is read yet.
    let mut removed: Vec<String> = Vec::new();
    let mut gitlinks: Vec<(String, Oid)> = Vec::new();
    // Files and links to read: path, tracked, the index mode.
    let mut todo: Vec<(String, bool, Option<String>)> = Vec::new();
    for path in modified {
        let index_mode = index_modes.get(&raw(&path)).cloned();
        if beyond_link(&path) {
            removed.push(path);
            continue;
        }
        if let Some(why) = never_saved(&path) {
            // Tracked already: the committed (or staged) version is kept.
            left_out.push(format!("{path} ({why})"));
            continue;
        }
        match fs::symlink_metadata(full(&path)) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                removed.push(path);
            }
            Err(_) => left_out.push(format!(
                "{path} (could not be read; the last committed version is kept)"
            )),
            Ok(m) if m.is_dir() => {
                if index_mode.as_deref() == Some("160000") {
                    // A submodule: its own snapshot saves its work; here,
                    // the commit it has checked out.
                    if let Some(oid) = submodule_head(&full(&path)) {
                        gitlinks.push((path, oid));
                    }
                } else {
                    // A file that is now a directory: what is in it is
                    // untracked, listed on its own.
                    removed.push(path);
                }
            }
            Ok(m) if m.is_file() || m.file_type().is_symlink() => {
                todo.push((path, true, index_mode));
            }
            Ok(_) => left_out.push(format!(
                "{path} (not a regular file; the last committed version is kept)"
            )),
        }
    }
    let mut new_files: Vec<String> = Vec::new();
    for path in others {
        if jj_dir(&path) {
            continue;
        }
        if path.ends_with('/') {
            // A repository of its own inside this one.
            left_out.push(format!("{path} (nested repository)"));
            continue;
        }
        if beyond_link(&path) {
            continue;
        }
        if let Some(why) = never_saved(&path) {
            left_out.push(format!("{path} ({why}; {ONLY_COPY})"));
            continue;
        }
        match fs::symlink_metadata(full(&path)) {
            Ok(m) if m.is_file() || m.file_type().is_symlink() => new_files.push(path),
            // Gone since the listing, or not a file: nothing to save.
            _ => {}
        }
    }
    if opts.untracked {
        // Counted file by file: one untracked directory can hold a hundred
        // thousand files.
        if let Some(dirs) = trim_untracked(&new_files, MAX_UNTRACKED) {
            for (dir, n) in &dirs {
                left_out.push(format!("{dir}/ ({n} untracked files)"));
            }
            let prefixes: Vec<String> = dirs.iter().map(|(d, _)| format!("{d}/")).collect();
            new_files.retain(|f| !prefixes.iter().any(|p| f.starts_with(p.as_str())));
        } else {
            left_out.push(format!(
                "({} untracked files at the top level: only tracked changes saved)",
                new_files.len()
            ));
            new_files.clear();
        }
    }
    todo.extend(new_files.into_iter().map(|p| (p, false, None)));
    // Files read for credentials: up to 8 MB each and `read_bytes` in all,
    // the smallest first, so data files never use up the reads a source
    // file needs and a snapshot stays quick. A file is saved only once read
    // and scanned: past a limit it is left out, never saved unread.
    let mut by_len: Vec<(u64, usize)> = Vec::new();
    let mut vetted: Vec<(usize, &'static str, Vec<u8>)> = Vec::new();
    for (i, (path, tracked, _)) in todo.iter().enumerate() {
        let only = if *tracked { "" } else { ONLY_COPY };
        // Re-check ancestor symlinks right before `symlink_metadata` / `read_link`
        // to close the window between listing time and stat/read_link.
        if beyond_link(path) {
            left_out.push(format!(
                "{path} (not saved: a parent directory is a link{})",
                sep(only)
            ));
            continue;
        }
        let Ok(m) = fs::symlink_metadata(full(path)) else {
            continue;
        };
        if m.file_type().is_symlink() {
            // A link is saved as its target, which is a name, not content.
            if beyond_link(path) {
                left_out.push(format!(
                    "{path} (not saved: a parent directory is a link{})",
                    sep(only)
                ));
                continue;
            }
            match fs::read_link(full(path)) {
                Ok(t) => vetted.push((i, "120000", os_bytes(t.as_os_str()))),
                Err(_) => left_out.push(format!("{path} (could not be read{})", sep(only))),
            }
            continue;
        }
        if m.len() > opts.max_file_bytes {
            left_out.push(format!("{path} (too large{})", sep(only)));
        } else if m.len() > READ_MAX {
            left_out.push(format!(
                "{path} (not read for credentials: over 8 MB{})",
                sep(only)
            ));
        } else {
            by_len.push((m.len(), i));
        }
    }
    by_len.sort_unstable();
    let mut total = 0u64;
    for (len, i) in by_len {
        let (path, tracked, index_mode) = &todo[i];
        let only = if *tracked { "" } else { ONLY_COPY };
        if total.saturating_add(len) > opts.read_bytes {
            left_out.push(format!(
                "{path} (not read for credentials: past the snapshot's read limit, smallest files first{})",
                sep(only)
            ));
            continue;
        }
        total += len;
        // The ancestor check ran at listing time; a parent directory may
        // have become a link since. Check again right before the open.
        if beyond_link(path) {
            left_out.push(format!(
                "{path} (not read for credentials: a parent directory is a link{})",
                sep(only)
            ));
            continue;
        }
        let bytes = match read_once(&full(path), READ_MAX.min(opts.max_file_bytes)) {
            Checked::Checked(b) => b,
            Checked::NotChecked(why) => {
                left_out.push(format!("{path} ({why}{})", sep(only)));
                continue;
            }
        };
        if let Some(why) = credential(repo, head.as_ref(), path, *tracked, &bytes) {
            left_out.push(format!("{path} ({why}{})", sep(only)));
            continue;
        }
        let index_mode = index_mode.as_deref();
        // Without links on this file system, a link is checked out as a
        // file holding its target; without modes, the index keeps the one
        // it had.
        let mode = if !symlinks && index_mode == Some("120000") {
            "120000"
        } else if (filemode && is_executable(&full(path)))
            || (!filemode && index_mode == Some("100755"))
        {
            "100755"
        } else {
            "100644"
        };
        vetted.push((i, mode, bytes));
    }
    // Exactly the bytes read and scanned, written as blobs; then the index
    // copy takes them by (mode, blob, path). Removals first, so a file that
    // became a directory makes room for what is in it.
    let mut info: Vec<u8> = Vec::new();
    let zero = repo.empty_tree().zero_like();
    for p in &removed {
        info.extend_from_slice(format!("0 {zero}\t").as_bytes());
        info.extend_from_slice(&raw(p));
        info.push(0);
    }
    let mut writer = BlobWriter::new(repo, &scratch);
    let mut written: Vec<(usize, &'static str, Oid)> = Vec::new();
    for (i, mode, bytes) in vetted {
        writer.add(i, mode, &bytes, &mut written)?;
    }
    writer.flush(&mut written)?;
    let mut vetted_oids: std::collections::HashSet<(Vec<u8>, Oid)> =
        std::collections::HashSet::with_capacity(written.len());
    for (i, mode, oid) in &written {
        let raw_name = raw(&todo[*i].0);
        vetted_oids.insert((raw_name.clone(), oid.clone()));
        info.extend_from_slice(format!("{mode} {oid}\t").as_bytes());
        info.extend_from_slice(&raw_name);
        info.push(0);
    }
    for (p, oid) in &gitlinks {
        info.extend_from_slice(format!("160000 {oid}\t").as_bytes());
        info.extend_from_slice(&raw(p));
        info.push(0);
    }
    if !info.is_empty() {
        repo.ok_with(
            &["update-index", "-z", "--index-info"],
            &Opts::index(&env, Some(&info)),
        )?;
    }
    // What the copy now holds beyond HEAD; drop what must not be saved.
    let base = head
        .as_ref()
        .map_or_else(|| repo.empty_tree().clone(), Clone::clone);
    let staged = repo.ok_with(
        &[
            "diff-index",
            "--cached",
            "-z",
            "--raw",
            "--no-renames",
            "--end-of-options",
            base.as_str(),
        ],
        &Opts::index(&env, None),
    )?;
    let changes = crate::git::parse_raw_diff(&staged)?;
    // Each change's path as git wrote it: a name that is not UTF-8 reaches
    // update-index and reset as its bytes, not as the name shown.
    let mut raw_paths: Vec<&[u8]> = Vec::new();
    let mut fields = staged.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let Some(meta) = fields.next() {
        if meta.starts_with(b":")
            && let Some(p) = fields.next()
        {
            raw_paths.push(p);
        }
    }
    if raw_paths.len() != changes.len() {
        return Err(Error::Git(
            "git diff-index: a record without its path".into(),
        ));
    }
    let mut remove: Vec<u8> = Vec::new();
    let mut restore: Vec<&[u8]> = Vec::new();
    let sizes = repo.object_sizes(
        &changes
            .iter()
            .filter(|c| c.status != 'D')
            .map(|c| &c.new_oid)
            .collect::<Vec<_>>(),
    )?;
    let mut size_iter = sizes.into_iter();
    let mut staged_to_scan: Vec<(u64, usize)> = Vec::new();
    for (idx, (c, raw_path)) in changes.iter().zip(&raw_paths).enumerate() {
        if c.status == 'D' {
            continue;
        }
        let obj = size_iter.next().flatten();
        let size = obj.as_ref().map_or(0, |(_, s)| *s);
        let path = c.path().to_owned();
        let why = if secret_path(&path) {
            Some("credential-like")
        } else if node_modules(&path) {
            Some("node_modules")
        } else if jj_dir(&path) {
            Some("jujutsu metadata")
        } else if size > opts.max_file_bytes {
            Some("too large")
        } else if c.new_mode == "160000" && c.old_mode != "160000" {
            Some("nested repository")
        } else if c.new_mode != "120000"
            && c.new_mode != "160000"
            && !vetted_oids.contains(&(raw_path.to_vec(), c.new_oid.clone()))
        {
            // Already-staged blobs (skipped by `ls-files --modified/--others`
            // because disk matches `.git/index`, or retained after a rejected
            // unstaged edit) still need credential scanning before committing.
            match obj.as_ref() {
                None => Some("not read for credentials: could not be read"),
                Some((kind, _)) if kind != "blob" => {
                    Some("not read for credentials: could not be read")
                }
                Some((_, s)) if *s > READ_MAX => Some("not read for credentials: over 8 MB"),
                Some((_, s)) => {
                    staged_to_scan.push((*s, idx));
                    None
                }
            }
        } else {
            None
        };
        if let Some(why) = why {
            drop_staged(
                c,
                raw_path,
                &path,
                why,
                &mut left_out,
                &mut remove,
                &mut restore,
            );
        }
    }
    if !staged_to_scan.is_empty() {
        staged_to_scan.sort_unstable();
        let mut to_read: Vec<usize> = Vec::new();
        for (len, idx) in staged_to_scan {
            if total.saturating_add(len) > opts.read_bytes {
                let c = &changes[idx];
                drop_staged(
                    c,
                    raw_paths[idx],
                    c.path(),
                    "not read for credentials: past the snapshot's read limit, smallest files first",
                    &mut left_out,
                    &mut remove,
                    &mut restore,
                );
                continue;
            }
            total += len;
            to_read.push(idx);
        }
        if !to_read.is_empty() {
            let oids: Vec<&Oid> = to_read.iter().map(|&idx| &changes[idx].new_oid).collect();
            let blobs = repo.blobs(&oids, READ_MAX)?;
            for (idx, blob) in to_read.into_iter().zip(blobs) {
                let c = &changes[idx];
                let path = c.path();
                let why = match blob {
                    None => Some("not read for credentials: could not be read"),
                    Some(bytes) => {
                        let tracked = c.status != 'A' && c.old_mode != "120000";
                        credential(repo, head.as_ref(), path, tracked, &bytes)
                    }
                };
                if let Some(why) = why {
                    drop_staged(
                        c,
                        raw_paths[idx],
                        path,
                        why,
                        &mut left_out,
                        &mut remove,
                        &mut restore,
                    );
                }
            }
        }
    }
    if !remove.is_empty() {
        repo.ok_with(
            &["update-index", "-z", "--index-info"],
            &Opts::index(&env, Some(&remove)),
        )?;
    }
    if !restore.is_empty()
        && let Some(h) = &head
    {
        // On standard input: thousands of paths overflow the argument list.
        let mut list: Vec<u8> = Vec::new();
        for p in &restore {
            list.extend_from_slice(p);
            list.push(0);
        }
        repo.ok_with(
            // `--no-refresh`: a refresh reads the files on disk, with the
            // repository's filters. `disk_env` sets `GIT_WORK_TREE=.` while
            // keeping `no_attributes: true` (`plain_git_dir`), because mixed
            // `git reset` refuses to run on a bare repository.
            &[
                "reset",
                "-q",
                "--no-refresh",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
                h.as_str(),
            ],
            &Opts::index(&disk_env, Some(&list)),
        )?;
    }
    let tree = Oid::parse(&String::from_utf8_lossy(
        &repo.ok_with(&["write-tree"], &Opts::index(&env, None))?,
    ))?;
    let unchanged_from_prev = match &prev {
        Some(p) => repo.tree_of(p)? == tree,
        None => false,
    };
    let unchanged_from_head = match &head {
        Some(h) => repo.tree_of(h)? == tree,
        None => tree == *repo.empty_tree(),
    };
    if unchanged_from_prev || unchanged_from_head {
        return Ok(Snapshot::Unchanged {
            refname,
            left_out,
            skipped: None,
        });
    }
    let paths_changed = repo.diff_tree(&base, &tree)?.len();
    let mut message = format!(
        "snapshot: {paths_changed} path(s) on {}\n\nSaved by gitgo-merge snapshot from {}.\n",
        refname.trim_start_matches(PREFIX),
        repo.dir().display()
    );
    if !left_out.is_empty() {
        message.push_str("\nLeft out:\n");
        for l in left_out.iter().take(50) {
            let _ = writeln!(message, "* {l}");
        }
        if left_out.len() > 50 {
            let _ = writeln!(message, "* and {} more", left_out.len() - 50);
        }
    }
    // Two worktrees on one branch share its ref, and their runs do not wait
    // on each other: one that lost the race goes on top of the other's.
    let mut prev = prev;
    for _ in 0..3 {
        let mut parents: Vec<&Oid> = Vec::new();
        if let Some(h) = &head {
            parents.push(h);
        }
        if let Some(p) = &prev
            && Some(p) != head.as_ref()
        {
            parents.push(p);
        }
        let commit = repo.commit_tree(&tree, &parents, &message)?;
        // `update_ref_cas` reports a name clash as an error, a lost race as false.
        if repo.update_ref_cas(&refname, &commit, prev.as_ref(), "gitgo-merge: snapshot")? {
            return Ok(Snapshot::Saved {
                refname,
                commit,
                changed: paths_changed,
                left_out,
            });
        }
        let now = repo.ref_target(&refname)?;
        if now == prev {
            return Err(crate::train::stuck_ref(repo, &refname));
        }
        prev = now;
        if let Some(p) = &prev
            && repo.tree_of(p)? == tree
        {
            return Ok(Snapshot::Unchanged {
                refname,
                left_out,
                skipped: None,
            });
        }
    }
    Err(Error::Conflict(format!(
        "{refname} kept moving during the snapshot; try again"
    )))
}

/// The error that says nothing was saved, and why.
fn nothing_saved(why: &str) -> Error {
    Error::Invalid(format!("nothing saved: {why}"))
}

/// Starts the index copy again from `head` (or empty).
fn from_head(repo: &Repo, env: &[(&str, String)], head: Option<&Oid>) -> Result<(), Error> {
    match head {
        Some(h) => repo.ok_with(
            &["read-tree", "--end-of-options", h.as_str()],
            &Opts::index(env, None),
        )?,
        None => repo.ok_with(&["read-tree", "--empty"], &Opts::index(env, None))?,
    };
    Ok(())
}

/// Why `path` is never saved, decided by its name before anything reads
/// it, whatever a `.gitignore` says (a `!.env` there brings `.env` back
/// into git's listing, not into a snapshot): `node_modules`, and
/// credential-like names ([`secret_path`] and the rules in [`EXCLUDES`]).
fn never_saved(path: &str) -> Option<&'static str> {
    if node_modules(path) {
        Some("node_modules")
    } else if jj_dir(path) {
        Some("jujutsu metadata")
    } else if secret_path(path) || builtin_excluded(path) {
        Some("credential-like")
    } else {
        None
    }
}

/// Whether the file-name rules in [`EXCLUDES`] leave out `path`, in any
/// of its [`crate::pathname::spellings`]; the last rule that matches wins,
/// as in git.
fn builtin_excluded(path: &str) -> bool {
    crate::pathname::spellings(path).iter().any(|p| {
        let base = p.rsplit('/').next().unwrap_or(p);
        let mut out = false;
        for rule in EXCLUDES.lines().filter(|r| !r.ends_with('/')) {
            match rule.strip_prefix('!') {
                Some(neg) if glob(neg, base) => out = false,
                None if glob(rule, base) => out = true,
                _ => {}
            }
        }
        out
    })
}

/// `name` against a pattern with at most one `*`.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((pre, post)) => {
            name.len() >= pre.len() + post.len() && name.starts_with(pre) && name.ends_with(post)
        }
    }
}

/// `; {note}`, or nothing when `note` is empty.
fn sep(note: &str) -> String {
    if note.is_empty() {
        String::new()
    } else {
        format!("; {note}")
    }
}

/// The bytes of a name on disk (a link's target).
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().as_bytes().to_vec()
    }
}

/// Whether the file at `path` has its owner's execute bit, as git reads it.
fn is_executable(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::symlink_metadata(path).is_ok_and(|m| m.permissions().mode() & 0o100 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Records a staged index entry that must not be saved: adds it to `left_out`,
/// removes newly added entries from the scratch index, and schedules tracked
/// entries to be reset back to `HEAD`.
fn drop_staged<'a>(
    c: &crate::git::Change,
    raw_path: &'a [u8],
    path: &str,
    why: &str,
    left_out: &mut Vec<String>,
    remove: &mut Vec<u8>,
    restore: &mut Vec<&'a [u8]>,
) {
    let msg = format!("{path} ({why})");
    if !left_out.contains(&msg) {
        left_out.push(msg);
    }
    if c.status == 'A' {
        remove.extend_from_slice(format!("0 {}\t", c.new_oid.zero_like()).as_bytes());
        remove.extend_from_slice(raw_path);
        remove.push(0);
    } else {
        // Tracked already: keep the committed version.
        restore.push(raw_path);
    }
}

/// Flags passed to `open(2)` when reading a working-tree file: refuse to
/// follow a trailing symlink (`O_NOFOLLOW`) and never block on a FIFO or
/// device (`O_NONBLOCK`). Constants match the platform's C headers so the
/// crate keeps `#![forbid(unsafe_code)]` and zero C-FFI dependencies.
#[cfg(unix)]
pub(crate) fn open_nofollow_nonblock_flags() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        // O_NONBLOCK (0x0004) | O_NOFOLLOW (0x0100)
        0x0004 | 0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
        )
    ))]
    {
        // O_NONBLOCK (0x0800) | O_NOFOLLOW (0x8000)
        0x0800 | 0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        // O_NONBLOCK (0x0080) | O_NOFOLLOW (0x20000)
        0x0080 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        // O_NONBLOCK (0x4000) | O_NOFOLLOW (0x20000)
        0x4000 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))
    ))]
    {
        // O_NONBLOCK (0x0800) | O_NOFOLLOW (0x20000)
        0x0800 | 0x20000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        // O_NONBLOCK (0x0080) | O_NOFOLLOW (0x20000)
        0x0080 | 0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    {
        0
    }
}

/// Opens `path` read-only without following a trailing symlink and without
/// blocking on a FIFO.
fn open_nofollow_nonblock(path: &std::path::Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    opts.open(path)
}

/// The bytes of the file at `path`, read once, at most `cap`. A file
/// replaced (by a link or FIFO, say) between the look and the read, or grown
/// past `cap`, is not read: never "nothing found".
fn read_once(path: &std::path::Path, cap: u64) -> Checked<Vec<u8>> {
    use std::io::Read as _;
    let not = |why: &str| Checked::not_checked(format!("not read for credentials: {why}"));
    let Ok(before) = fs::symlink_metadata(path) else {
        return not("could not be read");
    };
    if !before.is_file() {
        return not("replaced while it was read");
    }
    let Ok(file) = open_nofollow_nonblock(path) else {
        return not("could not be read");
    };
    let Ok(opened) = file.metadata() else {
        return not("could not be read");
    };
    if !opened.is_file() || !same_file(&before, &opened) {
        return not("replaced while it was read");
    }
    let mut bytes = Vec::new();
    if file.take(cap + 1).read_to_end(&mut bytes).is_err() {
        return not("could not be read");
    }
    if bytes.len() as u64 > cap {
        return not("grew while it was read");
    }
    Checked::Checked(bytes)
}

/// Whether two looks at a path saw the same file.
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

/// The commit a submodule checked out at `dir` is at, when it has its own
/// repository there (else its entry stays as it is). Opened on its own so
/// the superproject's pinned `GIT_DIR` never masks the submodule and its
/// config passes the same allow-list check.
fn submodule_head(dir: &std::path::Path) -> Option<Oid> {
    if !dir.join(".git").exists() {
        return None;
    }
    let sub = Repo::open(dir).ok()?;
    sub.commit("HEAD").ok()
}

/// Why `bytes`, read from `path`, must not be saved: a credential the file
/// holds (untracked), or one the edit adds to the checked-out commit's
/// version (tracked: one already committed is in the object store, and
/// holding the file for it would lose every later edit).
fn credential(
    repo: &Repo,
    head: Option<&Oid>,
    path: &str,
    tracked: bool,
    bytes: &[u8],
) -> Option<&'static str> {
    if !crate::gate::adds_secret(path, &[], bytes) {
        return None;
    }
    if !tracked {
        return Some("holds a credential");
    }
    // The checked-out commit's version, when it has one that can be read:
    // without it the whole file counts as added. `cat-file --batch` reads
    // a path ending in CR as another file.
    let committed = head.filter(|_| !path.ends_with('\r')).and_then(|h| {
        repo.files_at(&[(h.clone(), path.to_owned())], READ_MAX)
            .ok()?
            .pop()
            .flatten()
    });
    match committed {
        Some(old) if !crate::gate::adds_secret(path, &old, bytes) => None,
        _ => Some("adds a credential"),
    }
}

/// Writes blobs from bytes this process holds, with `git fast-import`:
/// the bytes handed over are the bytes stored, whatever happens on disk
/// meanwhile. One process for many files (one `git hash-object` per file
/// took over 100 ms each on a loaded machine), in batches of up to
/// [`BLOB_BATCH`] bytes. Nothing but blobs: no ref, no commit.
struct BlobWriter<'a> {
    repo: &'a Repo,
    marks: PathBuf,
    stream: Vec<u8>,
    pending: Vec<(usize, &'static str)>,
}

impl<'a> BlobWriter<'a> {
    fn new(repo: &'a Repo, scratch: &std::path::Path) -> Self {
        let mut marks = scratch.as_os_str().to_owned();
        marks.push(".marks");
        Self {
            repo,
            marks: PathBuf::from(marks),
            stream: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Queues `bytes` as the blob for entry `i` with `mode`.
    fn add(
        &mut self,
        i: usize,
        mode: &'static str,
        bytes: &[u8],
        out: &mut Vec<(usize, &'static str, Oid)>,
    ) -> Result<(), Error> {
        let n = self.pending.len() + 1;
        self.stream
            .extend_from_slice(format!("blob\nmark :{n}\ndata {}\n", bytes.len()).as_bytes());
        self.stream.extend_from_slice(bytes);
        self.stream.push(b'\n');
        self.pending.push((i, mode));
        if self.stream.len() >= BLOB_BATCH {
            self.flush(out)?;
        }
        Ok(())
    }

    /// Writes what is queued; each entry's blob goes to `out`.
    fn flush(&mut self, out: &mut Vec<(usize, &'static str, Oid)>) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        // `--done`: input cut short is an error, not fewer blobs.
        self.stream.extend_from_slice(b"done\n");
        let _cleanup = Cleanup(self.marks.clone());
        let marks = format!("--export-marks={}", self.marks.display());
        let run = self.repo.run_with(
            &["fast-import", "--quiet", "--done", &marks],
            &Opts {
                stdin: Some(&self.stream),
                // Only the object store: no config, hooks or attributes.
                no_attributes: true,
                ..Opts::default()
            },
        )?;
        if !run.success() {
            let what = if store_unwritable(&run.stderr) {
                "git cannot write to the object store"
            } else {
                "git fast-import failed"
            };
            return Err(nothing_saved(&format!(
                "{what}: {}",
                clip(run.stderr.trim(), 300)
            )));
        }
        let text = fs::read_to_string(&self.marks)?;
        let mut oids: Vec<Option<Oid>> = vec![None; self.pending.len()];
        for line in text.lines() {
            let Some((mark, oid)) = line.split_once(' ') else {
                continue;
            };
            let slot = mark
                .strip_prefix(':')
                .and_then(|n| n.parse::<usize>().ok())
                .and_then(|n| n.checked_sub(1))
                .and_then(|k| oids.get_mut(k));
            if let Some(slot) = slot {
                *slot = Some(Oid::parse(oid)?);
            }
        }
        for ((i, mode), oid) in self.pending.drain(..).zip(oids) {
            let oid = oid.ok_or_else(|| {
                nothing_saved("git fast-import did not say where a file's contents went")
            })?;
            out.push((i, mode, oid));
        }
        self.stream.clear();
        Ok(())
    }
}

/// Whether git failed because it cannot read the copied index.
fn index_unreadable(stderr: &str) -> bool {
    [
        "sharedindex",
        "index file corrupt",
        "index file open failed",
        "index file smaller than expected",
        "bad signature",
        "unknown index entry format",
    ]
    .iter()
    .any(|m| stderr.contains(m))
}

/// Whether git could not write objects at all: then nothing is saved, and
/// saying "nothing new" would hide it.
fn store_unwritable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "insufficient permission for adding an object",
        "failed to insert into database",
        "no space left on device",
        "unable to create temporary file",
        "can't create temporary file",
        "cannot create packfile",
        "unable to write",
        "permission denied",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

/// Directories to leave out so at most `cap` of `files` remain, with how
/// many files each held: the deepest directory that alone brings the count
/// under the cap, else the biggest, until under. New source files next to
/// a huge generated or data directory stay in. `None` when files directly
/// at the top level are over the cap by themselves.
fn trim_untracked(files: &[String], cap: usize) -> Option<Vec<(String, usize)>> {
    let mut kept: Vec<&str> = files.iter().map(String::as_str).collect();
    let mut dropped = Vec::new();
    while kept.len() > cap {
        let need = kept.len() - cap;
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for f in &kept {
            for (i, _) in f.match_indices('/') {
                *counts.entry(&f[..i]).or_default() += 1;
            }
        }
        let deepest = counts
            .iter()
            .filter(|(_, n)| **n >= need)
            .max_by_key(|(d, n)| (d.matches('/').count(), std::cmp::Reverse(**n)));
        let biggest = || counts.iter().max_by_key(|(_, n)| **n);
        let (dir, n) = deepest.or_else(biggest)?;
        let (dir, n) = ((*dir).to_owned(), *n);
        let prefix = format!("{dir}/");
        kept.retain(|f| !f.starts_with(&prefix));
        dropped.push((dir, n));
    }
    Some(dropped)
}

/// What a run says of a repository whose snapshot another run is taking.
pub const BUSY: &str = "another snapshot is running; it will run again";

/// Where the snapshot lock of the working tree `repo` runs in lives, with
/// its `snapshot.pending` mark: `<git dir>/gitgo-merge/`. Each linked
/// worktree has its own git dir, so a run in one never waits on, or leaves
/// its work to, a run in another. Created if missing.
pub fn lock_dir(repo: &Repo) -> Result<PathBuf, Error> {
    let dir = repo.git_dir().join("gitgo-merge");
    fs::create_dir_all(&dir).map_err(|e| {
        std::io::Error::new(e.kind(), format!("cannot create {}: {e}", dir.display()))
    })?;
    Ok(dir)
}

/// Takes the snapshot lock of the working tree `repo` runs in (see
/// [`lock_dir`]; the one `gitgo merge snapshot` holds for its whole run)
/// if no one holds it. `None` when someone does: then its
/// `snapshot.pending` is marked, so the run holding it takes one more pass
/// and this work is not left out.
fn try_lock(repo: &Repo) -> Result<Option<fs::File>, Error> {
    let dir = lock_dir(repo)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("snapshot.lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(fs::TryLockError::WouldBlock) => {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("snapshot.pending"))?;
            Ok(None)
        }
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// One working tree and how its snapshot went.
pub type WorktreeSnapshot = (PathBuf, Result<Snapshot, Error>);

/// Snapshots the working tree `repo` runs in and every checked-out
/// submodule inside it (each to its own repository's snapshot refs): work
/// inside a submodule is work too.
pub fn take_with_submodules(repo: &Repo, opts: &SnapshotOptions) -> Vec<WorktreeSnapshot> {
    let mut out = vec![(repo.dir().to_path_buf(), take(repo, opts))];
    submodules(repo, opts, 0, &mut out);
    out
}

fn submodules(repo: &Repo, opts: &SnapshotOptions, depth: usize, out: &mut Vec<WorktreeSnapshot>) {
    let staged = match repo.ok(&["ls-files", "-z", "--stage"]) {
        Ok(s) => s,
        // Said, not skipped: a submodule's work unsaved must show.
        Err(e) => {
            out.push((
                repo.dir().to_path_buf(),
                Err(Error::Git(format!("submodules not listed: {e}"))),
            ));
            return;
        }
    };
    let mut seen = std::collections::BTreeSet::new();
    for rec in staged.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let rec = String::from_utf8_lossy(rec);
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        if !meta.starts_with("160000 ") || !seen.insert(path.to_owned()) {
            continue;
        }
        let dir = repo.dir().join(path);
        // Not checked out: nothing on disk to lose.
        if !dir.join(".git").exists() {
            continue;
        }
        // Past four levels, said rather than left out unseen.
        if depth >= 4 {
            out.push((
                dir,
                Err(Error::Invalid(
                    "nothing saved: a submodule nested more than four deep".into(),
                )),
            ));
            continue;
        }
        match Repo::open(&dir) {
            Ok(sub) => {
                let sub = sub.with_identity(repo.identity().clone());
                // Its own lock, as a run started inside it takes: two runs
                // never save one repository at once. Drain `snapshot.pending`
                // while holding the lock so work marked by a concurrent caller
                // is not dropped.
                match try_lock(&sub) {
                    Ok(Some(lock)) => {
                        let pending = lock_dir(&sub).ok().map(|d| d.join("snapshot.pending"));
                        let mut passes = 0usize;
                        let mut last = Err(Error::Invalid("snapshot pass did not run".into()));
                        while passes < SNAPSHOT_PASSES {
                            if let Some(ref p) = pending {
                                let _ = fs::remove_file(p);
                            }
                            passes += 1;
                            last = take(&sub, opts);
                            let more = pending.as_ref().is_some_and(|p| {
                                !matches!(
                                    fs::symlink_metadata(p),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                )
                            });
                            if !more {
                                break;
                            }
                        }
                        drop(lock);
                        out.push((dir, last));
                    }
                    Ok(None) => out.push((
                        dir,
                        snapshot_ref(&sub).map(|refname| Snapshot::Unchanged {
                            refname,
                            left_out: Vec::new(),
                            skipped: Some(BUSY.into()),
                        }),
                    )),
                    Err(e) => out.push((dir, Err(e))),
                }
                submodules(&sub, opts, depth + 1, out);
            }
            Err(e) => out.push((dir, Err(e))),
        }
    }
}

/// Snapshots every working tree of the repository (the main one and each
/// linked worktree) and the submodules checked out in each.
pub fn take_all(repo: &Repo, opts: &SnapshotOptions) -> Result<Vec<WorktreeSnapshot>, Error> {
    Ok(worktrees(repo)?
        .into_iter()
        .flat_map(|(d, r)| match r {
            Ok(r) => take_with_submodules(&r, opts),
            Err(e) => vec![(d, Err(e))],
        })
        .collect())
}

/// One working tree's folder and the repository opened there.
pub type OpenedWorktree = (PathBuf, Result<Repo, Error>);

/// Maximum number of worktrees opened by [`worktrees`] / [`take_all`].
const MAX_SNAPSHOT_WORKTREES: usize = 64;

/// The working trees [`take_all`] snapshots (the main one and each linked
/// worktree on disk, the train's own check worktrees left out), each verified
/// to belong to `repo` (`common_dir` back-pointer + `config_check`) and opened
/// with `repo`'s identity. Refuses leaf symlinks and unrelated repositories.
pub fn worktrees(repo: &Repo) -> Result<Vec<OpenedWorktree>, Error> {
    let mut out = Vec::new();
    let mut inspected = 0usize;
    for w in crate::train::worktrees(repo)? {
        if w.bare || w.prunable || w.is_check() {
            continue;
        }
        let meta = match std::fs::symlink_metadata(&w.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && w.locked.is_none() => {
                continue;
            }
            Err(e) => {
                out.push((
                    w.path.clone(),
                    Err(Error::Invalid(format!(
                        "worktree {} cannot be inspected: {e}",
                        w.path.display()
                    ))),
                ));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            out.push((
                w.path.clone(),
                Err(Error::Invalid(format!(
                    "refusing to snapshot worktree {}: path is a symlink",
                    w.path.display()
                ))),
            ));
            continue;
        }
        if !meta.file_type().is_dir() {
            out.push((
                w.path.clone(),
                Err(Error::Invalid(format!(
                    "refusing to snapshot worktree {}: path is not a directory",
                    w.path.display()
                ))),
            ));
            continue;
        }
        if inspected >= MAX_SNAPSHOT_WORKTREES {
            out.push((
                w.path.clone(),
                Err(Error::Invalid(format!(
                    "worktree {} skipped: snapshot worktree limit ({MAX_SNAPSHOT_WORKTREES}) reached",
                    w.path.display()
                ))),
            ));
            continue;
        }
        inspected += 1;
        let opened = repo
            .worktree(&w.path)
            .map_err(|why| Error::Invalid(format!("{}: {why}", w.path.display())))
            .and_then(|wt| match wt.config_check(&Opts::default()) {
                Checked::Checked(None) => Ok(wt.with_identity(repo.identity().clone())),
                Checked::Checked(Some(why)) | Checked::NotChecked(why) => {
                    Err(Error::Invalid(format!("{}: {why}", w.path.display())))
                }
            });
        out.push((w.path, opened));
    }
    Ok(out)
}

type SnapshotCommit = (Oid, i64, Vec<String>, String);

/// Inspects the direct parent commits in `parent_oids` without walking their
/// ancestors (`--no-walk`) and returns the first parent (checking from last to
/// first, since snapshots append `prev_snapshot` after `HEAD`) whose subject
/// starts with `"snapshot:"` and is not yet in `visited`.
fn find_prev_snapshot_parent(
    repo: &Repo,
    parent_oids: &[String],
    visited: &std::collections::HashSet<String>,
) -> Result<Option<SnapshotCommit>, Error> {
    let candidates: Vec<&str> = parent_oids
        .iter()
        .map(String::as_str)
        .filter(|p| !visited.contains(*p) && Oid::parse(p).is_ok())
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut args: Vec<&str> = Vec::with_capacity(candidates.len() + 4);
    args.extend(["log", "--no-walk", "--format=%H%x00%ct%x00%P%x00%s"]);
    args.extend(candidates.iter().copied());
    args.push("--");
    let raw = repo.ok(&args)?;
    let mut by_oid: std::collections::HashMap<String, SnapshotCommit> =
        std::collections::HashMap::new();
    for rec in String::from_utf8_lossy(&raw).lines() {
        let mut cols = rec.splitn(4, '\0');
        let (Some(h), Some(ct), Some(ps), Some(subj)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if let Ok(oid) = Oid::parse(h) {
            let parents: Vec<String> = ps.split_whitespace().map(str::to_owned).collect();
            by_oid.insert(
                h.to_owned(),
                (oid, ct.parse().unwrap_or(0), parents, subj.to_owned()),
            );
        }
    }
    for p in parent_oids.iter().rev() {
        if let Some(entry) = by_oid.get(p)
            && entry.3.starts_with("snapshot:")
        {
            return Ok(Some(entry.clone()));
        }
    }
    Ok(None)
}

/// Every snapshot commit reachable along each `refs/gitgo/snapshots/*` parent
/// chain, latest first per ref (stopping at the first non-`snapshot:` parent
/// commit, capped at `max_per_ref` entries per ref).
pub fn list_chain(repo: &Repo, max_per_ref: usize) -> Result<Vec<SnapshotEntry>, Error> {
    let limit = max_per_ref.max(1);
    let out = repo.ok(&[
        "for-each-ref",
        "--format=%(refname)%00%(objectname)%00%(committerdate:unix)%00%(parent)%00%(contents:subject)",
        PREFIX,
    ])?;
    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&out).lines() {
        let mut f = line.split('\0');
        let (Some(refname), Some(tip_s), Some(ts_s), Some(parents_s), Some(subject)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let tip = Oid::parse(tip_s)?;
        let committed = ts_s.parse().unwrap_or(0);
        let mut cur_parents: Vec<String> =
            parents_s.split_whitespace().map(str::to_owned).collect();
        let mut visited = std::collections::HashSet::new();
        visited.insert(tip.as_str().to_owned());
        entries.push(SnapshotEntry {
            refname: refname.to_owned(),
            commit: tip,
            timestamp: committed,
            subject: subject.to_owned(),
        });
        let mut count = 1usize;
        // Walk only direct snapshot parents via `--no-walk` so switching `HEAD`
        // across unrelated branches with deep histories never floods the walk
        // or truncates the snapshot chain early.
        while count < limit && !cur_parents.is_empty() {
            let Some((oid, ts, parents, subj)) =
                find_prev_snapshot_parent(repo, &cur_parents, &visited)?
            else {
                break;
            };
            if !visited.insert(oid.as_str().to_owned()) {
                break;
            }
            entries.push(SnapshotEntry {
                refname: refname.to_owned(),
                commit: oid,
                timestamp: ts,
                subject: subj,
            });
            count += 1;
            cur_parents = parents;
        }
    }
    Ok(entries)
}

/// Every snapshot ref with its commit chain and timestamps (latest first).
pub fn list(repo: &Repo) -> Result<Vec<(String, Oid, i64)>, Error> {
    Ok(list_chain(repo, DEFAULT_LIST_LIMIT)?
        .into_iter()
        .map(|e| (e.refname, e.commit, e.timestamp))
        .collect())
}

/// Candidate snapshot ref names for a worktree on `branch` (or detached at
/// `path`), including the clash-fallback `renamed/<slug>` ref.
pub fn expected_refs_for_worktree(branch: Option<&str>, path: &str) -> Vec<String> {
    if let Some(b) = branch {
        vec![
            format!("{PREFIX}heads/{b}"),
            format!("{PREFIX}renamed/{}", slug(b)),
        ]
    } else {
        let mut refs = vec![
            format!("{PREFIX}detached/{}", slug(path)),
            format!("{PREFIX}renamed/{}", slug(path)),
        ];
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_str = canon.to_string_lossy();
            if canon_str != path {
                refs.push(format!("{PREFIX}detached/{}", slug(&canon_str)));
                refs.push(format!("{PREFIX}renamed/{}", slug(&canon_str)));
            }
        }
        refs
    }
}

/// The snapshot ref of the working tree `repo` runs in.
pub fn current_ref(repo: &Repo) -> Result<String, Error> {
    snapshot_ref(repo)
}

/// The snapshot ref for the working tree `repo` runs in: its branch, or
/// `detached/<worktree>` when `HEAD` is detached. When a snapshot ref of a
/// deleted branch blocks the name (`heads/fix` against `heads/fix/x`), the
/// flat `renamed/<slug>`, which nothing can block, instead.
fn snapshot_ref(repo: &Repo) -> Result<String, Error> {
    let out = repo.run(&["symbolic-ref", "--quiet", "HEAD"])?;
    // `heads/` and `detached/` never collide: a branch named `detached`
    // cannot block the refs of detached worktrees.
    let (name, key) = if out.success() {
        let branch = out.text().trim_start_matches("refs/heads/").to_owned();
        (format!("heads/{branch}"), branch)
    } else {
        // The whole path: two worktrees both called `app` stay apart.
        let key = repo.dir().to_string_lossy().into_owned();
        (format!("detached/{}", slug(&key)), key)
    };
    let r = format!("{PREFIX}{name}");
    check_refname(&r)?;
    let existing = repo.ok(&["for-each-ref", "--format=%(refname)", PREFIX])?;
    let clash = String::from_utf8_lossy(&existing)
        .lines()
        .any(|e| e != r && (r.starts_with(&format!("{e}/")) || e.starts_with(&format!("{r}/"))));
    if clash {
        let alt = format!("{PREFIX}renamed/{}", slug(&key));
        check_refname(&alt)?;
        return Ok(alt);
    }
    Ok(r)
}

/// Clears `assume-unchanged` everywhere and `skip-worktree` on paths that
/// exist on disk, in the private index `env` points at.
fn unhide(repo: &Repo, env: &[(&str, String)]) -> Result<(), Error> {
    let listed = repo.ok_with(&["ls-files", "-v", "-z"], &Opts::index(env, None))?;
    let mut assumed = Vec::new();
    let mut skipped = Vec::new();
    for rec in listed.split(|b| *b == 0).filter(|r| r.len() > 2) {
        let tag = rec[0];
        let path = &rec[2..];
        // A sparse index lists whole directories outside the cone.
        if path.ends_with(b"/") {
            continue;
        }
        if tag.is_ascii_lowercase() {
            assumed.extend_from_slice(path);
            assumed.push(0);
        }
        // The name's own bytes: a lossy one is never on disk.
        #[cfg(unix)]
        let on_disk = {
            use std::os::unix::ffi::OsStrExt as _;
            repo.dir().join(std::ffi::OsStr::from_bytes(path))
        };
        #[cfg(not(unix))]
        let on_disk = repo.dir().join(String::from_utf8_lossy(path).as_ref());
        if tag.eq_ignore_ascii_case(&b's') && on_disk.symlink_metadata().is_ok() {
            skipped.extend_from_slice(path);
            skipped.push(0);
        }
    }
    if !assumed.is_empty() {
        repo.ok_with(
            &["update-index", "--no-assume-unchanged", "-z", "--stdin"],
            &Opts::index(env, Some(&assumed)),
        )?;
    }
    if !skipped.is_empty() {
        repo.ok_with(
            &["update-index", "--no-skip-worktree", "-z", "--stdin"],
            &Opts::index(env, Some(&skipped)),
        )?;
    }
    Ok(())
}

/// The user's own excludes file (`core.excludesFile`, else
/// `$XDG_CONFIG_HOME/git/ignore` or `~/.config/git/ignore`), as bytes. Its
/// lines can only leave more out: [`never_saved`] decides credentials by
/// name whatever it says. Not checked (and nothing saved) when git cannot
/// say where it is or it cannot be read whole.
fn user_excludes(repo: &Repo) -> Checked<Vec<u8>> {
    let why = "the user's core.excludesFile could not be read, so what it ignores cannot be told";
    let configured = match repo
        .read_config(&["--path", "--get", "core.excludesFile"], &Opts::default())
    {
        Ok(o) if o.success() => Some(PathBuf::from(o.text())).filter(|p| !p.as_os_str().is_empty()),
        // Set nowhere.
        Ok(o) if o.code == Some(1) => None,
        Ok(o) => {
            return Checked::not_checked(format!("{why}: {}", clip(o.stderr.trim(), 200)));
        }
        Err(e) => return Checked::not_checked(format!("{why}: {e}")),
    };
    let Some(path) = configured.or_else(|| {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|c| c.join("git").join("ignore"))
    }) else {
        return Checked::Checked(Vec::new());
    };
    let path = if path.is_relative() {
        repo.dir().join(path)
    } else {
        path
    };
    read_excludes(&path)
}

/// The repository's own ignore list, `info/exclude`, as bytes.
fn repo_excludes(repo: &Repo) -> Checked<Vec<u8>> {
    read_excludes(&repo.common_dir().join("info").join("exclude"))
}

/// An excludes file as git reads it: bytes, any encoding. One that is not
/// there ignores nothing; one that cannot be read whole, or is over
/// [`EXCLUDES_MAX`], is not checked.
fn read_excludes(path: &std::path::Path) -> Checked<Vec<u8>> {
    use std::io::Read as _;
    let not = |what: &str| {
        Checked::not_checked(format!(
            "{} {what}, so what it ignores cannot be told",
            path.display()
        ))
    };
    match fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Checked::Checked(Vec::new()),
        Err(e) => return not(&format!("could not be read ({e})")),
        Ok(m) if !m.is_file() => return not("is not a file"),
        Ok(m) if m.len() > EXCLUDES_MAX => return not("is over 1 MiB"),
        Ok(_) => {}
    }
    let mut bytes = Vec::new();
    match fs::File::open(path).and_then(|f| f.take(EXCLUDES_MAX + 1).read_to_end(&mut bytes)) {
        Ok(_) if bytes.len() as u64 > EXCLUDES_MAX => not("is over 1 MiB"),
        Ok(_) => Checked::Checked(bytes),
        Err(e) => not(&format!("could not be read ({e})")),
    }
}

/// The repository's settings for how its file system names and stores
/// files (case, Unicode form, modes, links), as `-c` pins: the files on
/// disk are read without its config, and without these a file renamed
/// only in case on macOS would be saved twice. Only `true` or `false` is
/// carried.
fn file_system_pins(repo: &Repo) -> Result<Vec<String>, Error> {
    let out = repo.run(&[
        "config",
        "-z",
        "--type=bool",
        "--get-regexp",
        r"^core\.(ignorecase|precomposeunicode|filemode|symlinks)$",
    ])?;
    // Exit 1: none of them set.
    if out.code == Some(1) {
        return Ok(Vec::new());
    }
    if !out.success() {
        return Err(Error::Git(format!(
            "nothing saved: the repository's core settings could not be read: {}",
            clip(out.stderr.trim(), 300)
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .split('\0')
        .filter_map(|rec| rec.split_once('\n'))
        .filter(|(_, v)| matches!(*v, "true" | "false"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect())
}

/// Orphaned `snapshot-index.<pid>.<ts>*` scratch files older than this are
/// removed at the start of the next snapshot (a process killed by `SIGKILL`
/// never runs [`Cleanup::drop`]).
const STALE_SCRATCH_AGE_SECS: i64 = 3600;

/// Removes stale `snapshot-index.<pid>.<ts>*` scratch files in `dir` left
/// behind by killed snapshot processes. Regular files only (never follows
/// symlinks), never touches this process's files or anything newer than
/// [`STALE_SCRATCH_AGE_SECS`].
pub(crate) fn sweep_stale_scratch(dir: &std::path::Path, now_secs: i64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("snapshot-index.") else {
            continue;
        };
        let mut parts = rest.split('.');
        let (Some(pid_str), Some(ts_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ts)) = (pid_str.parse::<u32>(), ts_str.parse::<i64>()) else {
            continue;
        };
        if pid != my_pid && now_secs.saturating_sub(ts) >= STALE_SCRATCH_AGE_SECS {
            let _ = fs::remove_file(entry.path());
        }
    }
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let mut lock = self.0.clone().into_os_string();
        lock.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock));
    }
}

#[cfg(test)]
mod tests {
    use super::{BlobWriter, EXCLUDES, never_saved, read_once};
    use crate::checked::Checked;
    use crate::{Oid, Repo};

    // Every built-in rule is held by its name, in every spelling, whatever
    // a `.gitignore` says; the copies (`.example`) are saved.
    #[test]
    fn every_builtin_exclude_is_never_saved() {
        for rule in EXCLUDES.lines().filter(|r| !r.starts_with('!')) {
            assert!(rule.matches('*').count() <= 1, "{rule}");
            let name = rule.trim_end_matches('/').replace('*', "x");
            let path = if rule.ends_with('/') {
                format!("{name}/a.js")
            } else {
                format!("sub/{name}")
            };
            assert!(never_saved(&path).is_some(), "{rule}: {path}");
        }
        for p in [
            ".ENVRC",
            "a/.np\u{200c}mrc",
            "id_r\u{17f}a",
            ".npmrc.",
            "x.KEY",
        ] {
            assert!(never_saved(p).is_some(), "{p:?}");
        }
        for p in [
            ".env.example",
            "deploy/x.pem.sample",
            ".envrc.template",
            "src/main.rs",
        ] {
            assert!(never_saved(p).is_none(), "{p:?}");
        }
    }

    // R3-5, structurally: the bytes written as the blob are the bytes read
    // and scanned. A file rewritten after the read does not reach the
    // object store.
    #[test]
    fn the_bytes_scanned_are_the_bytes_stored() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-snapshot-unit-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q"]);
        let repo = Repo::open(&dir).unwrap();
        let file = dir.join("config.py");
        std::fs::write(&file, "DEBUG = False\n").unwrap();
        let Checked::Checked(bytes) = read_once(&file, 1 << 20) else {
            panic!("not read");
        };
        let token = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
        std::fs::write(&file, format!("GITHUB = '{token}'\n")).unwrap();
        let mut writer = BlobWriter::new(&repo, &dir.join(".git").join("unit-index"));
        let mut out = Vec::new();
        writer.add(7, "100644", &bytes, &mut out).unwrap();
        writer.flush(&mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].0, out[0].1), (7, "100644"));
        assert_eq!(
            repo.blob(&out[0].2, 1 << 20).unwrap().unwrap(),
            b"DEBUG = False\n"
        );
        let now = Oid::parse(&git(&["hash-object", "--no-filters", "config.py"])).unwrap();
        assert!(repo.object_sizes(&[&now]).unwrap()[0].is_none());
        // Past the cap is not read.
        assert!(!read_once(&file, 4).is_checked());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn read_once_and_open_reject_symlinks_and_fifos_without_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-snapshot-nofollow-nonblock-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret.txt");
        std::fs::write(&target, "sensitive\n").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Direct open with O_NOFOLLOW fails immediately without dereferencing.
        assert!(
            super::open_nofollow_nonblock(&link).is_err(),
            "O_NOFOLLOW must reject a symlink"
        );
        assert!(
            !read_once(&link, 1 << 20).is_checked(),
            "read_once must not read through a symlink"
        );

        // Create a FIFO with no writer: without O_NONBLOCK, opening read-only
        // would block indefinitely.
        let fifo = dir.join("pipe.fifo");
        let mkfifo = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(mkfifo.success(), "mkfifo failed");
        let opened =
            super::open_nofollow_nonblock(&fifo).expect("O_NONBLOCK open on FIFO must not block");
        assert!(
            !opened.metadata().unwrap().is_file(),
            "FIFO must not be treated as a regular file"
        );
        drop(opened);
        assert!(
            !read_once(&fifo, 1 << 20).is_checked(),
            "read_once must reject a FIFO without blocking"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sweep_stale_scratch_removes_only_old_snapshot_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-snapshot-sweep-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now_secs = 2_000_000_000_i64;
        let other_pid = std::process::id().wrapping_add(1).max(1);
        let stale_index = dir.join(format!("snapshot-index.{other_pid}.{}", now_secs - 7200));
        let stale_exclude = dir.join(format!(
            "snapshot-index.{other_pid}.{}.exclude",
            now_secs - 7200
        ));
        let fresh_index = dir.join(format!("snapshot-index.{other_pid}.{}", now_secs - 10));
        let own_old = dir.join(format!(
            "snapshot-index.{}.{}",
            std::process::id(),
            now_secs - 7200
        ));
        let lock_file = dir.join("snapshot.lock");
        for p in [
            &stale_index,
            &stale_exclude,
            &fresh_index,
            &own_old,
            &lock_file,
        ] {
            std::fs::write(p, b"x").unwrap();
        }

        super::sweep_stale_scratch(&dir, now_secs);

        assert!(!stale_index.exists(), "stale scratch index must be removed");
        assert!(
            !stale_exclude.exists(),
            "stale scratch exclude must be removed"
        );
        assert!(fresh_index.exists(), "fresh scratch file must stay");
        assert!(own_old.exists(), "current process file must stay");
        assert!(lock_file.exists(), "unrelated lock file must stay");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn list_chain_walks_older_snapshots_and_stops_at_non_snapshot_parent() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-snapshot-chain-{}-{}",
            std::process::id(),
            crate::now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "base\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "initial commit"]);

        let repo = Repo::open(&dir).unwrap();
        let opts = super::SnapshotOptions::default();

        std::fs::write(dir.join("a.txt"), "edit 1\n").unwrap();
        let first = match super::take(&repo, &opts).unwrap() {
            super::Snapshot::Saved { commit, .. } => commit,
            other @ super::Snapshot::Unchanged { .. } => {
                panic!("expected first snapshot saved, got {other:?}")
            }
        };

        std::fs::write(dir.join("a.txt"), "edit 2\n").unwrap();
        let second = match super::take(&repo, &opts).unwrap() {
            super::Snapshot::Saved { commit, .. } => commit,
            other @ super::Snapshot::Unchanged { .. } => {
                panic!("expected second snapshot saved, got {other:?}")
            }
        };

        std::fs::write(dir.join("a.txt"), "edit 3\n").unwrap();
        let third = match super::take(&repo, &opts).unwrap() {
            super::Snapshot::Saved { commit, .. } => commit,
            other @ super::Snapshot::Unchanged { .. } => {
                panic!("expected third snapshot saved, got {other:?}")
            }
        };

        let chain = super::list_chain(&repo, 20).unwrap();
        assert_eq!(chain.len(), 3, "expected 3 snapshots in chain: {chain:?}");
        assert_eq!(chain[0].commit, third);
        assert_eq!(chain[1].commit, second);
        assert_eq!(chain[2].commit, first);
        assert!(chain.iter().all(|e| e.subject.starts_with("snapshot:")));

        let listed = super::list(&repo).unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].1, third);
        assert_eq!(listed[2].1, first);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_chain_does_not_truncate_when_head_switches_branches_with_deep_history() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-snapshot-chain-switch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "base\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "initial commit"]);

        // Create a side branch with 25 commits (far more than `limit * 3` for limit = 3).
        git(&["checkout", "-q", "-b", "side"]);
        for i in 1..=25 {
            std::fs::write(dir.join("side.txt"), format!("side {i}\n")).unwrap();
            git(&["add", "side.txt"]);
            git(&["commit", "-q", "-m", &format!("side commit {i}")]);
        }

        // Detached HEAD shares a single `detached/<slug>` snapshot ref across
        // switches between `main` and `side`.
        let repo = Repo::open(&dir).unwrap();
        let opts = super::SnapshotOptions::default();

        git(&["checkout", "-q", "--detach", "main"]);
        std::fs::write(dir.join("a.txt"), "snap 1\n").unwrap();
        let super::Snapshot::Saved { commit: s1, .. } = super::take(&repo, &opts).unwrap() else {
            panic!("expected s1 saved");
        };

        git(&["checkout", "-q", "-f", "--detach", "side"]);
        std::fs::write(dir.join("side.txt"), "snap 2\n").unwrap();
        let super::Snapshot::Saved { commit: s2, .. } = super::take(&repo, &opts).unwrap() else {
            panic!("expected s2 saved");
        };

        git(&["checkout", "-q", "-f", "--detach", "main"]);
        std::fs::write(dir.join("a.txt"), "snap 3\n").unwrap();
        let super::Snapshot::Saved { commit: s3, .. } = super::take(&repo, &opts).unwrap() else {
            panic!("expected s3 saved");
        };

        let chain = super::list_chain(&repo, 3).unwrap();
        assert_eq!(
            chain.len(),
            3,
            "chain truncated across branch switch: {chain:?}"
        );
        assert_eq!(chain[0].commit, s3);
        assert_eq!(chain[1].commit, s2);
        assert_eq!(chain[2].commit, s1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
