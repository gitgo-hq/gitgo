//! Checks on what a merge changes, before the target moves.
//!
//! A clean `git merge` is not a correct one. These catch the merges that
//! apply without a conflict and still break the target or leak something:
//!
//! * credentials, huge files, `node_modules`, and mass deletions;
//! * conflict markers committed as content;
//! * lines that must be unique and now appear twice because two branches
//!   added them in different places: Rust `mod`/`use` items, axum
//!   `.route(...)`, TypeScript imports, keys in a TOML table;
//! * two branches that each took the same migration number;
//! * paths that differ only in case (a broken checkout on macOS and Windows);
//! * symlinks that point outside the repository;
//! * `.gitattributes` merge drivers (`merge=union` turns every later
//!   conflict in a checkout into a silent concatenation).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

use crate::checked::Checked;
use crate::git::{Change, Opts, Repo, clip};
use crate::pathname;
use crate::policy::{self, Policy};
use crate::{Error, Oid};

/// Text files larger than this are not read for line checks.
pub const MAX_TEXT: u64 = 4 << 20;

/// Maximum per-line secret findings emitted for one secret kind in one file
/// before collapsing any overflow into a line-less summary finding.
const MAX_SECRETS_PER_KIND: usize = 16;

/// Maximum total per-line secret findings emitted for one file before
/// collapsing overflow into a line-less summary finding.
const MAX_SECRETS_PER_FILE: usize = 32;

/// Bytes read, one file at a time, to look for credentials in files over
/// [`MAX_TEXT`]. Past it the files left are reported as not scanned.
const LARGE_BUDGET: u64 = 256 << 20;

/// Bytes read, over every text file up to [`MAX_TEXT`], for the line checks
/// of one merge. Past it the files left are not read and the merge waits
/// for a person: a merge too big to read is not one to land unread.
const TEXT_BUDGET: u64 = 1 << 30;

/// Wall-clock time the line checks of one merge may take. Past it the
/// branch is deferred, as a drop check out of time is, and the rest of the
/// train goes on.
const GATE_TIME: std::time::Duration = std::time::Duration::from_secs(180);

/// Bytes of one token read after its prefix: real tokens are far shorter.
const MAX_TOKEN: usize = 512;

/// The kind [`credential_in`] gives a signed JWT.
const JWT: &str = "a signed JSON Web Token";

/// How serious a [`Problem`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Reported; the merge goes ahead.
    Warn,
    /// The merge does not go ahead.
    Block,
}

/// One thing wrong with a merge's changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub severity: Severity,
    /// Stable identifier: `secret_path`, `too_large`, `node_modules`,
    /// `mass_delete`, `conflict_markers`, `duplicate_line`, `duplicate_key`,
    /// `migration_number`, `case_collision`, `symlink_escape`,
    /// `merge_attribute`, `submodule`.
    pub code: String,
    pub path: Option<String>,
    pub detail: String,
}

impl Problem {
    pub(crate) fn block(code: &str, path: Option<&str>, detail: String) -> Self {
        Self {
            severity: Severity::Block,
            code: code.into(),
            path: path.map(str::to_owned),
            detail,
        }
    }

    pub(crate) fn warn(code: &str, path: Option<&str>, detail: String) -> Self {
        Self {
            severity: Severity::Warn,
            ..Self::block(code, path, detail)
        }
    }
}

/// Whether any problem stops the merge.
pub fn blocks(problems: &[Problem]) -> bool {
    problems.iter().any(|p| p.severity == Severity::Block)
}

/// Which changes [`check_scope`] scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckScope<'a> {
    /// Uncommitted working-tree changes (staged, unstaged, and untracked
    /// non-ignored files) relative to `HEAD`.
    WorkingTree,
    /// Staged index changes relative to `HEAD`.
    Staged,
    /// Committed changes on `HEAD` since it diverged from `base` (`base...HEAD`).
    Base(&'a str),
}

/// Result of a deterministic pre-commit or branch check ([`check_scope`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub files_checked: usize,
    pub blocking: usize,
    pub warnings: usize,
    pub problems: Vec<Problem>,
}

/// Maximum working-tree files scanned in a single [`CheckScope::WorkingTree`] pass.
const MAX_WORKTREE_CHECK_FILES: usize = 500;

/// Runs GitGo's deterministic safety and security gates (secrets, conflict
/// markers, obvious-security patterns, duplicate imports/keys, oversized files,
/// symlink escapes, `.gitattributes` merge drivers) on uncommitted, staged, or
/// branch changes. Read-only: never mutates the index, `HEAD`, or working files.
pub fn check_scope(
    repo: &Repo,
    policy: &Policy,
    scope: CheckScope<'_>,
) -> Result<CheckReport, Error> {
    check_scope_in(repo, policy, scope, None)
}

/// Like [`check_scope`], but restricts scanning, file caps, and aggregate
/// tallies (`node_modules`, `mass_delete`, `check_capped`, `files_checked`) to
/// paths under repository-relative `sub_prefix` when `Some`.
pub fn check_scope_in(
    repo: &Repo,
    policy: &Policy,
    scope: CheckScope<'_>,
    sub_prefix: Option<&str>,
) -> Result<CheckReport, Error> {
    let prefix = sub_prefix
        .map(|s| s.trim_matches('/'))
        .filter(|s| !s.is_empty());
    let (scope_name, base_label, files_checked, problems) = match scope {
        CheckScope::Base(ref_name) => {
            let (n, p) = check_base(repo, policy, ref_name, prefix)?;
            ("base", Some(ref_name.to_owned()), n, p)
        }
        CheckScope::Staged => {
            let (n, p) = check_staged(repo, policy, prefix)?;
            ("staged", None, n, p)
        }
        CheckScope::WorkingTree => {
            let (n, p) = check_working_tree(repo, policy, prefix)?;
            ("working_tree", None, n, p)
        }
    };
    let blocking = problems
        .iter()
        .filter(|p| p.severity == Severity::Block)
        .count();
    let warnings = problems.len().saturating_sub(blocking);
    Ok(CheckReport {
        scope: scope_name.to_owned(),
        base: base_label,
        files_checked,
        blocking,
        warnings,
        problems,
    })
}

fn path_in_scope(path: &str, prefix: Option<&str>) -> bool {
    let Some(prefix) = prefix else {
        return true;
    };
    let norm = path.replace('\\', "/");
    norm == prefix
        || norm
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn check_base(
    repo: &Repo,
    policy: &Policy,
    ref_name: &str,
    sub_prefix: Option<&str>,
) -> Result<(usize, Vec<Problem>), Error> {
    if ref_name.starts_with('-') {
        return Err(Error::Invalid(format!(
            "base ref must not start with `-`: `{}`",
            clip(ref_name, 80)
        )));
    }
    let base_oid = repo.commit(ref_name)?;
    let head_oid = repo.commit("HEAD")?;
    // Compare against the merge-base (`base...HEAD`) so commits added to `base`
    // after this branch diverged are not falsely reported as deletions by `HEAD`.
    // Fall back to `base_oid` only for unrelated histories with no common ancestor.
    let effective_base = repo
        .merge_bases(&base_oid, &head_oid)?
        .into_iter()
        .next()
        .unwrap_or(base_oid);
    check_in(repo, policy, &effective_base, &head_oid, sub_prefix)
}

#[allow(
    clippy::too_many_lines,
    reason = "single batched read-only pass over staged changes"
)]
fn check_staged(
    repo: &Repo,
    policy: &Policy,
    sub_prefix: Option<&str>,
) -> Result<(usize, Vec<Problem>), Error> {
    if repo.is_bare() {
        return Err(Error::Invalid(
            "a bare repository has no index to check".into(),
        ));
    }
    let base_oid = repo
        .ref_target("HEAD")?
        .unwrap_or_else(|| repo.empty_tree().clone());
    let opts = Opts {
        env: vec![("GIT_OPTIONAL_LOCKS", "0".to_owned())],
        ..Opts::default()
    };
    let out = repo.ok_with(
        &[
            "diff-index",
            "--cached",
            "--raw",
            "-z",
            "--no-renames",
            base_oid.as_str(),
        ],
        &opts,
    )?;
    let mut changes = crate::git::parse_raw_diff(&out)?;
    if sub_prefix.is_some() {
        changes.retain(|c| path_in_scope(c.path(), sub_prefix));
    }
    let mut problems = Vec::new();
    let mut files_checked = 0usize;
    let mut nm = 0usize;
    let active: Vec<&Change> = changes.iter().filter(|c| c.status != 'D').collect();
    // Batch object sizes, symlink targets, and text blobs in one pass each
    // instead of spawning `cat-file` per staged file.
    let mut size_oids: Vec<&Oid> = Vec::new();
    let mut size_seen: HashSet<&Oid> = HashSet::new();
    let mut link_oids: Vec<&Oid> = Vec::new();
    let mut link_seen: HashSet<&Oid> = HashSet::new();
    for c in &active {
        if (c.new_mode.starts_with("100") || c.new_mode == "120000") && size_seen.insert(&c.new_oid)
        {
            size_oids.push(&c.new_oid);
        }
        if c.new_mode == "120000" && link_seen.insert(&c.new_oid) {
            link_oids.push(&c.new_oid);
        }
    }
    let size_map: HashMap<&Oid, u64> = if size_oids.is_empty() {
        HashMap::new()
    } else {
        repo.object_sizes(&size_oids)?
            .into_iter()
            .zip(size_oids)
            .filter_map(|(s, oid)| Some((oid, s?.1)))
            .collect()
    };
    let link_map: HashMap<&Oid, Option<Vec<u8>>> = if link_oids.is_empty() {
        HashMap::new()
    } else {
        let bodies = repo.blobs(&link_oids, 4096)?;
        link_oids.into_iter().zip(bodies).collect()
    };
    let mut text_oids: Vec<&Oid> = Vec::new();
    let mut text_seen: HashSet<&Oid> = HashSet::new();
    for c in &active {
        if c.new_mode.starts_with("100") && size_map.get(&c.new_oid).is_some_and(|s| *s <= MAX_TEXT)
        {
            if text_seen.insert(&c.new_oid) {
                text_oids.push(&c.new_oid);
            }
            if c.status != 'A' && c.old_mode.starts_with("100") && text_seen.insert(&c.old_oid) {
                text_oids.push(&c.old_oid);
            }
        }
    }
    let text_map: HashMap<&Oid, Option<Vec<u8>>> = if text_oids.is_empty() {
        HashMap::new()
    } else {
        let bodies = repo.blobs(&text_oids, MAX_TEXT)?;
        text_oids.into_iter().zip(bodies).collect()
    };
    gitmodules_checks(repo, &active, &mut problems)?;
    for c in active {
        let path = c.path();
        files_checked += 1;
        if git_dir_alias(path) {
            problems.push(Problem::block(
                "git_path",
                Some(path),
                "writes inside or aliases the `.git` directory".into(),
            ));
        }
        if jj_dir_alias(path) {
            problems.push(Problem::block(
                "jj_path",
                Some(path),
                "writes inside or aliases the `.jj` directory".into(),
            ));
        }
        if non_canonical_gitmodules_alias(path) {
            problems.push(Problem::block(
                "gitmodules",
                Some(path),
                "modifies `.gitmodules` (or a filesystem alias of it)".into(),
            ));
        }
        if pathname::has_short_name_component(path) {
            problems.push(Problem::block(
                "short_name",
                Some(path),
                "uses a Windows 8.3 short-name alias that can collide with protected files".into(),
            ));
        }
        if policy::secret_path(path) {
            problems.push(Problem::block(
                "secret_path",
                Some(path),
                "a credential-like file".into(),
            ));
        }
        if policy::node_modules(path) {
            nm += 1;
        }
        if c.new_mode == "120000" {
            match link_map.get(&c.new_oid).and_then(Option::as_deref) {
                Some(bytes) => {
                    let target = String::from_utf8_lossy(bytes);
                    if symlink_escapes(path, &target) {
                        problems.push(Problem::block(
                            "symlink_escape",
                            Some(path),
                            format!(
                                "symlink points outside the repository (`{}`)",
                                clip(&target, 120)
                            ),
                        ));
                    } else if git_dir_alias(&target) {
                        problems.push(Problem::block(
                            "git_path",
                            Some(path),
                            format!(
                                "links into the `.git` directory, to `{}`",
                                clip(&target, 120)
                            ),
                        ));
                    } else if jj_dir_alias(&target) {
                        problems.push(Problem::block(
                            "jj_path",
                            Some(path),
                            format!(
                                "links into the `.jj` directory, to `{}`",
                                clip(&target, 120)
                            ),
                        ));
                    }
                }
                None if size_map.contains_key(&c.new_oid) => {
                    let size = size_map[&c.new_oid];
                    problems.push(Problem::block(
                        "symlink_escape",
                        Some(path),
                        format!("a link target of {size} bytes, too long to check"),
                    ));
                }
                None => {
                    problems.push(Problem::block(
                        "not_scanned",
                        Some(path),
                        "staged symlink object is missing from this clone (a partial or blobless clone?) and could not be checked".into(),
                    ));
                }
            }
            continue;
        }
        if !c.new_mode.starts_with("100") {
            continue;
        }
        if let Some(&size) = size_map.get(&c.new_oid) {
            if size > policy.max_file_bytes && !policy.ignored_path(path) {
                problems.push(Problem::block(
                    "too_large",
                    Some(path),
                    format!("file is {size} bytes (limit {})", policy.max_file_bytes),
                ));
            }
            if size > MAX_TEXT {
                if !policy.ignored_path(path) {
                    problems.push(Problem::block(
                        "unscanned_large_file",
                        Some(path),
                        format!("file is {size} bytes (above the {MAX_TEXT}-byte scan cap and could not be checked)"),
                    ));
                }
            } else if let Some(new) = text_map.get(&c.new_oid).and_then(Option::as_deref) {
                let old = if c.status != 'A' && c.old_mode.starts_with("100") {
                    text_map
                        .get(&c.old_oid)
                        .and_then(Option::as_deref)
                        .unwrap_or(&[])
                } else {
                    &[]
                };
                line_checks(policy, path, new, old, &mut problems);
            } else {
                problems.push(Problem::block(
                    "not_scanned",
                    Some(path),
                    "staged blob could not be read from the git object store and was not checked"
                        .into(),
                ));
            }
        } else {
            problems.push(Problem::block(
                "not_scanned",
                Some(path),
                "staged blob is missing from this clone (a partial or blobless clone?) and could not be checked".into(),
            ));
        }
    }
    if nm > 0 {
        problems.push(Problem::block(
            "node_modules",
            None,
            format!("stages {nm} path(s) under node_modules"),
        ));
    }
    Ok((files_checked, problems))
}

/// Converts raw path bytes from `git status -z` into an OS `PathBuf` without
/// mangling non-UTF-8 Unix filenames.
#[allow(
    clippy::unnecessary_wraps,
    reason = "non-Unix targets return None on non-UTF-8 paths"
)]
fn raw_bytes_to_rel_path(raw: &[u8]) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).ok().map(std::path::PathBuf::from)
    }
}

/// Whether any parent directory between `root` and `root/rel` is a symlink.
/// Refusing to traverse symlinked directories ensures working-tree checks
/// never follow a swapped parent symlink to read files outside the repository.
fn has_symlink_ancestor(root: &std::path::Path, rel: &std::path::Path) -> bool {
    let mut cur = root.to_path_buf();
    let parts: Vec<_> = rel.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur.push(part);
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

#[allow(
    clippy::too_many_lines,
    reason = "single read-only pass over changed working-tree files"
)]
fn check_working_tree(
    repo: &Repo,
    policy: &Policy,
    sub_prefix: Option<&str>,
) -> Result<(usize, Vec<Problem>), Error> {
    use std::io::Read as _;
    if repo.is_bare() {
        return Err(Error::Invalid(
            "a bare repository has no working tree to check".into(),
        ));
    }
    let head = repo.ref_target("HEAD")?;
    let opts = Opts {
        env: vec![("GIT_OPTIONAL_LOCKS", "0".to_owned())],
        ..Opts::default()
    };
    let out = repo.ok_with(
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        &opts,
    )?;
    let entries = crate::git::parse_status_z(&out);
    let mut paths: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    for e in entries {
        if e.worktree == b'D' || (e.index == b'D' && e.worktree == b' ') {
            continue;
        }
        // In a colocated Jujutsu repository `.jj/` lives next to `.git/` on
        // disk; untracked `.jj/` files are local VCS metadata, not a commit
        // attempt. Staged or tracked `.jj/` entries still get checked and
        // blocked below.
        if e.index == b'?' && e.worktree == b'?' && jj_dir_alias(&e.path) {
            continue;
        }
        if !path_in_scope(&e.path, sub_prefix) {
            continue;
        }
        paths.insert(e.raw_path, e.path);
    }
    let mut problems = Vec::new();
    let total = paths.len();
    if total > MAX_WORKTREE_CHECK_FILES {
        problems.push(Problem::block(
            "check_capped",
            None,
            format!(
                "checked the first {MAX_WORKTREE_CHECK_FILES} of {total} changed working-tree files; the rest were not checked. Commit in smaller steps, or check them with `--staged`"
            ),
        ));
    }
    let mut files_checked = 0usize;
    let mut nm = 0usize;
    let mut readable: Vec<(String, bool, Vec<u8>)> = Vec::new();
    for (raw_path, path) in paths.into_iter().take(MAX_WORKTREE_CHECK_FILES) {
        let is_utf8 = std::str::from_utf8(&raw_path).is_ok();
        let Some(rel_os) = raw_bytes_to_rel_path(&raw_path) else {
            problems.push(Problem::block(
                "not_scanned",
                Some(&path),
                "path is not valid UTF-8 and could not be checked on this platform".into(),
            ));
            continue;
        };
        if has_symlink_ancestor(repo.dir(), &rel_os) {
            continue;
        }
        let full = repo.dir().join(&rel_os);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            if !is_utf8 {
                problems.push(Problem::block(
                    "not_scanned",
                    Some(&path),
                    "non-UTF-8 path could not be accessed and was not checked".into(),
                ));
            }
            continue;
        };
        files_checked += 1;
        if git_dir_alias(&path) {
            problems.push(Problem::block(
                "git_path",
                Some(&path),
                "writes inside or aliases the `.git` directory".into(),
            ));
        }
        if jj_dir_alias(&path) {
            problems.push(Problem::block(
                "jj_path",
                Some(&path),
                "writes inside or aliases the `.jj` directory".into(),
            ));
        }
        if non_canonical_gitmodules_alias(&path) {
            problems.push(Problem::block(
                "gitmodules",
                Some(&path),
                "modifies `.gitmodules` (or a filesystem alias of it)".into(),
            ));
        }
        if pathname::has_short_name_component(&path) {
            problems.push(Problem::block(
                "short_name",
                Some(&path),
                "uses a Windows 8.3 short-name alias that can collide with protected files".into(),
            ));
        }
        if policy::secret_path(&path) {
            problems.push(Problem::block(
                "secret_path",
                Some(&path),
                "a credential-like file".into(),
            ));
        }
        if policy::node_modules(&path) {
            nm += 1;
        }
        if meta.file_type().is_symlink() {
            if gitmodules_name(&path) {
                problems.push(Problem::block(
                    "submodule_config",
                    Some(&path),
                    "a `.gitmodules` that is a symbolic link: git refuses it".into(),
                ));
            }
            if let Ok(target) = std::fs::read_link(&full) {
                let target_str = target.to_string_lossy();
                if symlink_escapes(&path, &target_str) {
                    problems.push(Problem::block(
                        "symlink_escape",
                        Some(&path),
                        format!(
                            "symlink points outside the repository (`{}`)",
                            clip(&target_str, 120)
                        ),
                    ));
                } else if git_dir_alias(&target_str) {
                    problems.push(Problem::block(
                        "git_path",
                        Some(&path),
                        format!(
                            "links into the `.git` directory, to `{}`",
                            clip(&target_str, 120)
                        ),
                    ));
                } else if jj_dir_alias(&target_str) {
                    problems.push(Problem::block(
                        "jj_path",
                        Some(&path),
                        format!(
                            "links into the `.jj` directory, to `{}`",
                            clip(&target_str, 120)
                        ),
                    ));
                }
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > policy.max_file_bytes && !policy.ignored_path(&path) {
            problems.push(Problem::block(
                "too_large",
                Some(&path),
                format!(
                    "file is {} bytes (limit {})",
                    meta.len(),
                    policy.max_file_bytes
                ),
            ));
        }
        if meta.len() > MAX_TEXT {
            if gitmodules_name(&path) {
                problems.push(Problem::block(
                    "submodule_config",
                    Some(&path),
                    format!(
                        "`.gitmodules` is {} bytes (above the {MAX_TEXT}-byte cap and could not be validated)",
                        meta.len()
                    ),
                ));
            } else if !policy.ignored_path(&path) {
                problems.push(Problem::block(
                    "unscanned_large_file",
                    Some(&path),
                    format!(
                        "file is {} bytes (above the {MAX_TEXT}-byte scan cap and could not be checked)",
                        meta.len()
                    ),
                ));
            }
            continue;
        }
        let mut new = Vec::new();
        let file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                let flags = crate::snapshot::open_nofollow_nonblock_flags();
                if flags != 0 {
                    opts.custom_flags(flags);
                }
            }
            let Ok(f) = opts.open(&full) else {
                continue;
            };
            let Ok(fmeta) = f.metadata() else {
                continue;
            };
            if !fmeta.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
                    continue;
                }
            }
            f
        };
        if file.take(MAX_TEXT + 1).read_to_end(&mut new).is_err()
            || u64::try_from(new.len()).unwrap_or(u64::MAX) > MAX_TEXT
        {
            if gitmodules_name(&path) {
                problems.push(Problem::block(
                    "submodule_config",
                    Some(&path),
                    format!("`.gitmodules` grew past the {MAX_TEXT}-byte cap while reading"),
                ));
            } else if !policy.ignored_path(&path) {
                problems.push(Problem::block(
                    "unscanned_large_file",
                    Some(&path),
                    format!("file grew past the {MAX_TEXT}-byte scan cap while reading"),
                ));
            }
            continue;
        }
        readable.push((path, is_utf8, new));
    }
    // Batch-fetch HEAD baselines for all readable working-tree files in at
    // most two git calls (`ls-tree` + `cat-file --batch`) instead of 2×N.
    let head_entries = match &head {
        Some(h) if !readable.is_empty() => {
            let check_paths: Vec<String> = readable
                .iter()
                .filter(|(_, is_utf8, _)| *is_utf8)
                .map(|(p, _, _)| p.clone())
                .collect();
            if check_paths.is_empty() {
                HashMap::new()
            } else {
                repo.tree_entries(h, &check_paths)?
            }
        }
        _ => HashMap::new(),
    };
    let mut head_oids: Vec<&Oid> = Vec::new();
    let mut head_seen: HashSet<&Oid> = HashSet::new();
    for entry in head_entries.values() {
        if entry.mode.starts_with("100") && head_seen.insert(&entry.oid) {
            head_oids.push(&entry.oid);
        }
    }
    let head_blobs: HashMap<&Oid, Option<Vec<u8>>> = if head_oids.is_empty() {
        HashMap::new()
    } else {
        let bodies = repo.blobs(&head_oids, MAX_TEXT)?;
        head_oids.into_iter().zip(bodies).collect()
    };
    for (path, is_utf8, new) in &readable {
        if gitmodules_name(path) {
            let head_entry = if *is_utf8 {
                head_entries.get(path).filter(|e| e.mode.starts_with("100"))
            } else {
                None
            };
            gitmodules_working_tree_check(
                repo,
                path,
                new,
                head_entry.map(|e| &e.oid),
                &mut problems,
            )?;
        }
    }
    let workers = crate::map_worktrees::worker_count(readable.len());
    if workers <= 1 {
        for (path, is_utf8, new) in &readable {
            let head_entry = if *is_utf8 {
                head_entries.get(path).filter(|e| e.mode.starts_with("100"))
            } else {
                None
            };
            let old = head_entry
                .and_then(|e| head_blobs.get(&e.oid))
                .and_then(Option::as_deref)
                .unwrap_or(&[]);
            line_checks(policy, path, new, old, &mut problems);
        }
    } else {
        let next = AtomicUsize::new(0);
        let mut indexed: Vec<(usize, Vec<Problem>)> = Vec::with_capacity(readable.len());
        std::thread::scope(|s| {
            let readable = &readable;
            let head_entries = &head_entries;
            let head_blobs = &head_blobs;
            let next = &next;
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= readable.len() {
                                break;
                            }
                            let (ref path, is_utf8, ref new) = readable[idx];
                            let head_entry = if is_utf8 {
                                head_entries.get(path).filter(|e| e.mode.starts_with("100"))
                            } else {
                                None
                            };
                            let old = head_entry
                                .and_then(|e| head_blobs.get(&e.oid))
                                .and_then(Option::as_deref)
                                .unwrap_or(&[]);
                            let mut file_problems = Vec::new();
                            line_checks(policy, path, new, old, &mut file_problems);
                            if !file_problems.is_empty() {
                                local.push((idx, file_problems));
                            }
                        }
                        local
                    })
                })
                .collect();
            for handle in handles {
                match handle.join() {
                    Ok(part) => indexed.extend(part),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        });
        indexed.sort_by_key(|(idx, _)| *idx);
        for (_, mut file_problems) in indexed {
            problems.append(&mut file_problems);
        }
    }
    if nm > 0 {
        problems.push(Problem::block(
            "node_modules",
            None,
            format!("contains {nm} path(s) under node_modules"),
        ));
    }
    Ok((files_checked, problems))
}

/// Checks the changes from `before` (the target) to `after` (the merge
/// result); both are commits or trees.
pub fn check(
    repo: &Repo,
    policy: &Policy,
    before: &Oid,
    after: &Oid,
) -> Result<Vec<Problem>, Error> {
    Ok(check_in(repo, policy, before, after, None)?.1)
}

#[allow(clippy::too_many_lines, reason = "one block per path-level rule")]
fn check_in(
    repo: &Repo,
    policy: &Policy,
    before: &Oid,
    after: &Oid,
    sub_prefix: Option<&str>,
) -> Result<(usize, Vec<Problem>), Error> {
    let mut changes = repo.diff_tree(before, after)?;
    if sub_prefix.is_some() {
        changes.retain(|c| path_in_scope(c.path(), sub_prefix));
    }
    let files_checked = changes.len();
    let mut problems = Vec::new();
    let deleted = changes.iter().filter(|c| c.status == 'D').count();
    if deleted >= policy.mass_delete {
        problems.push(Problem::block(
            "mass_delete",
            None,
            format!("deletes {deleted} files (limit {})", policy.mass_delete),
        ));
    }
    let landed: Vec<&Change> = changes.iter().filter(|c| c.status != 'D').collect();
    // A path the target already tracks was accepted there: editing it is no
    // new exposure, and holding every later edit would hold it forever.
    let new_path = |c: &Change| matches!(c.status, 'A' | 'C' | 'R');
    // At a credential-like path, a link (or submodule) that became a file
    // (`T`) and an edit (`M`) are new content as much as a new file is: the
    // line checks miss a value whose name does not look like a credential
    // (`MAILGUN=key-...`), so the file itself waits for a person.
    let secret_new = |c: &Change| new_path(c) || matches!(c.status, 'T' | 'M');
    for c in landed.iter().copied().filter(|c| secret_new(c)) {
        let path = c.path();
        if policy::secret_path(path) {
            problems.push(Problem::block(
                "secret_path",
                Some(path),
                if new_path(c) {
                    "a credential-like file".into()
                } else {
                    "changes a credential-like file".into()
                },
            ));
        }
    }
    let mut nm = 0usize;
    for c in landed.iter().copied().filter(|c| new_path(c)) {
        let path = c.path();
        if policy::node_modules(path) {
            nm += 1;
        }
        if git_dir_alias(path) {
            problems.push(Problem::block(
                "git_path",
                Some(path),
                "a path some file systems read as the `.git` directory".into(),
            ));
        } else if jj_dir_alias(path) {
            problems.push(Problem::block(
                "jj_path",
                Some(path),
                "a path inside or aliasing the `.jj` directory".into(),
            ));
        } else if gitmodules_alias(path) {
            problems.push(Problem::block(
                "git_path",
                Some(path),
                "a name Windows can give `.gitmodules`".into(),
            ));
        } else if let Some(short) = path
            .split(['/', '\\'])
            .find(|comp| pathname::is_short_name(comp))
        {
            problems.push(Problem::block(
                "short_name",
                Some(path),
                format!(
                    "`{short}` has the shape of a Windows short name (`HUSKY~1`): written on Windows it lands in the file or directory whose long name it stands for"
                ),
            ));
        } else if let Some(why) = windows_unsafe(path) {
            problems.push(Problem::warn(
                "windows_path",
                Some(path),
                format!("{why}: it cannot be checked out on Windows"),
            ));
        }
        if path.chars().any(|ch| ('\u{300}'..='\u{36f}').contains(&ch)) {
            problems.push(Problem::warn(
                "unicode_path",
                Some(path),
                "a name with combining accents (Unicode NFD): the same name typed on another system can be a different file".into(),
            ));
        }
    }
    // A credential file renamed to a name that does not look like one: the
    // contents are no less secret.
    for c in landed.iter().filter(|c| c.status == 'R') {
        if let Some(old) = c.old_path.as_deref()
            && policy::secret_path(old)
            && !policy::secret_path(c.path())
        {
            problems.push(Problem::block(
                "secret_path",
                Some(c.path()),
                format!("renames credential-like `{old}`"),
            ));
        }
    }
    if nm > 0 {
        problems.push(Problem::block(
            "node_modules",
            None,
            format!("tracks {nm} path(s) under node_modules"),
        ));
    }
    // Sizes of every new blob, one call.
    let blobs: Vec<&Change> = landed
        .iter()
        .copied()
        .filter(|c| c.new_mode.starts_with("100") || c.new_mode == "120000")
        .collect();
    let sizes = repo.object_sizes(&blobs.iter().map(|c| &c.new_oid).collect::<Vec<_>>())?;
    // A partial (blobless) clone may not have the branch's new files, and
    // nothing here fetches them: unread, they would pass every check below.
    let missing: Vec<&str> = blobs
        .iter()
        .zip(&sizes)
        .filter(|(_, s)| s.is_none())
        .map(|(c, _)| c.path())
        .collect();
    if let Some(first) = missing.first() {
        problems.push(Problem::block(
            "not_scanned",
            Some(first),
            format!(
                "{} changed file(s) are not in this clone (a partial or blobless clone?) and were not checked: fetch them (in a partial clone `git log -p TARGET..BRANCH > /dev/null` does), then run again",
                missing.len()
            ),
        ));
    }
    // The target's size of each file it has: one already over the limit
    // there is not this merge's doing.
    let had: Vec<&Change> = blobs
        .iter()
        .copied()
        .filter(|c| !new_path(c) && c.old_mode.starts_with("100"))
        .collect();
    let old_sizes = repo.object_sizes(&had.iter().map(|c| &c.old_oid).collect::<Vec<_>>())?;
    // Keyed by blob, not by name: two names that are not UTF-8 can read
    // as one, and the second would take the first one's size.
    let was_over: std::collections::HashSet<&Oid> = had
        .iter()
        .zip(&old_sizes)
        .filter(|(_, s)| s.as_ref().is_some_and(|(_, n)| *n > policy.max_file_bytes))
        .map(|(c, _)| &c.old_oid)
        .collect();
    let mut size_of: HashMap<&Oid, u64> = HashMap::new();
    for (c, s) in blobs.iter().zip(&sizes) {
        if let Some((_, size)) = s {
            size_of.insert(&c.new_oid, *size);
            if *size > policy.max_file_bytes
                && !policy.ignored_path(c.path())
                && (new_path(c) || !was_over.contains(&c.old_oid))
            {
                problems.push(Problem::block(
                    "too_large",
                    Some(c.path()),
                    format!("{size} bytes (limit {})", policy.max_file_bytes),
                ));
            }
        }
    }
    let hooks = match hooks_dirs(repo) {
        Checked::Checked(dirs) => dirs,
        Checked::NotChecked(why) => {
            problems.push(Problem::block("not_scanned", None, why));
            Vec::new()
        }
    };
    ci_changes(policy, &changes, &hooks, &mut problems);
    gitmodules_checks(repo, &landed, &mut problems)?;
    let mut link_oids: Vec<&Oid> = Vec::new();
    let mut link_seen: HashSet<&Oid> = HashSet::new();
    for c in &landed {
        if c.new_mode == "120000"
            && size_of.contains_key(&c.new_oid)
            && link_seen.insert(&c.new_oid)
        {
            link_oids.push(&c.new_oid);
        }
    }
    let link_targets: HashMap<&Oid, Option<Vec<u8>>> = if link_oids.is_empty() {
        HashMap::new()
    } else {
        let bodies = repo.blobs(&link_oids, 4096)?;
        link_oids.into_iter().zip(bodies).collect()
    };
    for c in &landed {
        let path = c.path();
        if c.old_mode == "100644" && c.new_mode == "100755" {
            problems.push(Problem::warn(
                "mode_change",
                Some(path),
                "made executable".into(),
            ));
        } else if c.old_mode == "100755" && c.new_mode == "100644" {
            problems.push(Problem::warn(
                "mode_change",
                Some(path),
                "no longer executable: whatever runs it fails".into(),
            ));
        }
        if c.new_mode == "160000" && (c.old_mode != "160000" || c.old_oid != c.new_oid) {
            problems.push(Problem::warn(
                "submodule",
                Some(path),
                format!("submodule now at {}", c.new_oid.short()),
            ));
        }
        if c.new_mode == "120000"
            && let Some(&size) = size_of.get(&c.new_oid)
        {
            // A target longer than any path a system takes is not read:
            // unread, it is not called safe.
            let Some(target) = link_targets.get(&c.new_oid).and_then(Option::as_deref) else {
                problems.push(Problem::block(
                    "symlink_escape",
                    Some(path),
                    format!("a link target of {size} bytes, too long to check"),
                ));
                continue;
            };
            let target = String::from_utf8_lossy(target).into_owned();
            if symlink_escapes(path, &target) {
                problems.push(Problem::block(
                    "symlink_escape",
                    Some(path),
                    format!("links outside the repository, to `{target}`"),
                ));
            } else if git_dir_alias(&target) {
                problems.push(Problem::block(
                    "git_path",
                    Some(path),
                    format!("links into the `.git` directory, to `{target}`"),
                ));
            } else if jj_dir_alias(&target) {
                problems.push(Problem::block(
                    "jj_path",
                    Some(path),
                    format!("links into the `.jj` directory, to `{target}`"),
                ));
            }
        }
    }
    if landed.iter().any(|c| c.new_mode == "120000") {
        linked_escapes(repo, before, after, &landed, &mut problems)?;
    }
    text_checks(repo, policy, &landed, &size_of, &mut problems)?;
    history_secrets(repo, policy, before, after, &landed, &mut problems)?;
    message_secrets(repo, before, after, &mut problems)?;
    let added: Vec<&str> = changes
        .iter()
        .filter(|c| c.status == 'A' || c.status == 'R' || c.status == 'C')
        .filter_map(|c| c.new_path.as_deref())
        .collect();
    if !added.is_empty() {
        tree_checks(repo, after, &added, &mut problems)?;
    }
    problems.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    Ok((files_checked, problems))
}

/// Changes to CI configuration and git hooks: a path that lands there, and
/// one deleted or renamed away from there (a workflow taken out changes
/// what CI runs as much as one edited). `hooks` are the directories
/// [`hooks_dirs`] found.
fn ci_changes(policy: &Policy, changes: &[Change], hooks: &[String], problems: &mut Vec<Problem>) {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in changes {
        let landed = c.new_path.as_deref().filter(|_| c.status != 'D');
        let gone = c
            .old_path
            .as_deref()
            .filter(|_| matches!(c.status, 'D' | 'R'));
        for (path, removed) in [(landed, false), (gone, true)] {
            let Some(path) = path else { continue };
            let Some(what) =
                runs_with_secrets(path).or_else(|| in_hooks_dir(path, hooks).then_some(HOOKS_DIR))
            else {
                continue;
            };
            if !seen.insert(path) {
                continue;
            }
            let did = if removed {
                format!("removes or moves away {what}")
            } else {
                format!("changes {what}")
            };
            if policy.allow_ci {
                problems.push(Problem::warn(
                    "ci_change",
                    Some(path),
                    format!(
                        "{did}: it runs with the repository's secrets; review it before it runs"
                    ),
                ));
            } else {
                problems.push(Problem::block(
                    "ci_change",
                    Some(path),
                    format!("{did}, which runs with the repository's secrets; a person merges it, or the train runs with --allow-ci"),
                ));
            }
        }
    }
}

/// Line-level checks on changed text files.
fn text_checks(
    repo: &Repo,
    policy: &Policy,
    landed: &[&Change],
    size_of: &HashMap<&Oid, u64>,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    // Read in batches: two git calls per file took most of an hour over
    // thousands of files.
    let mut spent = 0u64;
    let mut over: Vec<&str> = Vec::new();
    let todo: Vec<&&Change> = landed
        .iter()
        .filter(|c| {
            c.new_mode.starts_with("100") && size_of.get(&c.new_oid).is_some_and(|s| *s <= MAX_TEXT)
        })
        .filter(|c| {
            // The old side is read too: count it at the new size.
            let size = 2 * size_of.get(&c.new_oid).copied().unwrap_or(0);
            if spent + size > TEXT_BUDGET {
                over.push(c.path());
                return false;
            }
            spent += size;
            true
        })
        .collect();
    if let Some(first) = over.first() {
        problems.push(Problem::block(
            "not_scanned",
            Some(first),
            format!(
                "{} changed file(s) past the {} MiB read budget were not checked for credentials or conflict markers",
                over.len(),
                TEXT_BUDGET >> 20
            ),
        ));
    }
    let has_old = |c: &Change| c.old_mode.starts_with("100") && c.status != 'A';
    let mut unread: Vec<&str> = Vec::new();
    let started = std::time::Instant::now();
    let out_of_time = || {
        Error::Timeout(format!(
            "the merge gate's line checks ({}s)",
            GATE_TIME.as_secs()
        ))
    };
    for group in todo.chunks(64) {
        if started.elapsed() > GATE_TIME {
            return Err(out_of_time());
        }
        let mut oids: Vec<&Oid> = Vec::new();
        for c in group {
            oids.push(&c.new_oid);
            if has_old(c) {
                oids.push(&c.old_oid);
            }
        }
        let mut bodies = repo.blobs(&oids, MAX_TEXT)?.into_iter();
        for c in group {
            let path = c.path();
            let new = bodies.next().flatten();
            let old = if has_old(c) {
                bodies.next().flatten().unwrap_or_default()
            } else {
                Vec::new()
            };
            let Some(new) = new else {
                unread.push(path);
                continue;
            };
            line_checks(policy, path, &new, &old, problems);
        }
    }
    // Listed with a size, then not read: not called clean.
    if let Some(first) = unread.first() {
        problems.push(Problem::block(
            "not_scanned",
            Some(first),
            format!(
                "{} changed file(s) could not be read for the line checks",
                unread.len()
            ),
        ));
    }
    if started.elapsed() > GATE_TIME {
        return Err(out_of_time());
    }
    large_checks(repo, policy, landed, size_of, started, problems)
}

/// The line checks on one file, `new` its content and `old` what it was:
/// [`text_file_checks`] on each reading of it.
fn line_checks(policy: &Policy, path: &str, new: &[u8], old: &[u8], problems: &mut Vec<Problem>) {
    let old = readings(path, old);
    let old_count = counts_of(&old);
    let mut found = Vec::new();
    for reading in readings(path, new) {
        text_file_checks(policy, path, &reading, &old, &old_count, &mut found);
    }
    // Both readings of a file can find the same thing: said once.
    let mut once: Vec<Problem> = Vec::new();
    for p in found {
        if !once.contains(&p) {
            once.push(p);
        }
    }
    problems.extend(once);
}

/// [`text_checks`] on one file, `new` one reading of its content and `old`
/// every reading of what it was (`old_count` their lines, the most any one
/// reading has).
fn text_file_checks(
    policy: &Policy,
    path: &str,
    new: &Reading<'_>,
    old: &[Reading<'_>],
    old_count: &HashMap<&str, usize>,
    problems: &mut Vec<Problem>,
) {
    let new_count = counts(&new.text);
    let added = |line: &str| {
        new_count.get(line).copied().unwrap_or(0) > old_count.get(line).copied().unwrap_or(0)
    };
    let added_lines: Vec<&str> = new_count.keys().copied().filter(|l| added(l)).collect();
    // First: a path the policy ignores, or a byte that makes the file
    // binary, does not switch off what git itself reads from the file.
    git_file_checks(path, &new.text, &added_lines, problems);
    if new.binary {
        secret_problems(
            path,
            &new.text,
            true,
            file_secrets(path, &new.text, &added_lines, true),
            old_count,
            problems,
        );
        security_file_checks(
            policy,
            path,
            &new.text,
            if new.signed {
                FileBytes::SignedBinary
            } else {
                FileBytes::Binary
            },
            &added_lines,
            old_count,
            problems,
        );
        return;
    }
    let new = &*new.text;
    // Conflict markers: an opening and a closing marker both added.
    let opens = new_count.keys().any(|l| is_marker(l, '<') && added(l));
    let closes = new_count.keys().any(|l| is_marker(l, '>') && added(l));
    if opens && closes {
        problems.push(Problem::block(
            "conflict_markers",
            Some(path),
            "adds unresolved conflict markers".into(),
        ));
    }
    let tokens = file_secrets(path, new, &added_lines, false);
    if pathname::fold_name(path.rsplit(['/', '\\']).next().unwrap_or(path)) == "package.json" {
        let script = new_count.keys().filter(|l| added(l)).find_map(|l| {
            INSTALL_SCRIPTS
                .iter()
                .find(|s| l.trim_start().starts_with(&format!("\"{s}\"")))
        });
        if let Some(s) = script {
            problems.push(Problem::warn(
                "install_script",
                Some(path),
                format!("adds a `{s}` script: it runs on every install"),
            ));
        }
    }
    secret_problems(path, new, false, tokens, old_count, problems);
    security_file_checks(
        policy,
        path,
        new,
        FileBytes::Text,
        &added_lines,
        old_count,
        problems,
    );
    if policy.ignored_path(path) {
        return;
    }
    // Lines that must be unique in their file.
    let mut dups = BTreeSet::new();
    for (line, n) in &new_count {
        if *n >= 2 && added(line) && unique_line(path, line) {
            dups.insert(line.trim().to_owned());
        }
    }
    for line in dups.iter().take(5) {
        problems.push(Problem::block(
            "duplicate_line",
            Some(path),
            format!(
                "`{}` now appears more than once",
                crate::git::clip(&redact(line), 160)
            ),
        ));
    }
    if path.ends_with(".toml") {
        let before: BTreeSet<(String, String)> =
            old.iter().flat_map(|r| toml_duplicates(&r.text)).collect();
        for (table, key) in toml_duplicates(new).difference(&before).take(5) {
            let at = if table.is_empty() {
                String::new()
            } else {
                format!(" in [{table}]")
            };
            problems.push(Problem::block(
                "duplicate_key",
                Some(path),
                format!("key `{key}` is defined twice{at}"),
            ));
        }
    }
}

/// Runs the deterministic obvious-security and custom-pattern scan over `path`
/// with full-file context in exact 1-based line order so stateful multi-line
/// rules see pre-existing lines and duplicate newly added lines are preserved.
/// Also scans text-like lines of binary/NUL-containing files so a stray `\0`
/// cannot suppress security checks.
fn security_file_checks(
    policy: &Policy,
    path: &str,
    new: &str,
    bytes: FileBytes,
    added_lines: &[&str],
    old_count: &HashMap<&str, usize>,
    problems: &mut Vec<Problem>,
) {
    if (!policy.security_scan && policy.pattern_rules.is_empty()) || added_lines.is_empty() {
        return;
    }
    let ignored = policy.ignored_path(path);
    let hits = if bytes != FileBytes::Text {
        let mut skip_old: HashMap<&str, usize> = HashMap::new();
        let cleaned: Vec<(usize, std::borrow::Cow<'_, str>, bool)> = split_lines(new)
            .enumerate()
            .filter_map(|(idx, line)| {
                let is_added = line_is_newly_added(line, old_count, &mut skip_old);
                let text = clean_binary_line(line)?;
                Some((idx + 1, text, is_added))
            })
            .collect();
        crate::security_gate::scan_lines_with_policy(
            path,
            cleaned.iter().map(|(n, s, added)| (*n, s.as_ref(), *added)),
            &policy.pattern_rules,
            policy.security_scan,
            ignored,
        )
    } else if old_count.is_empty() {
        crate::security_gate::scan_lines_with_policy(
            path,
            split_lines(new)
                .enumerate()
                .map(|(idx, line)| (idx + 1, line, true)),
            &policy.pattern_rules,
            policy.security_scan,
            ignored,
        )
    } else {
        let mut skip_old: HashMap<&str, usize> = HashMap::new();
        crate::security_gate::scan_lines_with_policy(
            path,
            split_lines(new).enumerate().map(|(idx, line)| {
                let is_added = line_is_newly_added(line, old_count, &mut skip_old);
                (idx + 1, line, is_added)
            }),
            &policy.pattern_rules,
            policy.security_scan,
            ignored,
        )
    };
    for hit in hits {
        if !policy.security_scan && hit.pattern_key != "custom_pattern" {
            continue;
        }
        // In a binary file (compressed data, an image) a BiDi character is
        // bytes that decode as one by chance on a line of noise; nobody
        // reads it as code. Only a file that starts the way its format
        // does, with bytes no script parser accepts, counts: a script with
        // a NUL in it, whatever its name, is still read.
        if bytes == FileBytes::SignedBinary
            && hit.pattern_key == "bidi_trojan"
            && split_lines(new)
                .nth(hit.line.saturating_sub(1))
                .is_some_and(binary_noise)
        {
            continue;
        }
        if ignored && hit.pattern_key != "bidi_trojan" && hit.pattern_key != "custom_pattern" {
            continue;
        }
        let detail = crate::one_line(&hit.detail).into_owned();
        let problem = match hit.severity {
            Severity::Block => Problem::block(&hit.rule_code, Some(&hit.path), detail),
            Severity::Warn => Problem::warn(&hit.rule_code, Some(&hit.path), detail),
        };
        problems.push(problem);
    }
}

/// How a file's bytes read: as text, as binary (a NUL, as git decides), or
/// as a binary format that [`binary_signature`] recognised.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileBytes {
    Text,
    Binary,
    SignedBinary,
}

/// `bytes` start with the signature of the binary format `path`'s extension
/// names (compressed data, an image, a font, a database, a compiled
/// object), and those first bytes hold one that no script parser accepts:
/// a NUL, a control byte or invalid UTF-8. A JS or Python file cannot start
/// that way and still run, so renaming one `.db` does not let padding hide
/// a `BiDi` override in it. Formats a script can imitate (GIF, BMP, WebP,
/// MP4, WAV) are left out on purpose.
fn binary_signature(path: &str, bytes: &[u8]) -> bool {
    const SIGNATURES: &[(&[&str], &[u8])] = &[
        (&["gz", "tgz"], b"\x1f\x8b"),
        (&["zip", "jar", "war"], b"PK\x03\x04"),
        (&["zip", "jar", "war"], b"PK\x05\x06"),
        (&["xz"], b"\xfd7zXZ\x00"),
        (&["zst"], b"\x28\xb5\x2f\xfd"),
        (&["7z"], b"7z\xbc\xaf\x27\x1c"),
        (&["lz4"], b"\x04\x22\x4d\x18"),
        (&["png"], b"\x89PNG\r\n\x1a\n"),
        (&["jpg", "jpeg"], b"\xff\xd8\xff"),
        (&["ico"], b"\x00\x00\x01\x00"),
        (&["tif", "tiff"], b"II*\x00"),
        (&["tif", "tiff"], b"MM\x00*"),
        (&["pdf"], b"%PDF-"),
        (&["woff"], b"wOFF\x00\x01\x00\x00"),
        (&["woff2"], b"wOF2\x00\x01\x00\x00"),
        (&["ttf"], b"\x00\x01\x00\x00"),
        (&["otf"], b"OTTO\x00"),
        (&["sqlite", "sqlite3", "db"], b"SQLite format 3\x00"),
        (&["wasm"], b"\x00asm"),
        (&["so", "o"], b"\x7fELF"),
        (&["dylib", "o"], b"\xcf\xfa\xed\xfe"),
        (&["dylib", "o"], b"\xce\xfa\xed\xfe"),
        (&["dylib"], b"\xca\xfe\xba\xbe"),
        (&["class"], b"\xca\xfe\xba\xbe"),
        (&["dll", "exe"], b"MZ"),
        (&["npy"], b"\x93NUMPY"),
        (&["ogg"], b"OggS\x00"),
        (&["mp3"], b"ID3"),
        (&["mp3"], b"\xff\xfb"),
    ];
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    let pyc = ext.eq_ignore_ascii_case("pyc") && bytes.get(2..4) == Some(&b"\r\n"[..]);
    let signed = pyc
        || SIGNATURES.iter().any(|(exts, magic)| {
            exts.iter().any(|e| ext.eq_ignore_ascii_case(e)) && bytes.starts_with(magic)
        });
    signed && !script_text(&bytes[..bytes.len().min(16)])
}

/// The bytes could open a script: no NUL, no control byte other than
/// whitespace, and valid UTF-8 (a sequence cut off at the end still counts).
fn script_text(head: &[u8]) -> bool {
    let utf8 = match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    };
    utf8 && head
        .iter()
        .all(|&b| (b >= 0x20 && b != 0x7f) || matches!(b, b'\t' | b'\n' | b'\r' | 0x0c))
}

/// A line of a binary file that is not text: more than one character in
/// five outside ASCII (replacement characters included). Invisible
/// formatting characters (`BiDi` controls, zero-width marks, tag
/// characters) are not counted, so padding made of them is not noise.
fn binary_noise(line: &str) -> bool {
    let (mut all, mut other) = (0usize, 0usize);
    for c in line.chars() {
        if matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        ) {
            continue;
        }
        all += 1;
        if !c.is_ascii() {
            other += 1;
        }
    }
    other * 5 > all
}

/// Marks the first `old_count[line]` occurrences as unchanged context lines
/// (`false`) and every subsequent occurrence as newly added (`true`), keeping
/// duplicate newly added lines intact.
fn line_is_newly_added<'a>(
    line: &'a str,
    old_count: &HashMap<&str, usize>,
    skip_old: &mut HashMap<&'a str, usize>,
) -> bool {
    let oc = old_count.get(line).copied().unwrap_or(0);
    if oc == 0 {
        return true;
    }
    let rem = skip_old.entry(line).or_insert(oc);
    if *rem > 0 {
        *rem -= 1;
        false
    } else {
        true
    }
}

/// Normalizes a line inside a NUL/binary-flagged file for security scanning:
/// - Never drops lines containing printable or Unicode text based on control
///   ratios or run lengths (so trailing `// \x01...` padding or short
///   multi-line opener lines like `` `-- `` cannot hide malicious code or
///   blind stateful trackers).
/// - Replaces ASCII control bytes (`\x00..=\x08`, `\x0b`, `\x0c`,
///   `\x0e..=\x1f`, `\x7f`) with ASCII space `' '` so token boundaries stay
///   intact and random binary bytes never glue into false tokens, while
///   keeping `\t`, printable text, `\u{fffd}`, and all non-ASCII UTF-8
///   (including `BiDi`/tag characters) verbatim.
/// - Returns `None` only when the cleaned line has no non-space content.
fn clean_binary_line(line: &str) -> Option<std::borrow::Cow<'_, str>> {
    if line.is_empty() {
        return None;
    }
    let has_ctrl = line
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f);
    if !has_ctrl {
        return (!line.bytes().all(|b| b == b' ')).then_some(std::borrow::Cow::Borrowed(line));
    }
    let mut cleaned = String::with_capacity(line.len());
    let mut any_non_space = false;
    for c in line.chars() {
        if c == '\0' || (c.is_ascii_control() && c != '\t') {
            cleaned.push(' ');
        } else {
            if c != ' ' {
                any_non_space = true;
            }
            cleaned.push(c);
        }
    }
    any_non_space.then_some(std::borrow::Cow::Owned(cleaned))
}

/// Checks on `.gitattributes`: what the merge `added` to it (`new` the
/// whole file). `.gitmodules` is read as git reads it, in
/// [`gitmodules_checks`].
fn git_file_checks(path: &str, new: &str, added_lines: &[&str], problems: &mut Vec<Problem>) {
    // `.GITATTRIBUTES`, `.gitattributes.` and `.gitattribute\u{17f}` are
    // `.gitattributes` on a case-insensitive checkout and on Windows.
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if pathname::fold_name(base) == ".gitattributes" {
        let added: std::collections::HashSet<&str> = added_lines.iter().copied().collect();
        let driver = split_lines(new).filter(|l| added.contains(l)).find(|l| {
            !l.trim_start().starts_with('#')
                && l.split_whitespace()
                    .skip(1)
                    .any(|a| a.starts_with("merge="))
        });
        if let Some(line) = driver {
            problems.push(Problem::warn(
            "merge_attribute",
            Some(path),
            format!(
                "sets a merge driver (`{}`): merges made in a checkout follow it; gitgo-merge ignores it",
                line.trim()
            ),
        ));
        }
    }
}

/// File versions read, over the branch's earlier commits, for
/// [`history_secrets`]. Past either limit the merge waits.
const HISTORY_BUDGET: u64 = 256 << 20;
const HISTORY_FILES: usize = 20_000;

/// Credentials in the branch's earlier commits. A merge brings the branch's
/// whole history, not only its last version: a key committed and then
/// deleted is still in the target's history afterwards. Each file version
/// that does not land is read; lines the target already has, or that land
/// (checked above), are skipped.
#[allow(clippy::too_many_lines, reason = "list, read, judge in one pass")]
fn history_secrets(
    repo: &Repo,
    policy: &Policy,
    before: &Oid,
    after: &Oid,
    landed: &[&Change],
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let started = std::time::Instant::now();
    let (found, mut missing) = history_versions(repo, before, after, landed)?;
    let kinds = repo.object_sizes(&found.iter().map(|(o, _)| o).collect::<Vec<_>>())?;
    let mut versions: Vec<(Oid, String, u64)> = Vec::new();
    for ((oid, path), k) in found.into_iter().zip(kinds) {
        match k {
            Some((kind, size)) if kind == "blob" => versions.push((oid, path, size)),
            Some(_) => {}
            None => missing += 1,
        }
    }
    if missing > 0 {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "{missing} object(s) in the branch's commits are not in this clone (a partial or blobless clone?) and were not checked for credentials: fetch them (in a partial clone `git log -p TARGET..BRANCH > /dev/null` does), then run again"
            ),
        ));
    }
    let mut spent = 0u64;
    let mut over = 0usize;
    let mut too_large: Vec<(String, u64)> = Vec::new();
    versions.retain(|(_, path, size)| {
        if *size > policy.max_file_bytes {
            // Past the size limit a version is not read: held for size, or
            // where the policy lets its path be large, not read unchecked.
            if policy.ignored_path(path) {
                over += 1;
            } else {
                too_large.push((path.clone(), *size));
            }
            return false;
        }
        if spent + size > HISTORY_BUDGET {
            over += 1;
            return false;
        }
        spent += size;
        true
    });
    if versions.len() > HISTORY_FILES {
        over += versions.len() - HISTORY_FILES;
        versions.truncate(HISTORY_FILES);
    }
    for (path, size) in too_large.iter().take(5) {
        problems.push(Problem::block(
            "too_large",
            Some(path),
            format!(
                "an earlier commit on the branch adds {size} bytes (limit {}): the merge keeps it in history",
                policy.max_file_bytes
            ),
        ));
    }
    if over > 0 {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "{over} file version(s) in the branch's earlier commits were past what one run reads ({} MiB, {HISTORY_FILES} versions, or the size limit) and were not checked for credentials",
                HISTORY_BUDGET >> 20
            ),
        ));
    }
    // One problem per path and kind.
    let mut reported: BTreeSet<(String, &'static str)> = BTreeSet::new();
    let mut unread = 0usize;
    let mut i = 0;
    while i < versions.len() {
        if started.elapsed() > GATE_TIME {
            return Err(Error::Timeout(format!(
                "the merge gate's history checks ({}s)",
                GATE_TIME.as_secs()
            )));
        }
        // Groups of up to 64 versions or 32 MiB, each read with the
        // target's and the result's file at the same path.
        let mut j = i;
        let mut bytes = 0;
        while j < versions.len() && j - i < 64 && (j == i || bytes + versions[j].2 <= 32 << 20) {
            bytes += versions[j].2;
            j += 1;
        }
        let group = &versions[i..j];
        i = j;
        let oids: Vec<&Oid> = group.iter().map(|(o, _, _)| o).collect();
        let bodies = repo.blobs(&oids, policy.max_file_bytes)?;
        let mut specs: Vec<(Oid, String)> = Vec::new();
        for (_, path, _) in group {
            specs.push((before.clone(), path.clone()));
            specs.push((after.clone(), path.clone()));
        }
        let mut sides = repo.files_at(&specs, policy.max_file_bytes)?.into_iter();
        for ((_, path, _), body) in group.iter().zip(bodies) {
            let (had, lands) = (sides.next().flatten(), sides.next().flatten());
            // `cat-file --batch` takes a path ending in CR as another file:
            // its lines are not known ones.
            let (had, lands) = if path.ends_with('\r') {
                (None, None)
            } else {
                (had, lands)
            };
            let Some(body) = body else {
                unread += 1;
                continue;
            };
            let path = path.as_str();
            if had.is_none()
                && lands.is_none()
                && (policy::secret_path(path)
                    && reported.insert((path.to_owned(), "a credential-like file")))
            {
                problems.push(Problem::block(
                    "secret_in_history",
                    Some(path),
                    "an earlier commit on the branch adds a credential-like file: the merge keeps it in history though a later commit removed it".into(),
                ));
            }
            let had = had.unwrap_or_default();
            let lands = lands.unwrap_or_default();
            let (had, lands) = (readings(path, &had), readings(path, &lands));
            let known: std::collections::HashSet<&str> = had
                .iter()
                .chain(&lands)
                .flat_map(|r| counts(&r.text).into_keys())
                .collect();
            let mut tokens = BTreeSet::new();
            for r in readings(path, &body) {
                let added: Vec<&str> = counts(&r.text)
                    .into_keys()
                    .filter(|l| !known.contains(l))
                    .collect();
                if !added.is_empty() {
                    tokens.extend(file_secrets(path, &r.text, &added, r.binary));
                }
            }
            for kind in tokens {
                if (kind == JWT && sample_path(path)) || !reported.insert((path.to_owned(), kind)) {
                    continue;
                }
                problems.push(Problem::block(
                    "secret_in_history",
                    Some(path),
                    format!(
                        "an earlier commit on the branch adds what looks like {kind}: the merge keeps it in history though a later commit removed it"
                    ),
                ));
            }
        }
    }
    if unread > 0 {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "{unread} file version(s) in the branch's earlier commits could not be read and were not checked for credentials"
            ),
        ));
    }
    Ok(())
}

/// The file versions the branch's commits bring that the target does not
/// have, each with every path it was written at, leaving out the versions
/// that land where they were written; and how many objects this clone does
/// not have. `rev-list --objects` gives the objects but one path each, cut
/// at a newline: the paths come from each commit's changes instead (a
/// merge's against each parent), NUL-delimited.
fn history_versions(
    repo: &Repo,
    before: &Oid,
    after: &Oid,
    landed: &[&Change],
) -> Result<(Vec<(Oid, String)>, usize), Error> {
    let out = repo.ok(&[
        "rev-list",
        "--objects",
        "--missing=print",
        "--end-of-options",
        after.as_str(),
        &format!("^{before}"),
    ])?;
    let mut missing = 0usize;
    let mut brought: std::collections::HashSet<Oid> = std::collections::HashSet::new();
    for line in String::from_utf8_lossy(&out).lines() {
        // Only the id is read: what follows it can be the rest of a path.
        let id = line.split(' ').next().unwrap_or_default();
        if let Some(oid) = id.strip_prefix('?') {
            if Oid::parse(oid).is_ok() {
                missing += 1;
            }
        } else if let Ok(oid) = Oid::parse(id) {
            brought.insert(oid);
        }
    }
    let commits = repo.rev_list(after, &[before], &[])?;
    if commits.is_empty() {
        return Ok((Vec::new(), missing));
    }
    let mut input = String::new();
    for c in &commits {
        input.push_str(c.as_str());
        input.push('\n');
    }
    let out = repo.ok_with(
        &[
            "diff-tree",
            "--stdin",
            "-r",
            "-z",
            "-m",
            "--root",
            "--no-renames",
            "--no-commit-id",
        ],
        &Opts {
            stdin: Some(input.as_bytes()),
            no_attributes: true,
            ..Opts::default()
        },
    )?;
    let lands: std::collections::HashSet<(&Oid, &str)> =
        landed.iter().map(|c| (&c.new_oid, c.path())).collect();
    let mut seen: std::collections::HashSet<(Oid, String)> = std::collections::HashSet::new();
    let mut found: Vec<(Oid, String)> = Vec::new();
    for c in crate::git::parse_raw_diff(&out)? {
        let Some(path) = c.new_path else { continue };
        if c.status == 'D'
            || !brought.contains(&c.new_oid)
            || lands.contains(&(&c.new_oid, path.as_str()))
        {
            continue;
        }
        if seen.insert((c.new_oid.clone(), path.clone())) {
            found.push((c.new_oid, path));
        }
    }
    Ok((found, missing))
}

/// Bytes of commit objects read, over the branch's commits, for
/// [`message_secrets`]. Past it the merge waits.
const MESSAGE_BUDGET: u64 = 16 << 20;

/// Credentials in the branch's commit messages, and in their author and
/// committer names and emails: a merge puts them in the target's history as
/// it does the files. Each commit is read whole, as git stores it: a message
/// can hold any byte, so no delimiter in a `git log` format is safe, and
/// `git log` cuts a message at a NUL.
fn message_secrets(
    repo: &Repo,
    before: &Oid,
    after: &Oid,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let commits = repo.rev_list(after, &[before], &[])?;
    if commits.is_empty() {
        return Ok(());
    }
    let sizes = repo.object_sizes(&commits.iter().collect::<Vec<_>>())?;
    let total: u64 = sizes.iter().flatten().map(|(_, n)| n).sum();
    if total > MESSAGE_BUDGET || sizes.iter().any(Option::is_none) {
        problems.push(Problem::block(
            "not_scanned",
            None,
            format!(
                "the branch's commit messages are past what one run reads ({} MiB), or not in this clone, and were not checked for credentials",
                MESSAGE_BUDGET >> 20
            ),
        ));
        return Ok(());
    }
    let mut input = String::new();
    for c in &commits {
        input.push_str(c.as_str());
        input.push('\n');
    }
    let out = repo.ok_with(
        &["cat-file", "--batch"],
        &Opts {
            stdin: Some(input.as_bytes()),
            ..Opts::default()
        },
    )?;
    let mut rest = out.as_slice();
    let mut reported: BTreeSet<&'static str> = BTreeSet::new();
    for commit in &commits {
        let Some((object, more)) = batch_object(rest) else {
            return Err(Error::Git("git cat-file --batch: short output".into()));
        };
        rest = more;
        let text = String::from_utf8_lossy(object);
        for kind in commit_secrets(&text) {
            if reported.len() >= 5 || !reported.insert(kind) {
                continue;
            }
            problems.push(Problem::block(
                "secret_in_message",
                None,
                format!(
                    "the message or author of commit {} holds what looks like {kind}: the merge puts it in the target's history",
                    commit.as_str().get(..12).unwrap_or(commit.as_str())
                ),
            ));
        }
    }
    Ok(())
}

/// The next object in `git cat-file --batch` output, and the output after
/// it. `None` when the output is short or names a missing object.
fn batch_object(out: &[u8]) -> Option<(&[u8], &[u8])> {
    let nl = out.iter().position(|b| *b == b'\n')?;
    let header = std::str::from_utf8(&out[..nl]).ok()?;
    let size: usize = header.rsplit(' ').next()?.parse().ok()?;
    let body = out.get(nl + 1..nl + 1 + size)?;
    Some((body, out.get(nl + 2 + size..).unwrap_or_default()))
}

/// The kinds of credential in one raw commit object: in its message, read
/// in full, and in its header lines (author and committer names and emails
/// among them), all but a signature's.
fn commit_secrets(commit: &str) -> BTreeSet<&'static str> {
    let (head, message) = commit.split_once("\n\n").unwrap_or((commit, ""));
    let wrapped = wrapped_assignments(message, &AddedLines::all());
    let mut lines: Vec<&str> = Vec::new();
    let mut signature = false;
    for l in head.lines() {
        // A line that starts with a space goes on with the header above.
        if let Some(more) = l.strip_prefix(' ') {
            if !signature {
                lines.push(more);
            }
            continue;
        }
        signature = l.starts_with("gpgsig");
        if !signature {
            lines.push(l);
        }
    }
    lines.extend(split_lines(message));
    lines.extend(wrapped.iter().map(String::as_str));
    // The detectors a file's added lines get, settings included.
    added_secrets_in(&lines, env_content(message), false, true)
}

/// The line checks of [`text_checks`] on files too large for it: read one
/// at a time, up to [`LARGE_BUDGET`]. A file left unread (past
/// the budget, over the size limit, or not readable) stops the merge as
/// `not_scanned`, as past the other read budgets: a file over the size
/// limit that `too_large` lets through (the target had it over the limit
/// already, or the policy ignores its path) is still not merged unread.
fn large_checks(
    repo: &Repo,
    policy: &Policy,
    landed: &[&Change],
    size_of: &HashMap<&Oid, u64>,
    started: std::time::Instant,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let mut spent = 0u64;
    let mut unread: Vec<&str> = Vec::new();
    let mut over_limit: Vec<&str> = Vec::new();
    for c in landed.iter().filter(|c| c.new_mode.starts_with("100")) {
        // The line checks' time limit covers these files too.
        if started.elapsed() > GATE_TIME {
            return Err(Error::Timeout(format!(
                "the merge gate's line checks ({}s)",
                GATE_TIME.as_secs()
            )));
        }
        let path = c.path();
        let Some(&size) = size_of.get(&c.new_oid) else {
            continue;
        };
        if size <= MAX_TEXT {
            continue;
        }
        if size > policy.max_file_bytes {
            over_limit.push(path);
            continue;
        }
        if spent + 2 * size > LARGE_BUDGET {
            unread.push(path);
            continue;
        }
        spent += 2 * size;
        let has_old = c.old_mode.starts_with("100") && c.status != 'A';
        let mut oids = vec![&c.new_oid];
        if has_old {
            oids.push(&c.old_oid);
        }
        let mut bodies = repo.blobs(&oids, policy.max_file_bytes)?.into_iter();
        let Some(new) = bodies.next().flatten() else {
            unread.push(path);
            continue;
        };
        let old = bodies.next().flatten().unwrap_or_default();
        line_checks(policy, path, &new, &old, problems);
    }
    if let Some(first) = unread.first() {
        problems.push(Problem::block(
            "not_scanned",
            Some(first),
            format!(
                "{} changed file(s) over {} MiB past the {} MiB read budget for large files were not checked for credentials or conflict markers",
                unread.len(),
                MAX_TEXT >> 20,
                LARGE_BUDGET >> 20
            ),
        ));
    }
    if let Some(first) = over_limit.first() {
        problems.push(Problem::block(
            "not_scanned",
            Some(first),
            format!(
                "{} changed file(s) over the {} MiB size limit were not read for credentials",
                over_limit.len(),
                policy.max_file_bytes >> 20
            ),
        ));
    }
    Ok(())
}

/// Whether `text`, the content of `path`, holds what the merge gate would
/// call a credential: token formats, secrets in `KEY=value` files and
/// settings, passwords in connection strings.
pub fn holds_secret(path: &str, text: &str) -> bool {
    let all: Vec<&str> = counts(text).into_keys().collect();
    secret_in(path, text, &all)
}

/// Whether `new`, the bytes of `path` now, adds a credential to `old`, the
/// bytes it had: what [`holds_secret`] finds, on the lines `new` has more
/// often than `old` (and an assignment wrapped onto two lines whose value's
/// line is one of them), as the merge gate reads a merge's added lines.
/// Every reading of each side counts (UTF-16 and UTF-8). With `old` empty
/// the whole file is read.
pub fn adds_secret(path: &str, old: &[u8], new: &[u8]) -> bool {
    let old = readings(path, old);
    let old_count = counts_of(&old);
    readings(path, new).iter().any(|r| {
        let added: Vec<&str> = counts(&r.text)
            .into_iter()
            .filter(|(l, n)| *n > old_count.get(l).copied().unwrap_or(0))
            .map(|(l, _)| l)
            .collect();
        secret_in(path, &r.text, &added)
    })
}

/// [`holds_secret`] on the `added` lines of `text`.
fn secret_in(path: &str, text: &str, added: &[&str]) -> bool {
    let wrapped = wrapped_assignments(text, &AddedLines::new(added.iter().copied()));
    let lines: Vec<&str> = added
        .iter()
        .copied()
        .chain(wrapped.iter().map(String::as_str))
        .collect();
    let example_path = is_example_template_path(path);
    let env_file =
        !example_path && (policy::secret_path(path) || env_like(path) || env_content(text));
    // A binary file's tokens are read as binary on every line (a token's
    // line between two newlines can be plain ASCII), its settings as text.
    let binary = text.contains('\0') || text.contains('\u{fffd}');
    added_secrets_in(&lines, env_file, false, config_file(path))
        .into_iter()
        .chain(
            lines
                .iter()
                .filter(|_| binary)
                .filter_map(|l| credential_in_as(l, true)),
        )
        .any(|k| k != JWT || !sample_path(path))
}

/// The lines a merge adds to a file, for [`wrapped_assignments`] to ask
/// about each line of it. A set, and only a set: a list here once made
/// every lookup a scan of every added line (minutes on a large file).
pub(crate) struct AddedLines<'a>(Option<std::collections::HashSet<&'a str>>);

impl<'a> AddedLines<'a> {
    pub(crate) fn new(lines: impl IntoIterator<Item = &'a str>) -> Self {
        Self(Some(lines.into_iter().collect()))
    }

    /// Every line counts as added (a whole file read on its own).
    pub(crate) fn all() -> Self {
        Self(None)
    }

    pub(crate) fn contains(&self, line: &str) -> bool {
        crate::work::lookup();
        self.0.as_ref().is_none_or(|s| s.contains(line))
    }
}

/// `KEY = (` (or `KEY = \`) with its value, a quoted string, on the next
/// line, as Black and other formatters wrap a long one: read as one `KEY =
/// "value"` line, when the value's line is `added`.
fn wrapped_assignments(text: &str, added: &AddedLines<'_>) -> Vec<String> {
    let added = |l: &str| added.contains(l);
    let lines: Vec<&str> = split_lines(text).collect();
    lines
        .windows(2)
        .filter_map(|w| {
            // YAML `key: |` or `key: >-`: the value is on the next line.
            if let Some((key, style)) = w[0].trim_end().rsplit_once(':')
                && matches!(style.trim(), "|" | ">" | "|-" | ">-" | "|+" | ">+")
                && w[1].len() - w[1].trim_start().len() > w[0].len() - w[0].trim_start().len()
                && !w[1].trim().is_empty()
                && added(w[1])
            {
                return Some(format!("{}: {}", key.trim(), w[1].trim()));
            }
            let head = w[0].trim_end();
            let head = head
                .strip_suffix(['(', '\\', '['])
                .unwrap_or(head)
                .trim_end();
            let key = head.strip_suffix('=')?.trim_end();
            let value = w[1]
                .trim()
                .trim_end_matches([')', ',', ';', ']'])
                .trim_end();
            let quoted = value.len() >= 2
                && ['"', '\'']
                    .iter()
                    .any(|q| value.starts_with(*q) && value.ends_with(*q));
            (quoted && !key.is_empty() && added(w[1])).then(|| format!("{key} = {value}"))
        })
        .collect()
}

/// The kinds of credential that `added` lines hold: the specific token
/// formats always; `KEY=value` secrets (anywhere in an `env_file`,
/// credential-like keys elsewhere) and passwords in connection strings,
/// in a binary file on its lines that read as text ([`text_line`]); and
/// with `config` also settings in YAML, JSON or TOML ([`config_secret`]).
fn added_secrets_in(
    added: &[&str],
    env_file: bool,
    binary: bool,
    config: bool,
) -> BTreeSet<&'static str> {
    let mut kinds = BTreeSet::new();
    for line in added {
        if let Some(kind) = credential_in_as(line, binary) {
            kinds.insert(kind);
        }
        // In a binary file only the lines that read as text are settings.
        if binary && !text_line(line) {
            continue;
        }
        if let Some(kind) = secret_assignment(line, env_file) {
            kinds.insert(kind);
        } else if let Some(kind) = connection_secret(line) {
            kinds.insert(kind);
        } else if config && let Some(kind) = config_secret(line) {
            kinds.insert(kind);
        } else if let (Some(a), Some(b)) = (line.find('{'), line.rfind('}'))
            && a < b
        {
            // `credentials = { user = "app", password = "…" }` (TOML) or
            // `db: {user: app, password: …}` (YAML): each pair on its own.
            for pair in line[a + 1..b].split(',') {
                let kind = secret_assignment(pair, env_file)
                    .or_else(|| config.then(|| config_secret(pair.trim())).flatten());
                kinds.extend(kind);
            }
        }
    }
    kinds
}

/// A password or account key inside a `Key=value;Key=value` connection
/// string (.NET, Azure, ODBC), wherever the string sits.
fn connection_secret(line: &str) -> Option<&'static str> {
    if !line.contains(';') {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    crate::work::scanned(line.len());
    for key in ["accountkey=", "sharedaccesskey=", "password=", "pwd="] {
        let mut from = 0;
        while let Some(i) = lower[from..].find(key) {
            let at = from + i;
            from = at + key.len();
            crate::work::scanned(i + key.len());
            // The start of a part: `;Password=`, `"Password=`, ` Password=`.
            if at > 0 && !lower[..at].ends_with([';', '"', '\'', ' ']) {
                continue;
            }
            let v: String = line[from..]
                .chars()
                .take(MAX_TOKEN)
                .take_while(|c| !matches!(c, ';' | '"' | '\''))
                .collect();
            crate::work::scanned(v.len());
            if !placeholder(&v) && !v.starts_with(['$', '{', '%', '<', '@']) {
                return Some("a password in a connection string");
            }
        }
    }
    None
}

/// A settings file outside tests and fixtures, where a credential-named key
/// with a generated-looking value is a committed secret.
fn config_file(path: &str) -> bool {
    pathname::spellings(path)
        .iter()
        .any(|lower| config_file_as(lower))
}

/// [`config_file`] on one spelling of a path.
fn config_file_as(lower: &str) -> bool {
    let ext = lower
        .rsplit('/')
        .next()
        .unwrap_or(lower)
        .rsplit_once('.')
        .map(|(_, e)| e);
    matches!(
        ext,
        Some("yml" | "yaml" | "json" | "jsonc" | "json5" | "toml" | "ini" | "cfg" | "conf")
    ) && !test_dir(lower)
}

/// A path under a test, fixture, mock or example directory.
fn test_dir(lower: &str) -> bool {
    lower.split('/').any(|part| {
        matches!(
            part,
            "test"
                | "tests"
                | "spec"
                | "specs"
                | "__tests__"
                | "__mocks__"
                | "mocks"
                | "fixtures"
                | "fixture"
                | "__fixtures__"
                | "testdata"
                | "test-data"
                | "test_data"
                | "examples"
                | "example"
                | "__snapshots__"
        )
    })
}

/// Where sample tokens live: tests, fixtures, snapshots, examples, docs and
/// API descriptions. A JWT there is reported, not held.
fn sample_path(path: &str) -> bool {
    // It lets a token through as a warning: every spelling must be one.
    pathname::spellings(path)
        .iter()
        .all(|lower| sample_path_as(lower))
}

/// [`sample_path`] on one spelling of a path.
fn sample_path_as(lower: &str) -> bool {
    let base = lower.rsplit('/').next().unwrap_or(lower);
    // An API description is data; `openapi-client.ts` is code that sends
    // the token.
    let spec_document = (base.starts_with("openapi") || base.starts_with("swagger"))
        && [".yaml", ".yml", ".json"].iter().any(|e| base.ends_with(e));
    test_dir(lower)
        || lower.split('/').any(|p| {
            matches!(
                p,
                "docs" | "doc" | "e2e" | "test-utils" | "test_utils" | "testutils" | ".storybook"
            )
        })
        || [".test.", ".spec.", "_test.", "_spec.", ".stories."]
            .iter()
            .any(|m| base.contains(m))
        || base.starts_with("test_")
        || spec_document
        || [".snap", ".md", ".mdx", ".rst", ".adoc"]
            .iter()
            .any(|e| base.ends_with(e))
}

/// Problems for the credentials `kinds` found in `path`: emits one finding per
/// matching added line (bounded by [`MAX_SECRETS_PER_KIND`] per kind and
/// [`MAX_SECRETS_PER_FILE`] per file, plus a line-less overflow summary if
/// exceeded so suppressing the first line never hides later secrets in the same
/// file). A JWT in a test or doc is a warning; everything else stops the merge.
fn secret_problems(
    path: &str,
    text: &str,
    binary: bool,
    kinds: BTreeSet<&'static str>,
    old_count: &HashMap<&str, usize>,
    problems: &mut Vec<Problem>,
) {
    let mut emitted_file = 0usize;
    for kind in kinds {
        let (lines, overflow) = secret_lines(path, text, binary, kind, old_count);
        let push_one = |problems: &mut Vec<Problem>, detail: String| {
            if kind == JWT && sample_path(path) {
                problems.push(Problem::warn("sample_token", Some(path), detail));
            } else {
                problems.push(Problem::block("secret_content", Some(path), detail));
            }
        };
        if lines.is_empty() {
            // Wrapped multi-line secret that only shows across lines.
            let msg = if kind == JWT && sample_path(path) {
                "adds a signed JSON Web Token in a test, example or doc: check it is not a live one"
                    .to_owned()
            } else {
                format!("adds what looks like {kind}")
            };
            push_one(problems, msg);
            continue;
        }
        let room = MAX_SECRETS_PER_FILE.saturating_sub(emitted_file);
        let shown = lines.len().min(room);
        let skipped = (lines.len() - shown) + overflow;
        for &n in &lines[..shown] {
            let msg = if kind == JWT && sample_path(path) {
                format!(
                    "line {n}: adds a signed JSON Web Token in a test, example or doc: check it is not a live one"
                )
            } else {
                format!("line {n}: adds what looks like {kind}")
            };
            push_one(problems, msg);
            emitted_file += 1;
        }
        if skipped > 0 {
            let msg = if kind == JWT && sample_path(path) {
                format!(
                    "adds {skipped} more signed JSON Web Token line(s) in a test, example or doc"
                )
            } else {
                format!("adds {skipped} more line(s) with what looks like {kind}")
            };
            push_one(problems, msg);
        }
    }
}

/// Every added 1-based line number of `text` that holds a credential of `kind`
/// on its own (skipping unchanged lines already in `old_count`), returning up
/// to [`MAX_SECRETS_PER_KIND`] line numbers plus the count of any additional
/// matching lines past that cap.
fn secret_lines(
    path: &str,
    text: &str,
    binary: bool,
    kind: &str,
    old_count: &HashMap<&str, usize>,
) -> (Vec<usize>, usize) {
    let example_path = is_example_template_path(path);
    let env_file =
        !example_path && (policy::secret_path(path) || env_like(path) || env_content(text));
    let config = config_file(path);
    let mut skip_old: HashMap<&str, usize> = HashMap::new();
    let mut found = Vec::new();
    let mut overflow = 0usize;
    for (i, line) in split_lines(text).enumerate() {
        if !line_is_newly_added(line, old_count, &mut skip_old) {
            continue;
        }
        if added_secrets_in(&[line], env_file, binary, config).contains(kind) {
            if found.len() < MAX_SECRETS_PER_KIND {
                found.push(i + 1);
            } else {
                overflow += 1;
            }
        }
    }
    (found, overflow)
}

/// Whether `text` (at `path`, typically with user-allowed lines already blanked
/// out) still triggers the credential kind described by a gate finding's
/// `detail` message. Used by callers when evaluating line-less secret findings.
pub fn text_has_secret_kind(path: &str, text: &str, detail: &str) -> bool {
    let example_path = is_example_template_path(path);
    let env_file =
        !example_path && (policy::secret_path(path) || env_like(path) || env_content(text));
    let config = config_file(path);
    let lines: Vec<&str> = split_lines(text).collect();
    let kinds = added_secrets_in(&lines, env_file, false, config);
    if kinds.is_empty() {
        return false;
    }
    if detail.contains("JSON Web Token") {
        return kinds.contains(JWT);
    }
    if let Some((_, want)) = detail.split_once("what looks like ") {
        let want = want.trim();
        return kinds.iter().any(|k| want.starts_with(k));
    }
    true
}

/// A secret in a settings line: `password: …` (YAML), `"apiKey": "…"`
/// (JSON), `token = "…"` (TOML, INI), when the key names a credential and
/// the value looks generated: mixed case and digits, or long hex.
fn config_secret(line: &str) -> Option<&'static str> {
    let l = line.trim();
    let l = l.strip_prefix("- ").unwrap_or(l).trim_start();
    if l.starts_with('#') || l.starts_with("//") || l.starts_with(';') {
        return None;
    }
    let (key, value) = match (l.find(':'), l.find('=')) {
        (Some(c), Some(e)) if e < c => l.split_at(e),
        (Some(c), _) => l.split_at(c),
        (None, Some(e)) => l.split_at(e),
        (None, None) => return None,
    };
    let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
    // `"api\u004bey"` is `apiKey` to any JSON reader.
    let decoded;
    let key = if key.contains("\\u") {
        decoded = unescape_json(key);
        decoded.as_str()
    } else {
        key
    };
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return None;
    }
    let squashed: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_uppercase();
    // `apiKeyId`, `tokenHeader`: about a credential, not one.
    let about = [
        "ID", "NAME", "PATH", "FILE", "HOST", "PORT", "URL", "URI", "TYPE", "HEADER", "FIELD",
        "PARAM", "ENV", "VAR", "LENGTH", "COUNT", "TTL", "SITEKEY",
    ]
    .iter()
    .any(|w| squashed.ends_with(w));
    let named = !about
        && (secret_key(key)
            || matches!(squashed.as_str(), "PASS" | "PWD")
            || ["PRIVATEKEY", "ACCESSKEY", "SECRETKEY", "CLIENTSECRET"]
                .iter()
                .any(|w| squashed.contains(w)));
    let v = value[1..]
        .trim()
        .trim_end_matches(',')
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    if !named || placeholder(v) || v.contains("://") || v.contains(char::is_whitespace) {
        return None;
    }
    if signed_jwt(v) {
        return None;
    }
    // A table, reference or path is not one secret value.
    if v.starts_with(['$', '{', '!', '&', '*', '<', '/', '.', '~', '%'])
        || v.contains(['[', ']', '{', '}', '(', ')', '"', '\'', '<', '>'])
    {
        return None;
    }
    // `Vq7;pLz2…` is one password; `a,b,c` is a list of words. Judge the
    // value without its separators.
    let joined: String = v.chars().filter(|c| !matches!(c, ',' | ';')).collect();
    let v = joined.as_str();
    let (upper, lower, digit) = (
        v.chars().any(|c| c.is_ascii_uppercase()),
        v.chars().any(|c| c.is_ascii_lowercase()),
        v.chars().any(|c| c.is_ascii_digit()),
    );
    // Public by design: Mapbox and Stripe publishable keys.
    if v.starts_with("pk.") || v.starts_with("pk_") {
        return None;
    }
    // A model or package name (`meta-llama/Meta-Llama-3-8B`): base64 has
    // `/` or `-`, not both.
    if v.contains('/') && v.contains('-') {
        return None;
    }
    let mixed = v.len() >= 12 && upper && lower && digit && random_looking(v);
    let hex = v.len() >= 32 && digit && v.chars().all(|c| c.is_ascii_hexdigit());
    let uuid = v.len() == 36
        && v.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    let lower_run = v.len() >= 24
        && lower
        && digit
        && !upper
        && v.chars().all(|c| c.is_ascii_alphanumeric())
        && random_looking(v);
    (mixed || hex || uuid || lower_run).then_some("a secret value in a config setting")
}

/// Whether the letters and digits of `v` change kind (case, letter or
/// digit) often enough to look random: `Vq7pLz2nRx9tKw4m`, not
/// `UserProfileV2`.
fn random_looking(v: &str) -> bool {
    let class = |c: char| {
        if c.is_ascii_uppercase() {
            0
        } else if c.is_ascii_lowercase() {
            1
        } else if c.is_ascii_digit() {
            2
        } else {
            3
        }
    };
    let chars: Vec<u8> = v.chars().map(class).collect();
    let changes = chars.windows(2).filter(|w| w[0] != w[1]).count();
    changes * 20 >= chars.len().saturating_sub(1) * 9
}

/// `\uXXXX` escapes in a JSON string decoded; anything else kept.
fn unescape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("\\u") {
        out.push_str(&rest[..i]);
        let hex = rest.get(i + 2..i + 6).unwrap_or("");
        match u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) {
            Some(c) if hex.len() == 4 => {
                out.push(c);
                rest = &rest[i + 6..];
            }
            _ => {
                out.push_str("\\u");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Checks that need every path in the merged tree.
#[allow(clippy::too_many_lines, reason = "one block per whole-tree rule")]
fn tree_checks(
    repo: &Repo,
    after: &Oid,
    added: &[&str],
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let out = repo.ok(&[
        "ls-tree",
        "-r",
        "-z",
        "--name-only",
        "--full-tree",
        "--end-of-options",
        after.as_str(),
    ])?;
    let all: Vec<String> = out
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    // Paths, and their parent directories, that one disk reads as one
    // ([`pathname::fold_name`]: case, the Kelvin sign and the long s,
    // Unicode form, ignored characters, trailing dots and spaces).
    let mut folded: HashMap<String, BTreeSet<String>> = HashMap::new();
    for p in &all {
        let mut prefix = String::new();
        let mut key = String::new();
        for (i, part) in p.split('/').enumerate() {
            if i > 0 {
                prefix.push('/');
                key.push('/');
            }
            prefix.push_str(part);
            key.push_str(&pathname::fold_name(part));
            folded
                .entry(key.clone())
                .or_default()
                .insert(prefix.clone());
        }
    }
    let mut reported = BTreeSet::new();
    for a in added {
        let mut key = String::new();
        for (i, part) in a.split('/').enumerate() {
            if i > 0 {
                key.push('/');
            }
            key.push_str(&pathname::fold_name(part));
            if let Some(names) = folded.get(&key)
                && names.len() > 1
                && reported.insert(key.clone())
            {
                problems.push(Problem::block(
                    "case_collision",
                    Some(a),
                    format!(
                        "{} differ only in case or in what macOS or Windows ignore in a name; a checkout there keeps one",
                        names
                            .iter()
                            .map(|n| format!("`{n}`"))
                            .collect::<Vec<_>>()
                            .join(" and ")
                    ),
                ));
            }
        }
    }
    // Migration numbers taken twice in one directory.
    let mut by_number: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for p in &all {
        let (dir, base) = p.rsplit_once('/').unwrap_or(("", p.as_str()));
        if !dir.split('/').any(|d| d.starts_with("migrations")) {
            continue;
        }
        let digits: String = base.chars().take_while(char::is_ascii_digit).collect();
        let rest = &base[digits.len()..];
        if digits.is_empty() || !(rest.starts_with('_') || rest.starts_with('-')) {
            continue;
        }
        // `0001_x.up.sql` and `0001_x.down.sql` are one migration.
        let stem = rest
            .trim_end_matches(".sql")
            .trim_end_matches(".up")
            .trim_end_matches(".down")
            .to_owned();
        let entry = by_number.entry((dir.to_owned(), digits)).or_default();
        if !entry.contains(&stem) {
            entry.push(stem);
        }
    }
    for ((dir, number), stems) in by_number {
        if stems.len() < 2 {
            continue;
        }
        let touched = added.iter().any(|a| {
            a.rsplit_once('/')
                .is_some_and(|(d, b)| d == dir && b.starts_with(&number))
        });
        if touched {
            problems.push(Problem::block(
                "migration_number",
                Some(dir.as_str()),
                format!(
                    "migration {number} is used by {} files: {}",
                    stems.len(),
                    stems
                        .iter()
                        .map(|s| format!("`{number}{s}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// A line whose every private-key PEM block has both ends and no key
/// between them, such as a template whose body is a `{body}` placeholder.
/// A real key has 40 or more base64 characters in its body, however it is
/// split; a private-key header with no END on the line is still a key's
/// start. Certificate and public-key blocks beside it are skipped.
fn empty_pem_frame(line: &str) -> bool {
    let mut rest = line;
    let mut frames = 0usize;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let label_start = begin + "-----BEGIN ".len();
        let Some(label_len) = rest[label_start..].find("-----") else {
            return false;
        };
        let private = rest[label_start..label_start + label_len].contains("PRIVATE KEY");
        let body_start = label_start + label_len + "-----".len();
        let Some(end) = rest[body_start..].find("-----END") else {
            if private {
                return false;
            }
            rest = &rest[body_start..];
            continue;
        };
        if private {
            if pem_key_chars(&rest[body_start..body_start + end]) >= 40 {
                return false;
            }
            frames += 1;
        }
        rest = &rest[body_start + end + "-----END".len()..];
    }
    frames > 0
}

/// Base64 characters in a PEM body as written on one line: `\n` and `\r`
/// escapes are not counted, nor a `{name}` / `${expr}` template placeholder
/// (at most 96 bytes, no raw PEM base64 run longer than 24 bytes, so a real
/// key wrapped in `{ ... }` is still counted while long env/dotted expressions
/// like `${process.env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY_BODY}` stay allowed).
fn pem_key_chars(body: &str) -> usize {
    let body = body.replace("\\n", "").replace("\\r", "");
    let base64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_');
    let bytes = body.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && let Some(close) = body[i + 1..].find('}')
        {
            let inner = &bytes[i + 1..i + 1 + close];
            if is_pem_placeholder(inner) {
                i += close + 2;
                continue;
            }
        }
        if base64(bytes[i]) {
            count += 1;
        }
        i += 1;
    }
    count
}

fn is_pem_placeholder(inner: &[u8]) -> bool {
    if inner.is_empty() || inner.len() > 96 {
        return false;
    }
    // Standard PEM base64 never uses `_`, `.`, `-`, or brackets; code
    // placeholders split words on `_`/`.` and never contain a continuous
    // standard-base64 key chunk longer than 24 bytes.
    let pem_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    let mut run = 0usize;
    for &b in inner {
        if !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'-' | b'.' | b':' | b'[' | b']' | b'(' | b')' | b' ' | b'{' | b'$'
            ))
        {
            return false;
        }
        if pem_b64(b) {
            run += 1;
            if run > 24 {
                return false;
            }
        } else {
            run = 0;
        }
    }
    true
}

/// The kind of credential a line holds, for formats specific enough that a
/// match is almost never anything else.
pub fn credential_in(line: &str) -> Option<&'static str> {
    credential_in_as(line, false)
}

/// [`credential_in`], with `binary` when the line comes from a binary file
/// (a NUL in it, as git decides): every line of one is read as binary.
fn credential_in_as(line: &str, binary: bool) -> Option<&'static str> {
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") && !empty_pem_frame(line) {
        return Some("a private key");
    }
    if signed_jwt(line) {
        return Some(JWT);
    }
    let prefixed: &[(&str, usize, &str)] = &[
        ("AKIA", 16, "an AWS access key"),
        ("ASIA", 16, "an AWS access key"),
        ("ghp_", 36, "a GitHub token"),
        ("gho_", 36, "a GitHub token"),
        ("ghs_", 36, "a GitHub token"),
        ("ghu_", 36, "a GitHub token"),
        ("github_pat_", 60, "a GitHub token"),
        ("glpat-", 20, "a GitLab token"),
        ("sk_live_", 20, "a Stripe live key"),
        ("rk_live_", 20, "a Stripe live key"),
        ("sk-ant-", 40, "an Anthropic API key"),
        ("sk-proj-", 40, "an OpenAI API key"),
        ("xoxb-", 20, "a Slack token"),
        ("xoxp-", 20, "a Slack token"),
        ("AIza", 35, "a Google API key"),
        ("npm_", 36, "an npm token"),
        ("pypi-AgEIcHlwaS5vcmc", 50, "a PyPI token"),
    ];
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    // Binary content (a binary file, or a line with a NUL or bytes that are
    // not UTF-8): strings sit back to back there (a SQLite row's `alice`
    // then its `ghp_…`, a Go binary's string table), so a token need not
    // start or end at a word boundary. Chance alone does not make a prefix
    // and its long body.
    // Control bytes other than tab, newline, form feed, CR and ESC mark
    // binary too: a protobuf field's tag (0x12, 0x1a, …).
    let binary = binary
        || line.chars().any(|c| {
            c == '\u{fffd}'
                || (c.is_ascii_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{c}' | '\u{1b}'))
        });
    for (prefix, min, kind) in prefixed {
        // AWS keys are exactly 16 upper-case letters and digits.
        let upper_only = prefix.starts_with("AKIA") || prefix.starts_with("ASIA");
        let in_body = |b: u8| {
            if upper_only {
                b.is_ascii_uppercase() || b.is_ascii_digit()
            } else {
                word(b)
            }
        };
        let mut from = 0;
        while let Some(i) = line[from..].find(prefix) {
            let start = from + i;
            from = start + prefix.len();
            // In text, a prefix with a long run of base64 right before it
            // sits inside a blob (an image, a hash) by chance. A short word
            // before it (`alice` in a log, a protobuf length byte `j`) does
            // not hide a token.
            if !binary
                && line.as_bytes()[..start]
                    .iter()
                    .rev()
                    .take(16)
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                    .count()
                    == 16
            {
                continue;
            }
            // At most MAX_TOKEN bytes, and the search goes on past them: a
            // line of repeated prefixes is read once, not once per prefix.
            let body = line.as_bytes()[from..]
                .iter()
                .take(MAX_TOKEN)
                .take_while(|b| in_body(**b))
                .count();
            crate::work::scanned(i + prefix.len() + body);
            let token = &line[from..from + body];
            from += body;
            // AWS's documentation keys (`AKIAIOSFODNN7EXAMPLE`) end so.
            if upper_only && token.ends_with("EXAMPLE") {
                continue;
            }
            let ok = if upper_only && !binary {
                body == *min && !line.as_bytes().get(from).is_some_and(|b| word(*b))
            } else {
                body >= *min
            };
            // Inside a word (`disk_live_migration_threshold_bytes`,
            // `.task-proj-overview-card`, `use_npm_lockfile_…`) a prefix is
            // part of a name, all one case and no digit. A token's body has
            // a digit or both cases (missing both by chance: about 1 in 10^7
            // for 20 characters); an AWS key a digit, or exactly 16
            // characters with no word character after.
            let inside_word = start > 0 && word(line.as_bytes()[start - 1]);
            let random = || {
                let has = |f: fn(&u8) -> bool| token.as_bytes().iter().any(f);
                if upper_only {
                    has(u8::is_ascii_digit)
                        || (body == *min && !line.as_bytes().get(from).is_some_and(|b| word(*b)))
                } else {
                    has(u8::is_ascii_digit)
                        || (has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase))
                }
            };
            let ok = ok && (!inside_word || random());
            // Placeholders (`sk_live_xxxxxxxx...`, `ghp_XXXX...`) are not keys.
            if ok && token.bytes().collect::<BTreeSet<_>>().len() >= 6 {
                return Some(kind);
            }
        }
    }
    None
}

/// npm lifecycle scripts that run on `npm install`.
const INSTALL_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];

/// Published demo JWTs, compared whole (signature included), so local-dev
/// example tokens do not block merges while forged or real tokens still do.
const PUBLISHED_DEMO_JWTS: &[&str] = &[
    // Supabase CLI local `anon` and `service_role` keys.
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU",
    // jwt.io example tokens, older and current.
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30",
];

fn is_published_demo_jwt(parts: &[&str]) -> bool {
    let [h, p, s] = parts else {
        return false;
    };
    PUBLISHED_DEMO_JWTS.iter().any(|demo| {
        demo.len() == h.len() + p.len() + s.len() + 2
            && demo.starts_with(h)
            && demo.as_bytes().get(h.len()) == Some(&b'.')
            && demo[h.len() + 1..].starts_with(p)
            && demo.as_bytes().get(h.len() + 1 + p.len()) == Some(&b'.')
            && &demo[h.len() + 1 + p.len() + 1..] == *s
    })
}

/// A signed JWT: an `eyJ…` header, an `eyJ…` payload and a signature, in
/// base64url, joined by dots. Each run of base64url characters and dots is
/// read once, so a long line of `eyJ` costs one pass.
fn signed_jwt(line: &str) -> bool {
    let b64 = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    line.split(|c: char| !(b64(c) || c == '.'))
        .filter(|run| {
            crate::work::scanned(run.len() + 1);
            run.contains("eyJ")
        })
        .any(|run| {
            let parts: Vec<&str> = run.split('.').collect();
            crate::work::scanned(run.len());
            parts.windows(3).any(|w| {
                w[0].starts_with("eyJ")
                    && w[0].len() >= 10
                    && w[1].starts_with("eyJ")
                    && w[1].len() >= 10
                    && w[2].len() >= 16
                    && w[2].chars().collect::<BTreeSet<_>>().len() >= 6
                    && !is_published_demo_jwt(w)
            })
        })
}

/// Top-level dotfiles that name no program, plugin, script or command and
/// change nothing git does: a change to one of these merges. Every other
/// top-level dotfile and everything under a top-level dot-directory is
/// what tools, editors and CI read to decide what runs (`.envrc`,
/// `.npmrc`, `.yarnrc.yml`, `.gitattributes`, `.gitmodules`,
/// `.devcontainer/`, `.vscode/`, `.cargo/`, `.claude/`, `.semaphore/`,
/// `.cirrus.yml`, `.gitpod.yml`...), so it waits for a person. An allow
/// list, so a name nobody thought of is held, not let through:
///
/// * `.gitignore`: patterns of files git leaves untracked (the snapshot
///   decides credentials by name itself, whatever it says);
/// * `.editorconfig`: indentation and line endings for editors;
/// * `.mailmap`: author names `git log` shows;
/// * `.nvmrc`, `.node-version`, `.python-version`, `.ruby-version`: a
///   version number, which the version manager fetches from its own source;
/// * `.prettierignore`, `.eslintignore`: patterns of files a tool skips;
/// * `.env.example`, `.env.sample`, `.env.template`, `.env.dist`: template
///   copies of `.env` (already exempted by [`policy::secret_path`], never
///   executed or read by dotenv loaders);
/// * `.terraform.lock.hcl`: provider dependency checksums (already flagged
///   as `dependencies_unchecked`, like `Cargo.lock` or `package-lock.json`).
///
/// Left off on purpose: `.prettierrc*` and other linter configs (their
/// `plugins` load code on every run, in editors and CI), `.dockerignore`
/// (decides what goes into an image, `.env` included) and `.gitattributes`
/// (`linguist-generated` and `-diff` hide changes from review).
const INERT_DOTFILES: &[&str] = &[
    ".gitignore",
    ".editorconfig",
    ".mailmap",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".prettierignore",
    ".eslintignore",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".terraform.lock.hcl",
];

/// What [`ci_changes`] says of a file in the directory `core.hooksPath`
/// names.
const HOOKS_DIR: &str = "a git hook (in the directory core.hooksPath names)";

/// What a path configures that runs with the repository's secrets: CI
/// pipelines, git hooks, and anything at the top level whose name starts
/// with a dot and is not on [`INERT_DOTFILES`]. Judged in each of the
/// path's [`pathname::spellings`]: `.hu\u{17f}ky/pre-commit` is
/// `.husky/pre-commit` on macOS.
fn runs_with_secrets(path: &str) -> Option<&'static str> {
    pathname::spellings(path)
        .iter()
        .find_map(|lower| runs_with_secrets_as(lower))
}

/// [`runs_with_secrets`] on one spelling of a path.
fn runs_with_secrets_as(lower: &str) -> Option<&'static str> {
    let base = lower.rsplit('/').next().unwrap_or(lower);
    let top = lower.split('/').next().unwrap_or(lower);
    if lower.starts_with(".github/workflows/") || lower.starts_with(".github/actions/") {
        return Some("a GitHub Actions workflow");
    }
    let yaml = |name: &str| base == format!("{name}.yml") || base == format!("{name}.yaml");
    // CI services that read a file whose name does not start with a dot:
    // a list, as nothing else marks them. Read at any depth, as most of
    // them take a path.
    if yaml(".gitlab-ci")
        || lower.starts_with(".gitlab/ci/")
        || lower.starts_with(".circleci/")
        || lower.starts_with(".buildkite/")
        || lower.starts_with(".gitea/workflows/")
        || lower.starts_with(".forgejo/workflows/")
        || lower.starts_with(".woodpecker/")
        || yaml("azure-pipelines")
        || yaml("bitbucket-pipelines")
        || yaml(".travis")
        || yaml(".drone")
        || yaml(".woodpecker")
        || yaml("appveyor")
        || yaml("cloudbuild")
        || base == "cloudbuild.json"
        || yaml("buildspec")
        || yaml("bitrise")
        || yaml("codemagic")
        || base == "netlify.toml"
        || base == "vercel.json"
        || base == "jenkinsfile"
        || base.starts_with("jenkinsfile.")
    {
        return Some("CI configuration");
    }
    // A composite action: a workflow's `uses: ./tools/x` runs it, from any
    // directory.
    if yaml("action") {
        return Some("a GitHub Actions action");
    }
    if lower.starts_with(".husky/")
        || lower.starts_with(".githooks/")
        || lefthook_config(base)
        || yaml(".pre-commit-config")
    {
        return Some("a git hook");
    }
    if top.starts_with('.') {
        if lower.contains('/') {
            return Some("configuration in a top-level dot-directory, which tools and CI read");
        }
        let env_template = top.starts_with(".env.") && is_example_template_name(top);
        if !INERT_DOTFILES.contains(&top) && !env_template {
            return Some("a top-level dotfile, which tools and CI read");
        }
    }
    None
}

/// Whether `path` is in one of the directories `hooks` (`""` is the top
/// level, where only files directly in it are hooks).
fn in_hooks_dir(path: &str, hooks: &[String]) -> bool {
    let p = pathname::fold_path(path);
    hooks.iter().any(|d| {
        let d = pathname::fold_path(d);
        if d.is_empty() {
            !p.contains('/')
        } else {
            p.starts_with(&format!("{d}/"))
        }
    })
}

/// The directories inside the working tree that `core.hooksPath` names:
/// git runs the hooks there, so a file under one is a hook. Read as git
/// reads it when it runs a hook (the user's own config: system, global,
/// the repository's and the worktree's, with their includes), less the
/// `/dev/null` this crate pins on its own calls. A bare repository runs
/// hooks relative to itself, where no merge lands a file. A config git
/// cannot read is not "no hooks directory": the merge waits.
fn hooks_dirs(repo: &Repo) -> Checked<Vec<String>> {
    if repo.is_bare() {
        return Checked::Checked(Vec::new());
    }
    let args = [
        "--show-scope",
        "--includes",
        "--type=path",
        "--get-all",
        "core.hooksPath",
    ];
    let out = match repo.read_config(&args, &Opts::default()) {
        Ok(o) => o,
        Err(e) => {
            return Checked::not_checked(format!(
                "core.hooksPath could not be read, so a hook the merge changes may go unseen: {e}"
            ));
        }
    };
    // Exit 1: set nowhere.
    if out.code == Some(1) {
        return Checked::Checked(Vec::new());
    }
    if !out.success() {
        return Checked::not_checked(format!(
            "core.hooksPath could not be read, so a hook the merge changes may go unseen: {}",
            clip(out.stderr.trim(), 200)
        ));
    }
    let top = repo.dir();
    let canonical_top = std::fs::canonicalize(top).ok();
    let mut dirs = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((scope, value)) = line.split_once('\t') else {
            continue;
        };
        // The pin this crate passes on the command line.
        if scope == "command" {
            continue;
        }
        let value = std::path::Path::new(value);
        let rel = if value.is_absolute() {
            value
                .strip_prefix(top)
                .map(std::path::Path::to_path_buf)
                .ok()
                .or_else(|| {
                    let canonical = std::fs::canonicalize(value).ok()?;
                    canonical
                        .strip_prefix(canonical_top.as_ref()?)
                        .ok()
                        .map(std::path::Path::to_path_buf)
                })
        } else {
            Some(value.to_path_buf())
        };
        // Outside the working tree: nothing a merge lands.
        let Some(rel) = rel else { continue };
        let mut parts: Vec<String> = Vec::new();
        let mut inside = true;
        for c in rel.components() {
            match c {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
                std::path::Component::ParentDir if parts.pop().is_some() => {}
                _ => {
                    inside = false;
                    break;
                }
            }
        }
        if inside {
            dirs.push(parts.join("/"));
        }
    }
    Checked::Checked(dirs)
}

/// A lefthook configuration file name, in any of the forms lefthook reads:
/// `lefthook.yml`, `.lefthook.yaml`, `lefthook-local.toml` and so on (and
/// so `.config/lefthook.yml` too).
fn lefthook_config(base: &str) -> bool {
    let name = base.strip_prefix('.').unwrap_or(base);
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        matches!(stem, "lefthook" | "lefthook-local")
            && matches!(ext, "yml" | "yaml" | "json" | "jsonc" | "toml")
    })
}

/// A path component that `.git` aliases on some file system
/// ([`pathname::is_dot_git`]). Checked out, files under it act as git's
/// own.
fn git_dir_alias(path: &str) -> bool {
    // Windows also reads `\` as a separator.
    path.split(['/', '\\']).any(pathname::is_dot_git)
}

/// A path component that `.jj` aliases on some file system
/// ([`policy::jj_dir`]): Jujutsu internal metadata must never be committed
/// into the repository tree.
fn jj_dir_alias(path: &str) -> bool {
    policy::jj_dir(path)
}

/// A path component that is an NTFS short name Windows can give
/// `.gitmodules` (`gitmod~1`, `gi7eba~1`): checked out, git there reads it
/// as the submodule config.
fn gitmodules_alias(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|comp| pathname::short_name_of(&pathname::fold_name(comp), "gitmodules"))
}

/// Any non-canonical filesystem alias of `.gitmodules` (case folding like
/// `.GITMODULES`, trailing dots/spaces `.gitmodules.`, long-s `.gitmodule\u{17f}`,
/// NTFS ADS `.gitmodules::$DATA`, or 8.3 short names `GITMOD~1`).
fn non_canonical_gitmodules_alias(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|comp| comp != ".gitmodules" && pathname::is_dot_gitmodules(comp))
}

/// Why Windows cannot check out `path`, if it cannot.
fn windows_unsafe(path: &str) -> Option<&'static str> {
    for comp in path.split('/') {
        if comp
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') || c < ' ')
        {
            return Some("a character Windows does not allow");
        }
        if comp.ends_with('.') || comp.ends_with(' ') {
            return Some("a name ending in a dot or space");
        }
        let stem = comp
            .split('.')
            .next()
            .unwrap_or(comp)
            .trim_end()
            .to_ascii_uppercase();
        let numbered = |p: &str| {
            stem.len() == 4 && stem.starts_with(p) && matches!(stem.as_bytes()[3], b'1'..=b'9')
        };
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || numbered("COM")
            || numbered("LPT")
        {
            return Some("a name Windows reserves");
        }
    }
    None
}

/// A top-level path git, or a checkout on macOS or Windows, reads as
/// `.gitmodules`: any case, trailing dots or spaces, or an NTFS short name.
fn gitmodules_name(path: &str) -> bool {
    !path.contains(['/', '\\']) && pathname::is_dot_gitmodules(path)
}

/// `.gitmodules` files the merge lands, read as git reads them (`git config
/// --blob`): quotes, `\` line continuations and section names are git's to
/// parse, not a line-by-line guess. Each entry the target's version did not
/// have is checked; one git cannot read holds the merge. Run whatever the
/// policy ignores: git reads the file all the same.
fn gitmodules_checks(
    repo: &Repo,
    landed: &[&Change],
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    for c in landed.iter().filter(|c| gitmodules_name(c.path())) {
        let path = c.path();
        if c.new_mode == "120000" {
            problems.push(Problem::block(
                "submodule_config",
                Some(path),
                "a `.gitmodules` that is a symbolic link: git refuses it".into(),
            ));
            continue;
        }
        if !c.new_mode.starts_with("100") {
            continue;
        }
        let new = match submodule_entries(repo, &c.new_oid)? {
            Ok(entries) => entries,
            Err(why) => {
                problems.push(Problem::block(
                    "submodule_config",
                    Some(path),
                    format!(
                        "git cannot read it as config ({}): a person checks it",
                        crate::git::clip(&redact(&why), 160)
                    ),
                ));
                continue;
            }
        };
        // The target's version, when it has one git can read: else every
        // entry counts as added.
        let old: BTreeSet<(String, Option<String>)> =
            if c.old_mode.starts_with("100") && matches!(c.status, 'M' | 'T') {
                submodule_entries(repo, &c.old_oid)?
                    .unwrap_or_default()
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
        check_submodule_entries_diff(path, &new, &old, problems);
    }
    Ok(())
}

fn check_submodule_entries_diff(
    path: &str,
    new: &ConfigEntries,
    old: &BTreeSet<(String, Option<String>)>,
    problems: &mut Vec<Problem>,
) {
    let mut urls = 0;
    for (key, value) in new.iter().filter(|e| !old.contains(*e)) {
        let shown = || {
            crate::git::clip(
                &redact(&format!("{key} = {}", value.as_deref().unwrap_or(""))),
                120,
            )
        };
        if let Some(why) = submodule_entry(key, value.as_deref()) {
            problems.push(Problem::block(
                "submodule_config",
                Some(path),
                format!("`{}` {why}", shown()),
            ));
        } else if key.starts_with("submodule.") && key.ends_with(".url") {
            urls += 1;
        }
    }
    if urls > 0 {
        problems.push(Problem::warn(
            "submodule_config",
            Some(path),
            format!("sets {urls} submodule URL(s): check where each one fetches from"),
        ));
    }
}

fn parse_git_config_z(stdout: &[u8]) -> ConfigEntries {
    stdout
        .split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .map(|r| {
            let r = String::from_utf8_lossy(r);
            match r.split_once('\n') {
                Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
                None => (r.into_owned(), None),
            }
        })
        .collect()
}

fn gitmodules_working_tree_check(
    repo: &Repo,
    path: &str,
    bytes: &[u8],
    head_oid: Option<&Oid>,
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    let out = repo.run_with(
        &[
            "config",
            "--no-includes",
            "--file",
            "-",
            "-z",
            "--list",
            "--end-of-options",
        ],
        &Opts {
            stdin: Some(bytes),
            ..Opts::default()
        },
    )?;
    if !out.success() {
        problems.push(Problem::block(
            "submodule_config",
            Some(path),
            format!(
                "git cannot read it as config ({}): a person checks it",
                crate::git::clip(&redact(out.stderr.trim()), 160)
            ),
        ));
        return Ok(());
    }
    let new = parse_git_config_z(&out.stdout);
    let old: BTreeSet<(String, Option<String>)> = match head_oid {
        Some(oid) => submodule_entries(repo, oid)?
            .unwrap_or_default()
            .into_iter()
            .collect(),
        None => BTreeSet::new(),
    };
    check_submodule_entries_diff(path, &new, &old, problems);
    Ok(())
}

/// Validates raw `.gitmodules` bytes offline (without requiring an opened git
/// repository, e.g. for `gitgo check --full` or non-git directory scans).
pub fn check_gitmodules_content(path: &str, bytes: &[u8]) -> Vec<Problem> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    if !gitmodules_name(path) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    let Ok(mut child) = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "safe.bareRepository=explicit",
            "config",
            "--no-includes",
            "--file",
            "-",
            "-z",
            "--list",
            "--end-of-options",
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        problems.push(Problem::block(
            "submodule_config",
            Some(path),
            "could not invoke `git config` to validate `.gitmodules`".into(),
        ));
        return problems;
    };
    let payload = bytes.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let Ok(out) = child.wait_with_output() else {
        if let Some(h) = writer {
            let _ = h.join();
        }
        problems.push(Problem::block(
            "submodule_config",
            Some(path),
            "failed to read `git config` output while validating `.gitmodules`".into(),
        ));
        return problems;
    };
    if let Some(h) = writer {
        let _ = h.join();
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        problems.push(Problem::block(
            "submodule_config",
            Some(path),
            format!(
                "git cannot read it as config ({}): a person checks it",
                crate::git::clip(&redact(err.trim()), 160)
            ),
        ));
        return problems;
    }
    let entries = parse_git_config_z(&out.stdout);
    check_submodule_entries_diff(path, &entries, &BTreeSet::new(), &mut problems);
    problems
}

/// A config file's entries: key and value (`None` for a bare key).
type ConfigEntries = Vec<(String, Option<String>)>;

/// The entries of the config file in blob `oid`, as git reads them: the
/// key (section and name in lower case, a subsection as written) and the
/// value (`None` for a bare key). `Err` with git's reason when git cannot
/// read it. Includes are not followed: git does not follow them in
/// `.gitmodules` either.
fn submodule_entries(repo: &Repo, oid: &Oid) -> Result<Result<ConfigEntries, String>, Error> {
    let blob = format!("--blob={oid}");
    let out = repo.run(&[
        "config",
        "--no-includes",
        &blob,
        "-z",
        "--list",
        "--end-of-options",
    ])?;
    if !out.success() {
        return Ok(Err(out.stderr.trim().to_owned()));
    }
    Ok(Ok(parse_git_config_z(&out.stdout)))
}

/// What is wrong with a `.gitmodules` entry the merge adds (`key` as git
/// lists it): a submodule name that climbs out of `.git/modules`
/// (CVE-2018-11235), an option where git expects a URL or path, a path out
/// of the repository or into `.git`, a transport that runs a command.
/// `None` for an ordinary entry.
fn submodule_entry(key: &str, value: Option<&str>) -> Option<&'static str> {
    let (name, var) = key.strip_prefix("submodule.")?.rsplit_once('.')?;
    if name.split(['/', '\\']).any(|c| c == "..") {
        return Some("names a submodule that climbs out of `.git/modules`");
    }
    let value = value.unwrap_or_default().trim();
    match var {
        "url" | "path" if value.starts_with('-') => {
            Some("starts with `-`, which git can read as an option")
        }
        "url" => submodule_url(value),
        "path"
            if value.starts_with(['/', '\\'])
                || value.as_bytes().get(1) == Some(&b':')
                || value.split(['/', '\\']).any(|c| c == "..") =>
        {
            Some("points out of the repository")
        }
        "path" if git_dir_alias(value) => Some("points into the `.git` directory"),
        "path" if jj_dir_alias(value) => Some("points into the `.jj` directory"),
        "update" if value.starts_with('!') => Some("runs a command on `git submodule update`"),
        _ => None,
    }
}

/// What is wrong with a submodule URL: a transport that runs a command
/// (`ext::`, `fd::`, in any case: macOS finds `git-remote-EXT` too), or a
/// host or user ssh reads as an option (`ssh://-o…`, `git@-o…:repo`).
fn submodule_url(url: &str) -> Option<&'static str> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") {
        return Some("uses a transport that runs a command");
    }
    let dash = |s: &str| s.trim_start_matches('[').starts_with('-');
    let host_dash = |userhost: &str| {
        dash(userhost)
            || userhost
                .rsplit_once('@')
                .is_some_and(|(_, host)| dash(host))
    };
    let bad = match url.split_once("://") {
        Some((_, rest)) => host_dash(rest.split('/').next().unwrap_or_default()),
        // `[user@]host:path`, as git reads it: a colon before any slash.
        None => url
            .split_once(':')
            .is_some_and(|(userhost, _)| !userhost.contains('/') && host_dash(userhost)),
    };
    bad.then_some("names a host that starts with `-`, which ssh reads as an option")
}

/// Files of `KEY=value` lines: `.env` copies under other names, `.envrc`,
/// Java properties.
fn env_like(path: &str) -> bool {
    pathname::spellings(path).iter().any(|lower| {
        let base = lower.rsplit('/').next().unwrap_or(lower);
        env_like_name(base)
    })
}

/// Whether a lower-cased filename is an example, sample, template, or
/// distribution stub (`.env.example`, `.env.local.example`, `config.toml.sample`, …).
fn is_example_template_name(base: &str) -> bool {
    [".example", ".sample", ".template", ".dist"]
        .iter()
        .any(|suf| base.ends_with(suf))
}

/// Whether every spelling of `path` is an example/template stub file.
fn is_example_template_path(path: &str) -> bool {
    pathname::spellings(path).iter().all(|lower| {
        let base = lower.rsplit('/').next().unwrap_or(lower);
        is_example_template_name(base)
    })
}

/// [`env_like`] on one spelling of a file name.
fn env_like_name(base: &str) -> bool {
    if is_example_template_name(base) {
        return false;
    }
    base == ".envrc"
        || base == ".npmrc"
        || base == ".pypirc"
        || base.ends_with(".env")
        || base.contains(".env.")
        || base.ends_with(".properties")
}

/// A file that reads as `KEY=value` lines whatever its name: a `.env`
/// renamed to `settings.txt` on the way in.
fn env_content(text: &str) -> bool {
    let mut lines = 0;
    let mut assignments = 0;
    for l in split_lines(text).map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        lines += 1;
        let l = l.strip_prefix("export ").unwrap_or(l);
        if l.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty()
                && k.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }) {
            assignments += 1;
        }
    }
    assignments >= 2 && assignments * 10 >= lines * 8
}

fn is_secret_ref_placeholder(v: &str) -> bool {
    let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
    if let Some(open) = val.find('(')
        && val.ends_with(')')
    {
        let func = &val[..open];
        let inner = val[open + 1..val.len() - 1]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'');
        let ref_func = [
            "env",
            "secret",
            "file",
            "var",
            "ssm",
            "os.getenv",
            "os.environ.get",
            "deno.env.get",
            "std::env::var",
            "std::env::var_os",
        ]
        .iter()
        .any(|f| func.eq_ignore_ascii_case(f));
        if ref_func
            && !inner.is_empty()
            && inner.len() <= 256
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
        {
            return true;
        }
    }
    if let Some(rest) = val.strip_prefix("os.environ[")
        && let Some(inner) = rest.strip_suffix(']')
    {
        let inner = inner.trim().trim_matches(|c| c == '"' || c == '\'');
        if !inner.is_empty()
            && inner.len() <= 256
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return true;
        }
    }
    for prefix in ["process.env.", "import.meta.env."] {
        if let Some(rest) = val.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return true;
        }
    }
    let lower = val.to_ascii_lowercase();
    for prefix in [
        "op://",
        "vault:",
        "ssm://",
        "aws-sm://",
        "gcp-sm://",
        "arn:aws:secretsmanager:",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
            && !rest.contains(char::is_whitespace)
        {
            return true;
        }
    }
    false
}

/// Values that stand for a secret without being one.
fn placeholder(value: &str) -> bool {
    let v = value.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = v.to_ascii_lowercase();
    v.len() < 8
        || v.starts_with('$')
        || v.starts_with('<')
        || v.starts_with("{{")
        || v.starts_with('%')
        || v.contains("${")
        || v.contains("{{")
        || is_secret_ref_placeholder(v)
        || PUBLISHED_DEMO_JWTS.contains(&v)
        || v.chars()
            .all(|c| c == 'x' || c == 'X' || c == '*' || c == '.' || c == '-' || c == '_')
        || [
            "changeme",
            "change_me",
            "change-me",
            "example",
            "placeholder",
            "your",
            "dummy",
            "fake",
            "todo",
            "replace",
            "redacted",
            "insert",
            "sample",
        ]
        .iter()
        .any(|w| lower.contains(w))
        || only_weak_words(&lower)
}

/// `testpassword`, `secret123`, `null`: words that stand for a value, with
/// digits at most. `MyCompanyPassword2024!` is more than that.
fn only_weak_words(lower: &str) -> bool {
    let mut rest: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
    for w in [
        "password",
        "secret",
        "localhost",
        "test",
        "none",
        "null",
        "pass",
    ] {
        rest = rest.replace(w, "");
    }
    rest.chars().all(|c| c.is_ascii_digit())
}

/// Whether a key name says its value is a secret.
fn secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase().replace(['.', '-'], "_");
    if upper.contains("PUBLIC") || upper.contains("PUBLISHABLE") {
        return false;
    }
    // About a secret, not one (`TOKEN_URL`, `JWT_EXPIRATION`). At the end
    // only: `AZURE_IDENTITY_CLIENT_SECRET` is a secret.
    if [
        "_ID",
        "_URL",
        "_URL_BASE",
        "_URI",
        "_PATH",
        "_FILE",
        "_HOST",
        "_PORT",
        "_NAME",
        "_TTL",
        "_EXPIRY",
        "_EXPIRATION",
        "_EXPIRES",
        "_EXPIRES_IN",
        "_LIFETIME",
        "_TIMEOUT",
        "_LENGTH",
        "_SIZE",
        "_COUNT",
        "_ENABLED",
        "_TYPE",
        "_HEADER",
        "_PARAM",
        "_FIELD",
        "_ALGORITHM",
    ]
    .iter()
    .any(|w| upper.ends_with(w))
    {
        return false;
    }
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTHORIZATION",
        "CREDENTIAL",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "CONNECTION_STRING",
    ]
    .iter()
    .any(|w| upper.contains(w))
        || ["_KEY", "_PASS", "_PWD", "_AUTH"]
            .iter()
            .any(|w| upper.ends_with(w))
        || upper == "PWD_HASH"
}

/// The kind of secret a `KEY=value` line sets, or a URL with a password in
/// it. In a `.env`-like file any real-looking value counts; elsewhere only
/// upper-case keys with a value that looks generated.
fn secret_assignment(line: &str, env_file: bool) -> Option<&'static str> {
    let l = line.trim();
    // `.npmrc`: `//registry.npmjs.org/:_authToken=…` starts like a comment.
    if let Some(i) = l.find("_authToken=") {
        let v = &l[i + "_authToken=".len()..];
        if !placeholder(v) {
            return Some("a package registry token");
        }
    }
    if l.starts_with('#') || l.starts_with("//") {
        return None;
    }
    if let Some(kind) = url_password(l) {
        return Some(kind);
    }
    let l = l.strip_prefix("export ").unwrap_or(l);
    let (key, value) = l
        .split_once('=')
        .or_else(|| env_file.then(|| l.split_once(':')).flatten())?;
    // `const apiKey = "…"`, `self.password = "…"`: the name, not the keyword.
    let mut key = key.trim();
    for kw in [
        "const ",
        "let ",
        "var ",
        "val ",
        "final ",
        "static ",
        "private ",
        "public ",
        "readonly ",
    ] {
        key = key.strip_prefix(kw).unwrap_or(key).trim_start();
    }
    let key = key
        .strip_prefix("self.")
        .or_else(|| key.strip_prefix("this."))
        .unwrap_or(key);
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    {
        return None;
    }
    let value = value.trim();
    if !secret_key(key) || placeholder(value) {
        return None;
    }
    // `auth = required`, `token_mode = rotating`: a setting, not a secret.
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    // A JWT is judged by its own rule, which knows tests from source.
    if !env_file && signed_jwt(v) {
        return None;
    }
    let credential_like = v.chars().any(|c| c.is_ascii_digit())
        || (v.chars().any(|c| c.is_ascii_uppercase()) && v.chars().any(|c| c.is_ascii_lowercase()))
        || v.chars()
            .any(|c| !c.is_ascii_alphanumeric() && c != ' ' && c != '_' && c != '-')
        || v.len() >= 16;
    if !credential_like || v.contains(' ') && v.len() < 24 {
        return None;
    }
    // A number is a setting (`JWT_TOKEN_LIFETIME_MS=86400000`).
    if v.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    if env_file {
        return Some("a secret value in a `KEY=value` file");
    }
    // Outside such a file: an upper-case key and a generated-looking value.
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    // Generated: mixed case and digits, or one unbroken run of letters and
    // digits. `dashboard-stats-v2-2024` is a name.
    let (upper, lower, digit) = (
        v.chars().any(|c| c.is_ascii_uppercase()),
        v.chars().any(|c| c.is_ascii_lowercase()),
        v.chars().any(|c| c.is_ascii_digit()),
    );
    let generated = !v.contains(char::is_whitespace)
        && digit
        && random_looking(v)
        && (v.len() >= 12 && upper && lower
            || v.len() >= 16 && !v.contains(['-', '_', '.', '/', ':']));
    let upper_key = key
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    // Any other name (`password = "…"`): a quoted string of 16 or more
    // generated-looking characters, not a test's `Passw0rd!`.
    let literal = value.trim_end_matches([';', ',']).trim_end();
    let quoted = literal.len() >= 2
        && ['"', '\'']
            .iter()
            .any(|q| literal.starts_with(*q) && literal.ends_with(*q));
    (generated && (upper_key || quoted && v.trim_end_matches([';', ',', '"', '\'']).len() >= 16))
        .then_some("a secret value in a `KEY=value` line")
}

/// `scheme://user:password@host.domain`, with a real-looking password and a
/// host that is not a local or example one.
fn url_password(line: &str) -> Option<&'static str> {
    let mut rest = line;
    while let Some(i) = rest.find("://") {
        let after = &rest[i + 3..];
        let end = after
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '`')
            .unwrap_or(after.len());
        let auth_host = &after[..end];
        crate::work::scanned(i + 3 + end);
        // The next search starts past this URL: `a://a://…` is read once.
        rest = &after[end..];
        let Some((auth, host)) = auth_host.split_once('@') else {
            continue;
        };
        let Some((user, pass)) = auth.split_once(':') else {
            continue;
        };
        let host = host.split(['/', ':', '?']).next().unwrap_or("");
        let local = !host.contains('.')
            || host.starts_with("127.")
            || host == "0.0.0.0"
            || [
                ".example.com",
                ".example.org",
                ".example.net",
                ".example",
                ".test",
                ".local",
                ".localhost",
                ".invalid",
            ]
            .iter()
            .any(|s| host.ends_with(s) || host == &s[1..]);
        if !local && pass != user && !placeholder(pass) {
            return Some("a URL with a password in it");
        }
    }
    None
}

/// `line` with credential values masked, for showing it in a report: a
/// dropped or duplicated line may hold a secret.
pub fn redact(line: &str) -> String {
    if credential_in(line).is_none()
        && secret_assignment(line, true).is_none()
        && !line.contains("PRIVATE KEY")
    {
        return line.to_owned();
    }
    let keep = line.find(['=', ':']).map_or(0, |i| i + 1).min(40);
    let head: String = line.chars().take(keep).collect();
    // A token before the separator (`ghp_…: note`): cut the head where it
    // starts. A key name (one case, no mix with digits) stays.
    let token_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '+');
    let mut cut = head.len();
    let mut i = 0;
    while i < head.len() {
        let rest = &head[i..];
        let len = rest.find(|c: char| !token_char(c)).unwrap_or(rest.len());
        if len == 0 {
            i += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let run = &rest[..len];
        let mixed = run.chars().any(|c| c.is_ascii_uppercase())
            && run.chars().any(|c| c.is_ascii_lowercase())
            && run.chars().any(|c| c.is_ascii_digit());
        if len >= 12 && (mixed || credential_in(run).is_some()) {
            cut = i;
            break;
        }
        i += len;
    }
    format!("{} [redacted]", &head[..cut])
}

/// The lines of `text`, ended by `\n`, `\r\n` or a lone `\r`: a `.env`
/// reader takes a lone CR as a line end, so `A=1\rTOKEN=…` is two lines.
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().flat_map(|l| l.split('\r'))
}

/// Lines and how often each occurs (line endings trimmed).
fn counts(text: &str) -> HashMap<&str, usize> {
    let mut m = HashMap::new();
    for l in split_lines(text) {
        *m.entry(l).or_insert(0) += 1;
    }
    m
}

/// A file's text: UTF-16 decoded (`PowerShell` and Visual Studio write it,
/// with a byte-order mark or without), anything else read as UTF-8.
pub(crate) fn text_of(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    let Some((le, start)) = utf16_order(bytes) else {
        return String::from_utf8_lossy(bytes);
    };
    let units = bytes[start..].as_chunks::<2>().0.iter().map(|p| {
        if le {
            u16::from_le_bytes([p[0], p[1]])
        } else {
            u16::from_be_bytes([p[0], p[1]])
        }
    });
    std::borrow::Cow::Owned(
        char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{fffd}'))
            .collect(),
    )
}

fn utf16(bytes: &[u8]) -> bool {
    utf16_order(bytes).is_some()
}

/// One way to read a file's bytes as text, and whether the checks take
/// that text as binary.
struct Reading<'a> {
    text: std::borrow::Cow<'a, str>,
    binary: bool,
    /// A binary file that starts with its format's signature.
    signed: bool,
}

/// Every way to read `bytes`, the content of `path`, as text. Bytes that
/// look like UTF-16 are decoded and read as UTF-8 as well: `FF FE` put in
/// front of a UTF-8 file must not turn what it says into text no check
/// can read. A check finds something when either reading has it.
fn readings<'a>(path: &str, bytes: &'a [u8]) -> Vec<Reading<'a>> {
    // A NUL makes a file binary to git, not to whatever reads it: a `.env`
    // with one is still read as text.
    let binary = is_binary(bytes) && !policy::secret_path(path) && !env_like(path);
    let utf8 = Reading {
        text: String::from_utf8_lossy(bytes),
        binary,
        signed: binary && binary_signature(path, bytes),
    };
    if utf16(bytes) {
        vec![
            Reading {
                text: text_of(bytes),
                binary: false,
                signed: false,
            },
            utf8,
        ]
    } else {
        vec![utf8]
    }
}

/// [`counts`] over every reading of one file: for each line, the most any
/// one reading has.
fn counts_of<'a>(readings: &'a [Reading<'_>]) -> HashMap<&'a str, usize> {
    let mut m: HashMap<&str, usize> = HashMap::new();
    for r in readings {
        for (line, n) in counts(&r.text) {
            let e = m.entry(line).or_insert(0);
            *e = (*e).max(n);
        }
    }
    m
}

/// The kinds of credential a file's `added` lines hold, `text` being the
/// whole file in one reading: the lines themselves, and assignments a
/// formatter wrapped onto two lines when the value's line is added.
fn file_secrets(path: &str, text: &str, added: &[&str], binary: bool) -> BTreeSet<&'static str> {
    let example_path = is_example_template_path(path);
    let env_file =
        !example_path && (policy::secret_path(path) || env_like(path) || env_content(text));
    let wrapped = wrapped_assignments(text, &AddedLines::new(added.iter().copied()));
    let lines: Vec<&str> = added
        .iter()
        .copied()
        .chain(wrapped.iter().map(String::as_str))
        .collect();
    added_secrets_in(&lines, env_file, binary, config_file(path))
}

/// A line of a binary file that reads as text: no NUL, and at least 95 in
/// 100 of its characters printable ASCII or whitespace. `settings.py` with
/// one stray NUL is still a settings file on its other lines.
fn text_line(line: &str) -> bool {
    if line.is_empty() || line.contains('\0') {
        return false;
    }
    let (mut all, mut text) = (0usize, 0usize);
    for c in line.chars() {
        all += 1;
        if c.is_ascii_graphic() || c.is_ascii_whitespace() {
            text += 1;
        }
    }
    text * 100 >= all * 95
}

/// UTF-16 and its byte order (little-endian?) and where the text starts:
/// after a byte-order mark, or from the start when nine in ten code units
/// of the first 4 KB are one NUL byte and one other byte (text in the Latin
/// range written as UTF-16 without a mark, which `iconv` and .NET do).
fn utf16_order(bytes: &[u8]) -> Option<(bool, usize)> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return Some((true, 2));
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return Some((false, 2));
    }
    let head = &bytes[..bytes.len().min(4096) & !1];
    let units = head.len() / 2;
    if units < 8 {
        return None;
    }
    let low = head
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|p| p[0] != 0 && p[1] == 0)
        .count();
    let high = head
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|p| p[0] == 0 && p[1] != 0)
        .count();
    if low * 10 >= units * 9 {
        Some((true, 0))
    } else if high * 10 >= units * 9 {
        Some((false, 0))
    } else {
        None
    }
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8000).any(|b| *b == 0)
}

/// `<<<<<<<` / `>>>>>>>` followed by a space or the end of the line.
pub fn is_marker(line: &str, c: char) -> bool {
    let n = line.chars().take_while(|x| *x == c).count();
    n == 7 && line[7..].chars().next().is_none_or(|x| x == ' ')
}

/// Whether a line, at this place, must be unique in its file.
fn unique_line(path: &str, line: &str) -> bool {
    let t = line.trim();
    let top = !line.starts_with(char::is_whitespace);
    if path.ends_with(".rs") {
        if top
            && (t.starts_with("mod ")
                || t.starts_with("pub mod ")
                || t.starts_with("pub(crate) mod "))
            && t.ends_with(';')
        {
            return true;
        }
        if top
            && (t.starts_with("use ") || t.starts_with("pub use "))
            && t.ends_with(';')
            && !t.ends_with("::*;")
        {
            return true;
        }
        // axum panics at startup on a route registered twice.
        return (t.starts_with(".route(") || t.starts_with(".nest(")) && t.contains('"');
    }
    let script = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|e| path.ends_with(e));
    if script {
        return top
            && t.starts_with("import ")
            && t.contains(" from ")
            && !t.starts_with("import type ");
    }
    false
}

/// `(table, key)` pairs defined more than once in a TOML file. A light
/// reading: `[table]` headers, `[[array]]` entries reset the scope, and
/// `key = value` lines (multi-line strings and arrays skipped).
fn toml_duplicates(text: &str) -> BTreeSet<(String, String)> {
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut tables: HashMap<String, usize> = HashMap::new();
    let mut table = String::new();
    let mut scope = 0usize;
    let mut in_multiline: Option<&str> = None;
    let mut depth = 0i32;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(close) = in_multiline {
            if line.contains(close) {
                in_multiline = None;
            }
            continue;
        }
        if depth > 0 {
            depth += bracket_balance(line);
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") {
            line.trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .clone_into(&mut table);
            scope += 1;
            continue;
        }
        if line.starts_with('[') {
            line.trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .clone_into(&mut table);
            *tables.entry(table.clone()).or_insert(0) += 1;
            if tables[&table] > 1 {
                seen.insert((String::new(), format!("[{table}]")), 2);
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"').to_owned();
        if key.is_empty() || key.contains(' ') && !key.contains('.') {
            continue;
        }
        let value = value.trim();
        for q in ["\"\"\"", "'''"] {
            if value.starts_with(q) && !value[3..].contains(q) {
                in_multiline = Some(q);
            }
        }
        if value.starts_with('[') || value.starts_with('{') {
            depth = bracket_balance(value);
        }
        *seen.entry((format!("{table}#{scope}"), key)).or_insert(0) += 1;
    }
    seen.into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|((t, k), _)| (t.split('#').next().unwrap_or("").to_owned(), k))
        .collect()
}

fn bracket_balance(s: &str) -> i32 {
    let mut d = 0;
    let mut in_str = false;
    for c in s.chars() {
        match c {
            '"' => in_str = !in_str,
            '[' | '{' if !in_str => d += 1,
            ']' | '}' if !in_str => d -= 1,
            '#' if !in_str => break,
            _ => {}
        }
    }
    d
}

/// Links that reach outside the repository only through other links:
/// `d -> .` then `e -> d/..`. Each link is followed as the file system
/// would. A link that already reached outside in the target was accepted
/// there.
fn linked_escapes(
    repo: &Repo,
    before: &Oid,
    after: &Oid,
    landed: &[&Change],
    problems: &mut Vec<Problem>,
) -> Result<(), Error> {
    // A link whose target cannot be read (not in a partial clone, or past
    // 4096 bytes) is not a plain directory: unread, nothing through it is
    // called inside, and the merge waits.
    let targets = |tree: &Oid| -> Result<Checked<HashMap<String, String>>, Error> {
        let mut map = HashMap::new();
        let mut unread: Vec<String> = Vec::new();
        for (p, t) in repo.symlinks(tree, 4096)? {
            match t {
                Some(t) => {
                    map.insert(p, t);
                }
                None => unread.push(p),
            }
        }
        Ok(match unread.first() {
            None => Checked::Checked(map),
            Some(first) => Checked::not_checked(format!(
                "{} symbolic link(s) could not be read (not in this clone, or a target over 4096 bytes), `{first}` first: links through them were not followed",
                unread.len()
            )),
        })
    };
    let now = match targets(after)? {
        Checked::Checked(m) => m,
        Checked::NotChecked(why) => {
            problems.push(Problem::block("not_scanned", None, why));
            return Ok(());
        }
    };
    let now_folded = folded(&now);
    let mut was: Option<HashMap<String, String>> = None;
    let changed: std::collections::HashSet<&str> = landed.iter().map(|c| c.path()).collect();
    let mut paths: Vec<&String> = now.keys().collect();
    paths.sort();
    for path in paths {
        let target = &now[path];
        if symlink_escapes(path, target) || !resolves_outside(path, target, &now_folded) {
            // Reported above, or stays inside.
            continue;
        }
        if !changed.contains(path.as_str()) {
            if was.is_none() {
                match targets(before)? {
                    Checked::Checked(m) => was = Some(m),
                    Checked::NotChecked(why) => {
                        problems.push(Problem::block("not_scanned", None, why));
                        return Ok(());
                    }
                }
            }
            let old = was.as_ref().and_then(|w| w.get(path));
            if old.is_some_and(|t| {
                t == target && resolves_outside(path, t, &folded(was.as_ref().unwrap_or(&now)))
            }) {
                continue;
            }
        }
        let detail = if reach(path, target, &now_folded) == Reach::TooLong {
            format!(
                "a chain of links too long to follow (over 40), from `{target}`: it may lead outside the repository"
            )
        } else {
            format!("links outside the repository through other links, to `{target}`")
        };
        problems.push(Problem::block("symlink_escape", Some(path), detail));
    }
    Ok(())
}

/// A path or name as a case-insensitive, normalization-insensitive file
/// system (macOS, Windows) sees it: [`pathname::fold_path`]. Folding more
/// than a disk does only adds ways through: [`reach`] tries each, and the
/// name as written.
fn fold(name: &str) -> String {
    pathname::fold_path(name)
}

/// Links by [`fold`]ed path: every link whose path folds to it, as its
/// path and target. None stands in for another: which one a disk shows
/// depends on the disk.
type Folded = HashMap<String, Vec<(String, String)>>;

fn folded(links: &HashMap<String, String>) -> Folded {
    let mut paths: Vec<&String> = links.keys().collect();
    paths.sort();
    let mut out: Folded = HashMap::new();
    for p in paths {
        out.entry(fold(p))
            .or_default()
            .push((p.clone(), links[p].clone()));
    }
    out
}

/// Whether the link at `path` with `target`, followed through the links in
/// `links` as any file system might (names compared exactly, or folded),
/// can end outside the repository. A chain too long to follow counts as
/// outside.
fn resolves_outside(path: &str, target: &str, links: &Folded) -> bool {
    reach(path, target, links) != Reach::Inside
}

/// Where a link ends up when followed: see [`resolves_outside`].
#[derive(Debug, PartialEq, Eq)]
enum Reach {
    Inside,
    Outside,
    /// More links or steps than a file system follows.
    TooLong,
}

/// One way through the links: where it is, folded and as written, the
/// length of each prefix of both, and what is left to follow.
#[derive(Clone)]
struct Walk {
    here: String,
    ends: Vec<usize>,
    exact: String,
    exact_ends: Vec<usize>,
    todo: std::collections::VecDeque<String>,
    hops: usize,
}

impl Walk {
    fn enter(&mut self, name: &str) {
        if !self.here.is_empty() {
            self.here.push('/');
            self.exact.push('/');
        }
        self.here.push_str(&fold(name));
        self.exact.push_str(name);
    }

    fn stay(&mut self) {
        self.ends.push(self.here.len());
        self.exact_ends.push(self.exact.len());
    }

    fn up(&mut self) -> bool {
        if self.ends.pop().is_none() {
            return false;
        }
        self.exact_ends.pop();
        self.here.truncate(self.ends.last().copied().unwrap_or(0));
        self.exact
            .truncate(self.exact_ends.last().copied().unwrap_or(0));
        true
    }

    /// Through the link just entered, to `target`.
    fn follow(&mut self, target: &str, back: (usize, usize)) -> Option<Reach> {
        const HOPS: usize = 40;
        self.hops += 1;
        if self.hops > HOPS {
            return Some(Reach::TooLong);
        }
        if absolute_link(target) {
            return Some(Reach::Outside);
        }
        self.here.truncate(back.0);
        self.exact.truncate(back.1);
        for p in target.split(['/', '\\']).rev() {
            self.todo.push_front(p.to_owned());
        }
        None
    }
}

fn absolute_link(t: &str) -> bool {
    t.starts_with(['/', '\\', '~']) || t.contains(':')
}

fn reach(path: &str, target: &str, links: &Folded) -> Reach {
    const STEPS: usize = 10_000;
    if absolute_link(target) {
        return Reach::Outside;
    }
    let mut start = Walk {
        here: String::new(),
        ends: Vec::new(),
        exact: String::new(),
        exact_ends: Vec::new(),
        todo: target.split(['/', '\\']).map(str::to_owned).collect(),
        hops: 0,
    };
    for part in path
        .split('/')
        .take(path.split('/').count().saturating_sub(1))
    {
        start.enter(part);
        start.stay();
    }
    // Every way through, over all walks: each name a link's name folds to
    // may be that link (on a disk that folds it) or not (on one that does
    // not). Any way out is out.
    let mut walks = vec![start];
    let mut steps = 0;
    while let Some(mut w) = walks.pop() {
        while let Some(part) = w.todo.pop_front() {
            steps += 1;
            if steps > STEPS {
                return Reach::TooLong;
            }
            match part.as_str() {
                "" | "." => {}
                ".." => {
                    if !w.up() {
                        return Reach::Outside;
                    }
                }
                name => {
                    let back = (w.here.len(), w.exact.len());
                    w.enter(name);
                    let links_here = links.get(&w.here).map_or(&[][..], Vec::as_slice);
                    let exact_link = links_here.iter().any(|(p, _)| *p == w.exact);
                    for (_, t) in links_here.iter().filter(|(p, _)| *p != w.exact) {
                        let mut b = w.clone();
                        if let Some(r) = b.follow(t, back) {
                            return r;
                        }
                        walks.push(b);
                    }
                    if exact_link {
                        // Its own link, and on a folding disk perhaps
                        // another (above).
                        let own = links_here
                            .iter()
                            .find(|(p, _)| *p == w.exact)
                            .map(|(_, t)| t.clone())
                            .unwrap_or_default();
                        if let Some(r) = w.follow(&own, back) {
                            return r;
                        }
                    } else {
                        // A plain directory, where the disk does not fold.
                        w.stay();
                    }
                }
            }
        }
    }
    Reach::Inside
}

/// Whether a symlink at `path` with `target` points outside the repository.
pub fn symlink_escapes(path: &str, target: &str) -> bool {
    if target.starts_with('/')
        || target.starts_with('\\')
        || target.contains(':')
        || target.starts_with('~')
    {
        return true;
    }
    let mut depth: i64 = path.matches('/').count().try_into().unwrap_or(i64::MAX);
    for part in target.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        assert!(is_marker("<<<<<<< HEAD", '<'));
        assert!(is_marker(">>>>>>>", '>'));
        assert!(!is_marker("<<<<<<<< x", '<'));
        assert!(!is_marker("<<<<<<<x", '<'));
    }

    #[test]
    fn a_secret_names_the_line_it_is_on() {
        let policy = crate::Policy::default();
        let key = format!("AKIA{}", "QWERTYUIOPASDF12");
        let new = format!("fn a() {{}}\n\nfn b() {{\n    let k = \"{key}\";\n}}\n");
        let mut problems = Vec::new();
        line_checks(
            &policy,
            "src/keys.rs",
            new.as_bytes(),
            b"fn a() {}\n",
            &mut problems,
        );
        let secret = problems
            .iter()
            .find(|p| p.code == "secret_content")
            .expect("found");
        assert_eq!(
            secret.detail,
            "line 4: adds what looks like an AWS access key"
        );
    }

    #[test]
    fn the_line_named_is_the_added_secret_not_an_older_one() {
        let policy = crate::Policy::default();
        let old_key = format!("AKIA{}", "ZZZZYYYYXXXXWWWW");
        let new_key = format!("AKIA{}", "QWERTYUIOPASDF12");
        let old = format!("fn a() {{}}\nconst OLD: &str = \"{old_key}\";\n");
        let new = format!(
            "fn a() {{}}\nconst OLD: &str = \"{old_key}\";\n\nfn b() {{\n    let k = \"{new_key}\";\n}}\n"
        );
        let mut problems = Vec::new();
        line_checks(
            &policy,
            "src/keys.rs",
            new.as_bytes(),
            old.as_bytes(),
            &mut problems,
        );
        let secret = problems
            .iter()
            .find(|p| p.code == "secret_content")
            .expect("found");
        assert_eq!(
            secret.detail,
            "line 5: adds what looks like an AWS access key"
        );
    }

    // Review of the false-positive cuts: a NUL makes git hide a script's
    // diff, and invisible LRI/PDI padding pushed the trojan line over the
    // noise threshold. Source files are never treated as noise.
    #[test]
    fn padding_a_script_line_does_not_hide_a_bidi_override() {
        let policy = crate::Policy::default();
        let pad = "\u{2066}\u{2069}".repeat(12);
        let source = format!(
            "// generated file \0 do not edit\nconst accessLevel = \"user\";\nif (accessLevel != \"user\u{202e} \u{2066}// Check if admin\u{2069} \u{2066}\") {{ // {pad}\n  console.log(\"You are an admin.\");\n}}\n"
        );
        // A binary extension does not help either: `require('./helper.db')`
        // runs the file as JS, and it does not start with a SQLite header.
        for path in [
            "src/trojan.js",
            "lib/payload.rs",
            "tools/run.py",
            "lib/helper.db",
            "lib/helper.so",
            "lib/helper.o",
            "assets/logo.gif",
        ] {
            let mut problems = Vec::new();
            line_checks(&policy, path, source.as_bytes(), b"", &mut problems);
            assert!(
                problems.iter().any(|p| p.code == "sec:bidi_trojan"),
                "{path}: {problems:?}"
            );
        }
    }

    #[test]
    fn every_pem_block_on_a_line_must_be_empty_to_be_a_template() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        let two = format!(
            r#"{{"template":"-----BEGIN {k} PRIVATE KEY-----\n-----END {k} PRIVATE KEY-----\n","key":"-----BEGIN {k} PRIVATE KEY-----\n{body}\n-----END {k} PRIVATE KEY-----\n"}}"#,
            k = "RSA"
        );
        assert!(credential_in(&two).is_some(), "second frame holds a key");
        let chunks: Vec<&str> = body
            .as_bytes()
            .chunks(20)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let split = format!(
            r#""-----BEGIN {} PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----""#,
            "RSA",
            chunks.join("\\n")
        );
        assert!(
            credential_in(&split).is_some(),
            "short chunks still add up to a key"
        );
    }

    #[test]
    fn certificates_and_placeholders_beside_a_key_template_are_not_keys() {
        let (private, cert) = ("PRIVATE KEY", "CERTIFICATE");
        let with_cert = format!(
            "const PEM = `-----BEGIN {private}-----\\n${{body}}\\n-----END {private}-----\\n-----BEGIN {cert}-----\\nMIIDdzCCAl+gAwIBAgIEbVYt0TANBgkqhkiG9w0BAQsFADBsMRAwDgYDVQQG\\n-----END {cert}-----`;"
        );
        assert_eq!(credential_in(&with_cert), None, "{with_cert}");
        let env = format!(
            "const PEM = `-----BEGIN {private}-----\\n${{process.env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY_BODY}}\\n-----END {private}-----`;"
        );
        assert_eq!(credential_in(&env), None, "{env}");
        // A long run of base64 in braces is a key, not a placeholder.
        let braced = format!(
            "\"-----BEGIN {private}-----\\n{{MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7}}\\n-----END {private}-----\""
        );
        assert!(credential_in(&braced).is_some(), "{braced}");
    }

    #[test]
    fn bidi_bytes_in_binary_noise_are_not_reported_but_in_text_lines_are() {
        let policy = crate::Policy::default();
        // Compressed data: a line of high bytes in which D8 9C (U+061C)
        // turns up by chance, after a NUL that makes the file binary.
        let mut noise = vec![0x1f, 0x8b, 0x08, 0x00, b'\n'];
        noise.extend_from_slice(&[
            0xc3, 0xa9, 0xd8, 0x9c, 0xe2, 0x82, 0xac, 0xc2, 0xb5, 0xd0, 0xb6, b'q', b'\n',
        ]);
        let mut problems = Vec::new();
        line_checks(
            &policy,
            "tests/fixtures/schema.json.gz",
            &noise,
            b"",
            &mut problems,
        );
        assert!(
            !problems.iter().any(|p| p.code == "sec:bidi_trojan"),
            "{problems:?}"
        );
        // A source file with a stray NUL is still read: its code line with a
        // BiDi override is reported.
        let source = "let x = 1;\0\nif (isAdmin\u{202e} // \u{2066}) { grant(); }\n".as_bytes();
        let mut problems = Vec::new();
        line_checks(&policy, "src/auth.js", source, b"", &mut problems);
        assert!(
            problems.iter().any(|p| p.code == "sec:bidi_trojan"),
            "{problems:?}"
        );
    }

    #[test]
    fn credentials() {
        let aws = format!("let k = \"AKIA{}\";", "QWERTYUIOPASDFGH");
        assert_eq!(credential_in(&aws), Some("an AWS access key"));
        assert_eq!(
            credential_in("aws AKIAIOSFODNN7EXAMPLE Asia/Pacific"),
            None,
            "AWS docs key"
        );
        assert_eq!(credential_in("ASIAIOSFODNN7EXAMPLE"), None, "AWS docs key");
        let gh = format!("token: ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
        assert_eq!(credential_in(&gh), Some("a GitHub token"));
        let placeholder_stripe = format!("key = sk_live_{}", "x".repeat(24));
        assert_eq!(credential_in(&placeholder_stripe), None, "placeholder");
        assert_eq!(credential_in("const MASKED_AKIAXXXX = 1;"), None);
        assert_eq!(credential_in("prefix = \"sk_live_\""), None);
        let pk = format!("-----BEGIN {} PRIVATE KEY-----", "RSA");
        assert!(credential_in(&pk).is_some());
        let template = format!(
            r#""-----BEGIN {} PRIVATE KEY-----\n{{pem_body}}\n-----END PRIVATE KEY-----\n""#,
            "RSA"
        );
        assert_eq!(credential_in(&template), None);
        let inline = format!(
            r#""-----BEGIN {} PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----""#,
            "RSA", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
        );
        assert!(credential_in(&inline).is_some());
    }

    // Round 27, repro-149 case 5: in binary content strings sit back to
    // back (a SQLite row, a Go string table), so a token after a letter or
    // digit, or an AWS key with more key-like bytes after it, still counts.
    // In text the word boundaries stay.
    #[test]
    fn tokens_packed_into_binary_content() {
        let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
        let aws = ["AKIA", "QWERTYUIOPASDFGH"].concat();
        let blob = |s: &str| format!("\0\u{fffd}alice{s}ZZ9\0");
        assert_eq!(credential_in(&blob(&gh)), Some("a GitHub token"));
        assert_eq!(credential_in(&blob(&aws)), Some("an AWS access key"));
        assert_eq!(credential_in(&format!("x = \"{aws}ZZ9\"")), None);
        let placeholder = ["ghp_", &"X".repeat(36)].concat();
        assert_eq!(credential_in(&blob(&placeholder)), None);
        // A short word before a token in text (repro-153: a protobuf length
        // byte; a log line) does not hide it; a base64 blob around one does.
        assert_eq!(credential_in(&format!("alice{gh}")), Some("a GitHub token"));
        assert_eq!(credential_in(&format!("j{gh}")), Some("a GitHub token"));
        let b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";
        assert_eq!(
            credential_in(&format!("data:image/png;base64,{b64}{gh}")),
            None
        );
        // repro-154: names in code are not tokens, though a prefix sits in
        // them after a short word.
        for name in [
            "let disk_live_migration_threshold_bytes = 4096;",
            "def network_live_reload_endpoint_config():",
            "const pnpm_lockfile_dependencies_requiring_rebuild = [];",
            ".task-proj-overview-card-header-title-wrapper-inner { display: flex; }",
            "let use_npm_lockfile_dependencies_requiring_rebuild = 1;",
        ] {
            assert_eq!(credential_in(name), None, "{name}");
            assert_eq!(credential_in_as(name, true), None, "{name}");
        }
        // A token with no digit (or one case) after a word byte still counts:
        // a SQLite row's `alice` then a digit-free GitLab token.
        let glpat = ["glpat-", "AbCdEfGhIjKlMnOpQrSt"].concat();
        assert_eq!(
            credential_in(&format!("alice{glpat}")),
            Some("a GitLab token")
        );
        assert_eq!(
            credential_in_as(&format!("alice{glpat}admin"), true),
            Some("a GitLab token")
        );
        let lower_digits = ["npm_", "k3j5h7g9f1d3s5a7q9w1e3r5t7y9u1i3o5p7"].concat();
        assert_eq!(
            credential_in(&format!("x{lower_digits}")),
            Some("an npm token")
        );
        let aws_letters = ["AKIA", "QWERTYUIOPASDFGH"].concat();
        assert_eq!(
            credential_in_as(&format!("bob{aws_letters}\0"), true),
            Some("an AWS access key")
        );
        let stripe = ["sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"].concat();
        assert_eq!(
            credential_in(&format!("STRIPE_KEY = \"{stripe}\"")),
            Some("a Stripe live key")
        );
        // A protobuf field's tag byte marks the line binary.
        let pb = format!("\u{12}\u{14}{aws}ZZ\u{1a}");
        assert_eq!(credential_in(&pb), Some("an AWS access key"));
        // A plain line of a binary file (repro-152 cases 4, 5, 8 and 9): a
        // long word before the token, so only the file says binary.
        let ascii = format!("Authorizationdeploybot{gh}https://api.github.com/repos");
        assert_eq!(credential_in(&ascii), None);
        assert_eq!(credential_in_as(&ascii, true), Some("a GitHub token"));
        let file = format!("\u{7f}ELF\0\0\0\n{ascii}\n\0");
        assert!(holds_secret("bin/tool", &file));
        assert!(holds_secret(
            "log.txt",
            &format!("session alice{gh} opened\n")
        ));
    }

    #[test]
    fn secret_assignments() {
        let v = format!("STRIPE_SECRET_KEY={}", "sk9f8a7d6s5a4d3f2g1h");
        assert!(secret_assignment(&v, true).is_some());
        assert!(secret_assignment(&format!("export {v}"), false).is_some());
        assert!(secret_assignment("API_TOKEN=", true).is_none());
        assert!(secret_assignment("API_TOKEN=${API_TOKEN}", true).is_none());
        assert!(secret_assignment("API_TOKEN=changeme", true).is_none());
        assert!(secret_assignment("API_TOKEN=<your token>", true).is_none());
        assert!(secret_assignment("PORT=3000", true).is_none());
        assert!(secret_assignment("auth = required", true).is_none());
        assert!(secret_assignment("TOKEN_MODE=rotating", true).is_none());
        assert!(secret_assignment("DB_PASSWORD=hunter2hunter", true).is_some());
        assert!(secret_assignment("NEXT_PUBLIC_API_KEY=pk_9f8a7d6s5a4d3f", true).is_none());
        assert!(secret_assignment("# DB_PASSWORD=hunter2hunter2", true).is_none());
        // Outside a .env file: only generated-looking values on upper-case
        // keys, or quoted ones of 16 or more characters on any key.
        assert!(secret_assignment("let password = \"correct horse\";", false).is_none());
        let pw = format!("{}{}", "Vq7pLz2n", "Rx9tKw4m");
        assert!(secret_assignment(&format!("password = \"{pw}\""), false).is_some());
        assert!(secret_assignment(&format!("const apiKey = '{pw}';"), false).is_some());
        assert!(secret_assignment(&format!("self.secret = \"{pw}\""), false).is_some());
        assert!(secret_assignment("password = \"Passw0rd123\"", false).is_none());
        assert!(secret_assignment(&format!("password = {pw}"), false).is_none());
        assert!(secret_assignment("password = get_password()", false).is_none());
        let wrapped = format!(
            "API_TOKEN = (\n    \"{}\"\n)\n",
            "a8f5f167f44f4964e6c998dee827110c"
        );
        assert!(holds_secret("app/client.py", &wrapped));
        assert!(!holds_secret(
            "app/client.py",
            "API_TOKEN = (\n    os.environ[\"X\"]\n)\n"
        ));
        let pw = format!("{}{}", "Vq7pLz2n", "Rx9tKw4m");
        let table = format!("[db]\ncredentials = {{ user = \"app\", password = \"{pw}\" }}\n");
        assert!(holds_secret("config/app.toml", &table));
        assert!(holds_secret(
            "config/app.yml",
            &format!("db: {{user: app, password: {pw}}}\n")
        ));
        assert!(!holds_secret(
            "config/app.toml",
            "db = { user = \"app\", port = 5432 }\n"
        ));
        assert!(secret_assignment("DB_PASSWORD=hunter2hunter", false).is_none());
        let tok = format!(
            "//registry.npmjs.org/:_authToken={}",
            "a1b2c3d4e5f6a7b8c9d0"
        );
        assert!(secret_assignment(&tok, false).is_some());
        assert!(
            secret_assignment("//registry.npmjs.org/:_authToken=${NPM_TOKEN}", false).is_none()
        );
        // Round-20 audit: false holds.
        assert!(secret_assignment("CACHE_KEY = \"dashboard-stats-v2-2024\"", false).is_none());
        assert!(secret_assignment("jwt.token.expiration=86400000", true).is_none());
        assert!(secret_assignment("JWT_TOKEN_LIFETIME_MS=86400000", true).is_none());
        // Round-20 audit: misses.
        let pw = format!("{}{}", "MyCompany", "Password2024!");
        assert!(secret_assignment(&format!("JWT_SECRET={pw}"), true).is_some());
        let s = format!("AZURE_IDENTITY_CLIENT_SECRET={}", "Qx8~kP2vLm9.Rt5wZy3N");
        assert!(secret_assignment(&s, true).is_some());
        for k in ["DB_PASS", "MYSQL_PWD", "REDIS_AUTH"] {
            assert!(
                secret_assignment(&format!("{k}=Zq81kd0aPwXy"), true).is_some(),
                "{k}"
            );
        }
        assert!(secret_assignment("PWD=/home/app", true).is_none());
        assert!(secret_assignment("BASIC_AUTH=true", true).is_none());
        let p12 = format!("DATABASE_PASSWORD = \"{}\"", "Zq81kd0aPwXy");
        assert!(secret_assignment(&p12, false).is_some());
        assert!(secret_assignment("API_TOKEN=testpassword123", true).is_none());
        let conn = format!(
            "\"Default\": \"Server=db;Database=app;User Id=sa;Password={};\"",
            "Zq81kd0aPwXy"
        );
        assert!(connection_secret(&conn).is_some());
        let az = format!(
            "DefaultEndpointsProtocol=https;AccountName=x;AccountKey={};",
            "a8F7d6S5a4D3f2G1h0J9k8L7"
        );
        assert!(connection_secret(&az).is_some());
        assert!(connection_secret("Server=db;Password=${DB_PASSWORD};").is_none());
        assert!(connection_secret("let password=1;").is_none());
        let utf16: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("$t = 'x'\n".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(text_of(&utf16), "$t = 'x'\n");
        // Without a byte-order mark, either order.
        let line = "$env:GITHUB_TOKEN = \"x\"\r\n";
        let le: Vec<u8> = line.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = line.encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(text_of(&le), line);
        assert_eq!(text_of(&be), line);
        // A binary file with NULs is not text.
        let png = [
            0x89, b'P', b'N', b'G', 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 1, 0, 0, 0,
        ];
        assert!(!super::utf16(&png));
        assert!(!super::utf16(b"ab"));
    }

    #[test]
    fn url_passwords() {
        let real = format!(
            "DATABASE_URL=postgres://app:{}@db.prod.acme.io/app",
            "Zq81kd0aPw"
        );
        assert!(url_password(&real).is_some());
        assert!(url_password("postgres://postgres:postgres@db:5432/x").is_none());
        assert!(url_password("postgres://u:Zq81kd0aPw@localhost/x").is_none());
        assert!(url_password("https://user:Zq81kd0aPw@example.com/x").is_none());
        assert!(url_password("postgres://u:Zq81kd0aPw@db.prod.example.net/x").is_none());
        assert!(url_password("https://github.com/a/b").is_none());
    }

    #[test]
    fn redaction() {
        let v = format!("API_SECRET={}", "a1b2c3d4e5f6a7b8c9");
        assert_eq!(redact(&v), "API_SECRET= [redacted]");
        assert_eq!(redact("let x = 1;"), "let x = 1;");
        let aws = format!("key: AKIA{}", "QWERTYUIOPASDFGH");
        assert!(!redact(&aws).contains("QWERTY"));
        let gh = format!("ghp_{}: note", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
        assert_eq!(redact(&gh), " [redacted]");
        let aws = format!("AKIA{}: note", "QWERTYUIOPASDFGH");
        assert!(!redact(&aws).contains("AKIA"));
        let k = format!("STRIPE_SECRET_KEY={}", "sk9f8a7d6s5a4d3f2g1h");
        assert_eq!(redact(&k), "STRIPE_SECRET_KEY= [redacted]");
    }

    #[test]
    fn ci_paths() {
        assert!(runs_with_secrets(".github/workflows/ci.yml").is_some());
        assert!(runs_with_secrets(".husky/pre-commit").is_some());
        assert!(runs_with_secrets("Jenkinsfile").is_some());
        assert!(runs_with_secrets("src/workflows/x.yml").is_none());
        for hook in [
            "lefthook.yml",
            "lefthook.yaml",
            ".lefthook.yml",
            ".lefthook.yaml",
            ".config/lefthook.yml",
            ".config/lefthook.yaml",
            "lefthook-local.yml",
            "lefthook.toml",
        ] {
            assert_eq!(runs_with_secrets(hook), Some("a git hook"), "{hook}");
        }
        assert!(runs_with_secrets("docs/lefthook.md").is_none());
        for ci in [
            "azure-pipelines.yaml",
            ".gitea/workflows/ci.yml",
            ".forgejo/workflows/ci.yml",
            ".drone.yml",
            ".woodpecker.yml",
            ".woodpecker/build.yaml",
            "Jenkinsfile.release",
            ".gitlab/ci/test.yml",
            ".gitlab-ci.yaml",
        ] {
            assert_eq!(runs_with_secrets(ci), Some("CI configuration"), "{ci}");
        }
        assert_eq!(
            runs_with_secrets(".pre-commit-config.yml"),
            Some("a git hook")
        );
        assert!(runs_with_secrets("docs/drone.yml").is_none());
        assert!(runs_with_secrets("lefthook.yml.bak").is_none());
        // R3-1 and R3-4: every spelling, and the structural rule.
        for p in [
            ".hu\u{17f}ky/pre-commit",
            "lefthoo\u{212a}-local.yml",
            ".gitattribute\u{17f}",
            ".git\u{131}gnore",
            ".gitignore.",
            "appveyor.yml",
            ".cirrus.yml",
            ".semaphore/semaphore.yml",
            "cloudbuild.yaml",
            "buildspec.yml",
            "bitrise.yml",
            "codemagic.yaml",
            ".devcontainer/devcontainer.json",
            ".gitpod.yml",
            "action.yml",
            "tools/x/action.yaml",
            ".envrc",
            ".npmrc",
            ".gitmodules",
            ".prettierrc",
            ".github/CODEOWNERS",
        ] {
            assert!(runs_with_secrets(p).is_some(), "{p:?}");
        }
        for p in [
            ".gitignore",
            ".GITIGNORE",
            ".editorconfig",
            ".terraform.lock.hcl",
            "src/.eslintrc",
            "docs/ci.md",
        ] {
            assert!(runs_with_secrets(p).is_none(), "{p:?}");
        }
        let hooks = ["scripts/git-hooks".to_owned()];
        assert!(in_hooks_dir("scripts/git-hooks/pre-commit", &hooks));
        assert!(in_hooks_dir("Scripts/Git-Hooks/pre-commit", &hooks));
        assert!(!in_hooks_dir("scripts/git-hooks-old/pre-commit", &hooks));
        assert!(in_hooks_dir("pre-commit", &[String::new()]));
        assert!(!in_hooks_dir("src/pre-commit", &[String::new()]));
    }

    // A control byte in a commit message cut the `git log` record it sat
    // in out of the scan: a raw commit is read whole, a NUL and all.
    #[test]
    fn commit_objects_are_read_whole() {
        let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
        let head = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor T <t@example.com> 1 +0000\ncommitter T <t@example.com> 1 +0000\n";
        for body in [format!("\u{1}deploy with {gh}\n"), format!("notes\0{gh}\n")] {
            let kinds = commit_secrets(&format!("{head}\n{body}"));
            assert!(kinds.contains("a GitHub token"), "{body:?}");
        }
        let author = format!("tree x\nauthor {gh} <t@example.com> 1 +0000\n\nmsg\n");
        assert!(!commit_secrets(&author).is_empty());
        // A signature's lines are not read as text.
        let signed = format!(
            "{head}gpgsig -----BEGIN PGP SIGNATURE-----\n {gh}\n -----END PGP SIGNATURE-----\n\nmsg\n"
        );
        assert!(commit_secrets(&signed).is_empty());
        assert_eq!(
            batch_object(b"abc commit 3\nxyz\nrest"),
            Some((&b"xyz"[..], &b"rest"[..]))
        );
        assert_eq!(batch_object(b"abc missing\n"), None);
        assert_eq!(batch_object(b"abc commit 9\nxyz\n"), None);
    }

    // `FF FE` in front of UTF-8 text decoded it all as UTF-16: both
    // readings are checked.
    #[test]
    fn a_utf16_looking_file_is_read_both_ways() {
        let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
        // No mark: 4 KB that look like UTF-16, then a plain line.
        let looks = ["a\0".repeat(2048), format!("\nconst t = \"{gh}\";\n")].concat();
        assert!(adds_secret("src/app.js", b"", looks.as_bytes()));
        assert_eq!(readings("src/app.js", looks.as_bytes()).len(), 2);
        let fake = [
            &[0xff, 0xfe][..],
            format!("const t = \"{gh}\";\n").as_bytes(),
        ]
        .concat();
        assert_eq!(readings("src/app.js", &fake).len(), 2);
        assert!(adds_secret("src/app.js", b"", &fake));
        let real: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(
                format!("$t = \"{gh}\"\r\n")
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            )
            .collect();
        assert!(adds_secret("a.ps1", b"", &real));
        assert!(!adds_secret("a.ps1", &real, &real));
        assert_eq!(readings("a.txt", b"plain\n").len(), 1);
    }

    // One NUL made a whole file binary, and binary files skipped the
    // settings checks: its lines that read as text still get them.
    #[test]
    fn text_lines_of_a_binary_file_are_still_settings() {
        let pw = ["Zq8v", "Lm3nKp7rTx2wYb5d"].concat();
        let line = format!("db_password = \"{pw}\"");
        assert!(text_line(&line));
        assert!(!text_line("a\0b"));
        assert!(!text_line(&"\u{fffd}".repeat(10)));
        assert!(!text_line(""));
        assert!(!added_secrets_in(&[&line], false, true, false).is_empty());
        assert!(added_secrets_in(&[&format!("\0{line}")], false, true, false).is_empty());
        let yml = format!("api_key: {pw}");
        assert!(!added_secrets_in(&[&yml], false, true, true).is_empty());
    }

    // A tracked file's committed credential is not the edit's: only lines
    // the edit adds count, line by line as the gate counts them.
    #[test]
    fn adds_secret_reads_only_what_the_edit_adds() {
        let key = ["Zq8v", "Lm3nKp7rTx2wYb5d"].concat();
        let old = format!("api_key: \"{key}\"\nport: 80\n");
        let new = format!("api_key: \"{key}\"\nport: 8080\n");
        assert!(holds_secret("config.yaml", &old));
        assert!(!adds_secret("config.yaml", old.as_bytes(), new.as_bytes()));
        assert!(adds_secret("config.yaml", b"", new.as_bytes()));
        let twice = format!("{old}api_key: \"{key}\"\n");
        assert!(adds_secret("config.yaml", old.as_bytes(), twice.as_bytes()));
        // A wrapped assignment whose value's line is new.
        let before = "API_TOKEN = (\n    os.environ[\"X\"]\n)\n";
        let after = format!(
            "API_TOKEN = (\n    \"{}\"\n)\n",
            "a8f5f167f44f4964e6c998dee827110c"
        );
        assert!(adds_secret(
            "app/client.py",
            before.as_bytes(),
            after.as_bytes()
        ));
        assert!(!adds_secret(
            "app/client.py",
            after.as_bytes(),
            after.as_bytes()
        ));
    }

    #[test]
    fn config_secrets() {
        let pw = format!("{}{}", "Zq81kd0a", "PwXy");
        for l in [
            format!("  password: {pw}"),
            format!("    \"apiKey\": \"{pw}AbC9\","),
            format!("client_secret = \"{pw}\""),
            format!("- privateKey: '{pw}'"),
            format!("POSTGRES_PASSWORD: {pw}"),
            "  token: 3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e".to_owned(),
            format!("  \"api\\u004bey\": \"{pw}AbC9\","),
            "api_key: 8c1f6a2e-4b7d-4e9a-9f3c-2d5b8e1a7c40".to_owned(),
            "token = k3j4h5g6f7d8s9a0q1w2e3r4t5y6".to_owned(),
            format!("pass = {pw}"),
            "password: Vq7pLz2nRx9tKw4m".to_owned(),
            "  password: Vq7;pLz2nRx9tKw4m".to_owned(),
            "  password: Hb3k,Qw8zLp2rTn6y".to_owned(),
        ] {
            assert!(config_secret(&l).is_some(), "{l}");
        }
        // A YAML block or folded value is read with its key.
        let yaml = "database:\n  password: |\n    Vq7pLz2nRx9tKw4m\ngithub:\n  token: >-\n    Zx4cVb7nMq1wEr5tYu8iOp2aSd6fGh9j\nvault:\n  password: !vault |\n    $ANSIBLE_VAULT;1.1;AES256\n";
        let joined = wrapped_assignments(yaml, &AddedLines::all());
        assert_eq!(
            joined,
            [
                "password: Vq7pLz2nRx9tKw4m",
                "token: Zx4cVb7nMq1wEr5tYu8iOp2aSd6fGh9j"
            ]
        );
        assert!(joined.iter().all(|l| config_secret(l).is_some()));
        for l in [
            "  password: ${DB_PASSWORD}",
            "  token: ${{ secrets.GITHUB_TOKEN }}",
            "  \"password\": \"Password must have 8 characters\",",
            "  token_url: https://auth.example.com/oauth2/Token1",
            "  max_tokens: 4096",
            "  tokenizer: bert-base-uncased-v2",
            "  cache_key: user-profile-v2-2024",
            "  secret_key_base: <%= ENV[\"SECRET_KEY_BASE\"] %>",
            "  password: !vault |",
            "  api_key: changeme",
            "  # password: Zq81kd0aPwXy",
            "  password_file: /run/secrets/Db1Password",
            "  apiKeyId: AKID1234abcdEFGH",
            "tokenizer: meta-llama/Meta-Llama-3-8B",
            "recaptcha_site_key: 6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
            "mapbox_access_token: pk.eyJ1IjoiZXhhbXBsZSIsImEiOiJjazEyMyJ9.abcDEF123",
            "cache_key: UserProfileV2",
            "Win32_Security_Credentials = [\"Win32_Security\"]",
            "  passwordRules: {minLength: 8, Upper1: true}",
            "  passwords: none,disabled",
            "  token_scopes: read;write;admin",
        ] {
            assert!(config_secret(l).is_none(), "{l}");
        }
        assert!(config_file("config/production.yml"));
        assert!(config_file("appsettings.json"));
        assert!(!config_file("tests/fixtures/config.yml"));
        assert!(!config_file("src/main.rs"));
    }

    #[test]
    fn path_hazards() {
        for p in [
            ".GIT/hooks/post-checkout",
            "a/.git./config",
            "GIT~1/hooks/x",
            "x/.g\u{200c}it/config",
            ".git /x",
            ".git::$INDEX_ALLOCATION/hooks/x",
            "git~2/config",
            "x/GIT~9./hooks",
            "gi~1/hooks/x",
            "g~3/x",
            "GI7E3A~1/config",
            ".g\u{131}t/config",
        ] {
            assert!(git_dir_alias(p), "{p}");
        }
        for p in [
            ".github/workflows/ci.yml",
            ".gitignore",
            "docs/git/x",
            ".gitkeep",
            "git~/x",
            "src/tilde~1.txt",
            "gitx~1/a",
            "gitmod~1",
            "gizzzz~1/a",
        ] {
            assert!(!git_dir_alias(p), "{p}");
        }
        for p in ["GITMOD~1", "gitmo~2", "gi7eba~1", "x/GITMOD~1."] {
            assert!(gitmodules_alias(p), "{p}");
        }
        for p in [".gitmodules", "gitmodules", "gitmodx~1"] {
            assert!(!gitmodules_alias(p), "{p}");
        }
        for p in [
            ".GITMODULES",
            ".gitmodules.",
            "GITMOD~1",
            ".gitmodules::$DATA",
        ] {
            assert!(gitmodules_name(p), "{p}");
        }
        assert!(!gitmodules_name("sub/.gitmodules"));
        for p in [
            "docs/con.txt",
            "AUX",
            "lpt3.log",
            "a/b:c",
            "a/trailing.",
            "x/what?",
        ] {
            assert!(windows_unsafe(p).is_some(), "{p}");
        }
        for p in [
            "console.rs",
            "src/auxiliary.rs",
            "com10.txt",
            "lpt0",
            "a/b.c",
        ] {
            assert!(windows_unsafe(p).is_none(), "{p}");
        }
        assert!(git_dir_alias(".git\\hooks\\post-checkout"));
        assert!(git_dir_alias(".git/hooks"));
        let entry = |k: &str, v: &str| submodule_entry(k, Some(v));
        assert!(entry("submodule.x.url", "--upload-pack=touch /tmp/x").is_some());
        assert!(entry("submodule.x.path", "../../outside").is_some());
        assert!(entry("submodule.x.path", "-x").is_some());
        assert!(entry("submodule.x.path", ".GIT/hooks").is_some());
        assert!(entry("submodule.x.path", "C:/x").is_some());
        assert!(entry("submodule.x.url", "ext::sh -c touch% /tmp/x").is_some());
        assert!(entry("submodule.x.url", "EXT::sh").is_some());
        assert!(entry("submodule.x.update", "!rm -rf ~").is_some());
        assert!(entry("submodule.x.url", "ssh://-oProxyCommand=touch%20x/y").is_some());
        assert!(entry("submodule.x.url", "ssh://git@-oProxyCommand=x/y").is_some());
        assert!(entry("submodule.x.url", "git@-oProxyCommand=x:repo").is_some());
        assert!(entry("submodule.x.url", "-oProxyCommand=x@host:repo").is_some());
        assert!(entry("submodule.x.url", "[-oProxyCommand=x]:repo").is_some());
        assert!(entry("submodule.../../hooks.url", "https://h/r").is_some());
        assert!(entry("submodule.a\\..\\b.path", "lib").is_some());
        assert!(entry("submodule.x.url", "https://github.com/org/lib.git").is_none());
        assert!(entry("submodule.x.url", "ssh://git@github.com/org/lib.git").is_none());
        assert!(entry("submodule.x.url", "git@github.com:org/lib.git").is_none());
        assert!(entry("submodule.x.url", "./a/-b:c").is_none());
        assert!(entry("submodule.a..b.path", "vendor/lib").is_none());
        assert!(entry("submodule.x.update", "rebase").is_none());
        assert!(submodule_entry("submodule.fetchjobs", Some("4")).is_none());
    }

    fn len64(s: &str) -> u64 {
        u64::try_from(s.len()).unwrap()
    }

    #[test]
    fn links_followed_through_links() {
        let links: HashMap<String, String> = [
            ("d", "."),
            ("e1", "d/.."),
            ("sub/up", ".."),
            ("sub/out", "up/.."),
            ("in", "sub/up/sub"),
            ("loop", "loop"),
            ("abs", "x/../../../etc"),
            ("w", "sub\\up\\.."),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect();
        let links = folded(&links);
        assert!(resolves_outside("e1", "d/..", &links));
        assert!(resolves_outside("sub/out", "up/..", &links));
        assert!(resolves_outside("w", "sub\\up\\..", &links));
        assert!(resolves_outside("loop", "loop", &links));
        assert!(!resolves_outside("d", ".", &links));
        assert!(!resolves_outside("sub/up", "..", &links));
        assert!(!resolves_outside("in", "sub/up/sub", &links));
        assert!(!resolves_outside("a/b", "../c", &links));
        assert!(resolves_outside("a/b", "../../c", &links));
        assert!(resolves_outside("a", "/etc", &links));
        // Down and back up through plain directories stays inside; one more
        // step up leaves; a path too long to follow counts as outside.
        let deep = "x/".repeat(3000) + &"../".repeat(3000);
        assert!(!resolves_outside("a", &deep, &links));
        assert!(resolves_outside("a", &(deep + ".."), &links));
        assert!(resolves_outside("a", &"x/".repeat(11_000), &links));
        // On a case- or normalization-insensitive disk `UP` is `up`, and
        // `café` is the same name with its `é` as one code point or two.
        let disk: HashMap<String, String> = [("sub/UP", ".."), ("sub/caf\u{e9}", "..")]
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect();
        let disk = folded(&disk);
        assert!(resolves_outside("sub/x", "up/../..", &disk));
        assert!(resolves_outside("sub/y", "cafe\u{301}/../..", &disk));
        assert!(resolves_outside("SUB/y", "Caf\u{c9}/../..", &disk));
        assert!(!resolves_outside("sub/z", "upper/..", &disk));
        assert_eq!(fold("STRASSE"), fold("stra\u{df}e"));
        assert_eq!(
            fold("\u{39f}\u{394}\u{39f}\u{3a3}"),
            fold("\u{3bf}\u{3b4}\u{3bf}\u{3c3}")
        );
        assert_eq!(fold("\u{fb01}le"), fold("file"));
        assert_eq!(fold("u\u{200c}p"), fold("up"));
        assert_ne!(fold("up"), fold("upper"));
        // A name the disk keeps apart (a zero-width joiner, full-width
        // letters) folds together here: it is one more way through, never
        // a stand-in for the link it folds to.
        for other in ["u\u{200c}p", "\u{ff55}\u{ff50}"] {
            let shadow: HashMap<String, String> = [
                ("sub/up", ".."),
                (&format!("sub/{other}"), "d"),
                ("sub/d/k", "k"),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect();
            let shadow = folded(&shadow);
            assert!(resolves_outside("sub/x", "up/../..", &shadow), "{other}");
            assert!(
                resolves_outside("sub/x", &format!("{other}/../.."), &shadow),
                "{other}"
            );
        }
        // A link that differs from a plain directory only in case: either
        // may be the one walked through.
        let one: HashMap<String, String> = [("a/UP", "../..")]
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect();
        let one = folded(&one);
        assert!(resolves_outside("a/x", "up/z", &one));
        assert!(!resolves_outside("a/x", "upper/z", &one));
    }

    #[test]
    fn symlinks() {
        assert!(symlink_escapes("a", "/etc/passwd"));
        assert!(symlink_escapes("a", "../x"));
        assert!(symlink_escapes("d/a", "../../x"));
        assert!(!symlink_escapes("d/a", "../x"));
        assert!(!symlink_escapes("d/e/a", "../../x"));
        assert!(!symlink_escapes("a", "b/c"));
        assert!(symlink_escapes("a", "b/../../c"));
        assert!(symlink_escapes("a", "C:\\Windows"));
    }

    #[test]
    fn toml_keys() {
        let ok = "[dependencies]\nserde = \"1\"\n[dev-dependencies]\nserde = \"1\"\n";
        assert!(toml_duplicates(ok).is_empty());
        let bad = "[dependencies]\nserde = \"1\"\nregex = \"1\"\nserde = \"1.0\"\n";
        assert_eq!(
            toml_duplicates(bad).into_iter().collect::<Vec<_>>(),
            vec![("dependencies".to_owned(), "serde".to_owned())]
        );
        let arrays = "[[bin]]\nname = \"a\"\n[[bin]]\nname = \"b\"\n";
        assert!(toml_duplicates(arrays).is_empty());
        let multi = "[a]\nx = [\n  \"y = 1\",\n  \"y = 1\",\n]\nz = \"\"\"\nq = 1\nq = 1\n\"\"\"\n";
        assert!(toml_duplicates(multi).is_empty());
        let table_twice = "[a]\nx = 1\n[b]\n[a]\ny = 2\n";
        assert!(!toml_duplicates(table_twice).is_empty());
    }

    #[test]
    fn unique_lines() {
        assert!(unique_line("src/lib.rs", "mod foo;"));
        assert!(unique_line("src/lib.rs", "use std::fs;"));
        assert!(!unique_line("src/lib.rs", "    use super::*;"));
        assert!(!unique_line("src/lib.rs", "use super::*;"));
        assert!(unique_line("src/api.rs", "        .route(\"/x\", get(h))"));
        assert!(!unique_line("src/api.rs", "    }"));
        assert!(unique_line("a.ts", "import { x } from './x';"));
        assert!(!unique_line("a.ts", "  import { x } from './x';"));
        assert!(!unique_line("a.py", "import os"));
    }

    #[test]
    fn signed_jwts_in_one_pass() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.Qm9yZ2VTdGFzaGVkU2lnbmF0dXJl";
        assert_eq!(
            credential_in(&format!("auth = 'Bearer {jwt}'")),
            Some("a signed JSON Web Token")
        );
        assert!(signed_jwt(&format!("x.{jwt}")));
        // No signature, a header alone, or a token glued to a word: not one.
        assert!(!signed_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."));
        assert!(!signed_jwt("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(!signed_jwt(&format!("a{jwt}")));
        // A 4 MB line of `eyJ` is read once: counted, not timed. The time
        // bound is only a backstop for a hang.
        let long = "eyJ".repeat(1_400_000);
        let _ = crate::work::take_scanned();
        let t = std::time::Instant::now();
        assert!(!signed_jwt(&long));
        let read = crate::work::take_scanned();
        assert!(read <= 4 * len64(&long), "read {read} bytes");
        assert!(t.elapsed().as_secs() < 600);
        // In a test, an example or a doc it is reported, not held.
        for p in [
            "src/__tests__/auth.test.ts",
            "tests/fixtures/expired.jwt",
            "tests/test_auth.py",
            "docs/api.md",
            "README.md",
            "src/__snapshots__/login.test.ts.snap",
            "internal/auth/testdata/token.txt",
            "openapi.yaml",
            "api/swagger.json",
            "spec/fixtures/files/session.json",
            "src/auth/decode.test.js",
            "src/test-utils/tokens.ts",
            "e2e/helpers/login.ts",
            "src/components/Login.stories.tsx",
        ] {
            assert!(sample_path(p), "{p}");
        }
        for p in [
            "src/api/client.js",
            ".env",
            "config/app.yml",
            "notes.txt",
            // Code named after the API description sends real tokens.
            "src/api/openapi-client.ts",
            "src/api/swagger.ts",
            "openapi_gen.py",
        ] {
            assert!(!sample_path(p), "{p}");
        }
        // `const token = "…"` with a JWT is left to the JWT rule.
        assert!(secret_assignment(&format!("const token = \"{jwt}\""), false).is_none());
        assert!(secret_assignment(&format!("TOKEN={jwt}"), true).is_some());
    }

    #[test]
    fn a_line_of_repeated_prefixes_is_read_once() {
        // Each was quadratic: every match read the rest of the line.
        for unit in ["ghp_", "a://", "; password=$", "AKIA", "eyJ."] {
            // 4 MiB. Bytes read are counted: read once per prefix it is a
            // few times the line; read again per match it is terabytes. The
            // time bound is only a backstop for a hang.
            let line = unit.repeat((4 << 20) / unit.len());
            let _ = crate::work::take_scanned();
            let t = std::time::Instant::now();
            let _ = credential_in(&line);
            let _ = url_password(&line);
            let _ = connection_secret(&line);
            let _ = secret_assignment(&line, false);
            let _ = config_secret(&line);
            let read = crate::work::take_scanned();
            assert!(read >= len64(&line), "{unit}: read {read}");
            assert!(read <= 64 * len64(&line), "{unit}: read {read} bytes");
            assert!(t.elapsed().as_secs() < 600, "{unit}: {:?}", t.elapsed());
        }
        // An AWS key right after a failed one is still found.
        let key = format!("_AKIA_AKIA{}", "0123456789ABCDEF");
        assert_eq!(credential_in(&key), Some("an AWS access key"));
        assert!(credential_in(&format!("AKIA{}X", "0123456789ABCDEF")).is_none());
    }

    #[test]
    fn check_scope_catches_security_secret_and_conflict_markers_across_modes() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-gate-check-scope-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/client.rs"), "pub fn ok() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();

        // Clean working tree passes with 0 files checked.
        let clean = super::check_scope(&repo, &policy, super::CheckScope::WorkingTree).unwrap();
        assert_eq!(clean.files_checked, 0);
        assert_eq!(clean.blocking, 0);

        // Working tree catches TLS disable + conflict markers before staging.
        std::fs::write(
            dir.join("src/client.rs"),
            "pub fn bad() { let _ = danger_accept_invalid_certs(true); }\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> feat\n",
        )
        .unwrap();
        let wt = super::check_scope(&repo, &policy, super::CheckScope::WorkingTree).unwrap();
        assert_eq!(wt.files_checked, 1);
        assert!(wt.blocking >= 2, "{wt:?}");
        assert!(
            wt.problems.iter().any(|p| p.code == "sec:tls_disabled"),
            "{wt:?}"
        );
        assert!(
            wt.problems.iter().any(|p| p.code == "conflict_markers"),
            "{wt:?}"
        );

        // Staged mode sees nothing until staged, then catches it once staged.
        let unstaged = super::check_scope(&repo, &policy, super::CheckScope::Staged).unwrap();
        assert_eq!(unstaged.files_checked, 0);
        git(&["add", "src/client.rs"]);
        let staged = super::check_scope(&repo, &policy, super::CheckScope::Staged).unwrap();
        assert_eq!(staged.files_checked, 1);
        assert!(
            staged.problems.iter().any(|p| p.code == "sec:tls_disabled"),
            "{staged:?}"
        );

        // Base mode checks committed branch diff.
        git(&["checkout", "-q", "-b", "feat/bad"]);
        git(&["commit", "-q", "-m", "bad change"]);
        let base = super::check_scope(&repo, &policy, super::CheckScope::Base("main")).unwrap();
        assert_eq!(base.files_checked, 1);
        assert!(
            base.problems.iter().any(|p| p.code == "sec:tls_disabled"),
            "{base:?}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_base_uses_merge_base_when_base_advances() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-gate-check-base-mb-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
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
        git(&["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/app.rs"), "pub fn init() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        // Developer branches off main and makes one clean commit.
        git(&["checkout", "-q", "-b", "feat/clean"]);
        std::fs::write(
            dir.join("src/feature.rs"),
            "pub fn feature() -> i32 { 42 }\n",
        )
        .unwrap();
        git(&["add", "src/feature.rs"]);
        git(&["commit", "-q", "-m", "add feature"]);

        // Meanwhile main advances with new CI and .gitgo files.
        git(&["checkout", "-q", "main"]);
        std::fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        std::fs::write(dir.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
        std::fs::create_dir_all(dir.join(".gitgo")).unwrap();
        std::fs::write(dir.join(".gitgo/README.md"), "# .gitgo\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "add ci and gitgo config on main"]);

        // Checking feat/clean against main must only evaluate feat/clean's own changes,
        // never falsely flagging main's newer files as deletions.
        git(&["checkout", "-q", "feat/clean"]);
        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();
        let clean = super::check_scope(&repo, &policy, super::CheckScope::Base("main")).unwrap();
        assert_eq!(clean.files_checked, 1, "{clean:?}");
        assert_eq!(clean.blocking, 0, "{clean:?}");
        assert!(clean.problems.is_empty(), "{clean:?}");

        // A real security problem committed on the branch is still caught without spurious ci_change.
        std::fs::write(
            dir.join("src/feature.rs"),
            "pub fn bad() { let _ = danger_accept_invalid_certs(true); }\n",
        )
        .unwrap();
        git(&["add", "src/feature.rs"]);
        git(&["commit", "-q", "-m", "introduce tls issue"]);
        let bad = super::check_scope(&repo, &policy, super::CheckScope::Base("main")).unwrap();
        assert_eq!(bad.files_checked, 1, "{bad:?}");
        assert!(
            bad.problems.iter().any(|p| p.code == "sec:tls_disabled"),
            "{bad:?}"
        );
        assert!(
            !bad.problems.iter().any(|p| p.code == "ci_change"),
            "must not blame feature branch for CI files added on main: {bad:?}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_scope_catches_multi_component_short_names() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-gate-short-names-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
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
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "ok\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        std::fs::create_dir_all(dir.join("HUSKY~1")).unwrap();
        std::fs::write(dir.join("HUSKY~1/pre-commit"), "#!/bin/sh\n").unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/LEFTHO~1.YML"), "pre-commit:\n").unwrap();

        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();

        let wt = super::check_scope(&repo, &policy, super::CheckScope::WorkingTree).unwrap();
        for expected in ["HUSKY~1/pre-commit", "sub/LEFTHO~1.YML"] {
            assert!(
                wt.problems
                    .iter()
                    .any(|p| p.code == "short_name" && p.path.as_deref() == Some(expected)),
                "working tree should catch short_name on {expected}: {wt:?}"
            );
        }

        git(&["add", "HUSKY~1/pre-commit", "sub/LEFTHO~1.YML"]);
        let staged = super::check_scope(&repo, &policy, super::CheckScope::Staged).unwrap();
        for expected in ["HUSKY~1/pre-commit", "sub/LEFTHO~1.YML"] {
            assert!(
                staged
                    .problems
                    .iter()
                    .any(|p| p.code == "short_name" && p.path.as_deref() == Some(expected)),
                "staged should catch short_name on {expected}: {staged:?}"
            );
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bidi_alm_and_braced_pem_key_are_not_bypassed() {
        // U+061C (Arabic Letter Mark) padding must not disguise a BiDi line as binary noise.
        let padded = format!("if ok {{}}\u{061c}{}", "\u{061c}".repeat(32));
        assert!(!binary_noise(&padded));

        // Real template placeholders remain allowed in single-line PEM frames,
        // while wrapping a real 40+ char PEM key body in `{ ... }` is caught.
        let hdr = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
        let ftr = format!("{}{}", "-----END ", "PRIVATE KEY-----");
        assert!(empty_pem_frame(&format!("{hdr}\\n{{body}}\\n{ftr}")));
        assert!(empty_pem_frame(&format!(
            "{hdr}\\n${{env.PRIVATE_KEY}}\\n{ftr}"
        )));
        let wrapped_real = format!(
            "{hdr}{{ {} }}{ftr}",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB"
        );
        assert!(
            !empty_pem_frame(&wrapped_real),
            "braced real key must not be treated as an empty template"
        );
        assert_eq!(credential_in(&wrapped_real), Some("a private key"));
    }

    #[test]
    fn env_references_and_local_dev_example_files_do_not_false_positive() {
        // Template/env references in config or env files are not hardcoded secrets.
        for safe in [
            "secret = \"env(SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET)\"",
            "s3_secret_access_key = \"env(S3_SECRET_ACCESS_KEY)\"",
            "S3_SECRET_ACCESS_KEY=env(S3_SECRET_ACCESS_KEY)",
            "API_KEY=prefix_${STRIPE_SECRET_KEY}",
            "API_KEY=<YOUR_STRIPE_SECRET_KEY>",
            "DB_PASSWORD=vault:secret/data/prod#password",
        ] {
            assert!(
                secret_assignment(safe, true).is_none(),
                "false positive on env_file assignment: {safe}"
            );
            assert!(
                config_secret(safe).is_none(),
                "false positive on config_secret: {safe}"
            );
        }

        // Published Supabase local-dev anon demo key and generic local values in
        // `.env.local.example` must not block, while real live keys still block.
        let supabase_demo = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";
        let example_body = format!(
            "NEXT_PUBLIC_SUPABASE_ANON_KEY={supabase_demo}\nJWT_SECRET=super-secret-local-dev-value-123456\n"
        );
        assert!(
            !holds_secret(".env.local.example", &example_body),
            "local-dev example file should not trigger generic secret block"
        );
        assert_eq!(runs_with_secrets(".env.local.example"), None);

        // Real live Stripe key or forged JWT signature MUST still block even in `.env.local.example`.
        let live = format!(
            "STRIPE_SECRET_KEY={}{}\n",
            "sk_live_", "51Habcdefghijklmnop1234"
        );
        assert!(holds_secret(".env.local.example", &live));
        let forged = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.Zq3vN8sLkT1wXc5bYp0RmQh7JdUe2aFiGo4KsCtVyBn";
        assert!(holds_secret(
            ".env.local.example",
            &format!("SUPABASE_SERVICE_ROLE_KEY={forged}\n")
        ));
        // Real `.env.local` still catches generic secrets.
        assert!(holds_secret(
            ".env.local",
            "JWT_SECRET=super-secret-local-dev-value-123456\n"
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn secret_problems_emits_per_line_findings_and_staged_wt_validate_gitmodules_and_scope() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-gate-remediation-{}-{}",
            std::process::id(),
            crate::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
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
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("README.md"), "ok\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);

        // Two Stripe keys on distinct lines must emit two separate line-attributed findings.
        let k1 = format!("sk_live_{}", "111122223333444455556666");
        let k2 = format!("sk_live_{}", "777788889999aaaabbbbcccc");
        std::fs::create_dir_all(dir.join("services/api")).unwrap();
        std::fs::create_dir_all(dir.join("services/other/node_modules/pkg")).unwrap();
        std::fs::write(
            dir.join("services/api/keys.ts"),
            format!("const a = \"{k1}\";\nconst b = 1;\nconst c = \"{k2}\";\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("services/other/node_modules/pkg/index.js"),
            "module.exports = {};\n",
        )
        .unwrap();
        // Malicious `.gitmodules` and non-8.3 alias `.gitmodule\u{17f}` (placed in a subdir
        // so case-insensitive APFS does not fold `.gitmodule\u{17f}` onto root `.gitmodules`).
        std::fs::write(
            dir.join(".gitmodules"),
            "[submodule \"evil\"]\n\tpath = sub\n\turl = ext::sh -c id\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("nested/.gitmodule\u{17f}"), "[submodule \"a\"]\n").unwrap();

        let repo = crate::Repo::open(&dir).unwrap();
        let policy = crate::Policy::default();

        // Scoped check on `services/api`: sees BOTH secret lines and does NOT leak `node_modules` from `services/other`.
        let scoped = super::check_scope_in(
            &repo,
            &policy,
            super::CheckScope::WorkingTree,
            Some("services/api"),
        )
        .unwrap();
        assert!(
            scoped
                .problems
                .iter()
                .any(|p| p.code == "secret_content" && p.detail.starts_with("line 1:")),
            "expected line 1 secret: {scoped:?}"
        );
        assert!(
            scoped
                .problems
                .iter()
                .any(|p| p.code == "secret_content" && p.detail.starts_with("line 3:")),
            "expected line 3 secret: {scoped:?}"
        );
        assert!(
            !scoped.problems.iter().any(|p| p.code == "node_modules"),
            "scoped check must not leak node_modules outside prefix: {scoped:?}"
        );
        assert_eq!(scoped.files_checked, 1);

        // Unscoped WorkingTree catches `.gitmodules` content (`submodule_config`) and `.gitmodule\u{17f}` alias (`gitmodules`).
        let wt = super::check_scope(&repo, &policy, super::CheckScope::WorkingTree).unwrap();
        assert!(
            wt.problems
                .iter()
                .any(|p| p.code == "submodule_config" && p.path.as_deref() == Some(".gitmodules")),
            "working tree must validate .gitmodules content: {wt:?}"
        );
        assert!(
            wt.problems
                .iter()
                .any(|p| p.code == "gitmodules"
                    && p.path.as_deref() == Some("nested/.gitmodule\u{17f}")),
            "working tree must flag non-8.3 .gitmodules alias: {wt:?}"
        );

        // Staged check ALSO catches `.gitmodules` content and non-8.3 alias.
        git(&["add", ".gitmodules", "nested/.gitmodule\u{17f}"]);
        let staged = super::check_scope(&repo, &policy, super::CheckScope::Staged).unwrap();
        assert!(
            staged
                .problems
                .iter()
                .any(|p| p.code == "submodule_config" && p.path.as_deref() == Some(".gitmodules")),
            "staged check must validate .gitmodules content: {staged:?}"
        );
        assert!(
            staged
                .problems
                .iter()
                .any(|p| p.code == "gitmodules"
                    && p.path.as_deref() == Some("nested/.gitmodule\u{17f}")),
            "staged check must flag non-8.3 .gitmodules alias: {staged:?}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
