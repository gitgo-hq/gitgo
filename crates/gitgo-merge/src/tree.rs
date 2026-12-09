//! `git merge-tree --write-tree`: the merge of two commits as a tree, with
//! no checkout, no index and no ref touched.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::git::{Opts, Repo, clip};
use crate::{Error, Oid};

/// One side's version of a conflicted path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub mode: String,
    pub oid: Oid,
}

impl Stage {
    pub fn is_submodule(&self) -> bool {
        self.mode == "160000"
    }

    pub fn is_symlink(&self) -> bool {
        self.mode == "120000"
    }
}

/// What kind of conflict a path is in. A path can be in several.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// Both sides changed the same lines.
    Content,
    /// Both sides added a file at this path.
    AddAdd,
    /// One side changed the file, the other deleted it.
    ModifyDelete,
    /// One side renamed the file, the other deleted it.
    RenameDelete,
    /// Both sides renamed the same file to different paths, or two renames
    /// collide.
    Rename,
    /// A file on one side, a directory on the other.
    FileDirectory,
    /// Binary contents differ: there is nothing to merge line by line.
    Binary,
    /// A submodule moved to commits that do not fast-forward.
    Submodule,
    /// The file is executable on one side and not on the other, or a file on
    /// one side is a symlink on the other.
    Mode,
    /// A directory rename moved files in a way git will not guess.
    DirectoryRename,
    /// Both sides changed a file the target's `.gitattributes` marks
    /// `-merge` or `merge=binary` (lockfiles, project files): the project
    /// says a line merge of it is not to be trusted, so pick a side.
    Unmergeable,
    /// Any other `CONFLICT (...)` git reports.
    Other(String),
}

impl ConflictKind {
    fn from_git(kind: &str) -> Option<Self> {
        let k = kind.strip_prefix("CONFLICT (")?.trim_end_matches(')');
        Some(match k {
            "content" | "contents" => Self::Content,
            "add/add" => Self::AddAdd,
            "modify/delete" => Self::ModifyDelete,
            "rename/delete" => Self::RenameDelete,
            "rename/rename"
            | "rename involved in collision"
            | "rename/add"
            | "rename collision" => Self::Rename,
            "file/directory" | "directory/file" => Self::FileDirectory,
            "binary" => Self::Binary,
            "distinct modes" | "distinct types" => Self::Mode,
            "directory rename split" | "implicit dir rename" | "file location" => {
                Self::DirectoryRename
            }
            k if k.starts_with("submodule") => Self::Submodule,
            other => Self::Other(other.to_owned()),
        })
    }

    /// The kind in git's words (`modify/delete`), for people.
    pub fn label(&self) -> String {
        match self {
            Self::Content => "content",
            Self::AddAdd => "add/add",
            Self::ModifyDelete => "modify/delete",
            Self::RenameDelete => "rename/delete",
            Self::Rename => "rename",
            Self::FileDirectory => "file/directory",
            Self::Binary => "binary",
            Self::Submodule => "submodule",
            Self::Mode => "mode",
            Self::DirectoryRename => "directory rename",
            Self::Unmergeable => "unmergeable",
            Self::Other(k) => k,
        }
        .to_owned()
    }

    /// Whether a text editor can resolve this: the file has conflict markers
    /// to edit. Binary, submodule, mode and delete conflicts have none; a
    /// person picks a side.
    pub fn has_markers(&self) -> bool {
        matches!(self, Self::Content | Self::AddAdd)
    }
}

/// A conflicted path with its three stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictFile {
    pub path: String,
    /// The merge base's version (stage 1); absent when both sides added it.
    pub base: Option<Stage>,
    /// The first side's version (stage 2); absent when that side deleted it.
    pub ours: Option<Stage>,
    /// The second side's version (stage 3); absent when that side deleted it.
    pub theirs: Option<Stage>,
    pub kinds: Vec<ConflictKind>,
    /// The `merge` attribute the target's tree gives the path that this
    /// merge did not apply (`union`, a custom driver's name, `binary`,
    /// `unset` for `-merge`): why plain `git merge` may settle a conflict
    /// that gitgo leaves to a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
}

impl ConflictFile {
    /// The kinds as people read them: a symlink both sides changed is a
    /// `symlink` conflict (a pick), not a `content` one.
    pub fn labels(&self) -> Vec<String> {
        let link = [&self.base, &self.ours, &self.theirs]
            .into_iter()
            .flatten()
            .any(|s| s.mode == "120000");
        let mut labels: Vec<String> = self
            .kinds
            .iter()
            .map(|k| match k {
                ConflictKind::Content if link => "symlink".to_owned(),
                k => k.label(),
            })
            .collect();
        if let Some(note) = self.driver_note() {
            labels.push(note);
        }
        labels
    }

    /// The `merge` attribute gitgo did not apply, as people read it:
    /// `merge=union not run`, `-merge`.
    pub fn driver_note(&self) -> Option<String> {
        Some(match self.driver.as_deref()? {
            "unset" => "-merge in .gitattributes".to_owned(),
            d => format!("merge={d} in .gitattributes, not run"),
        })
    }

    /// The path to show people: in a file/directory conflict git parks the
    /// file under a stand-in name (`conf~<id>`); this gives `conf`.
    /// [`Self::shown_path`] for printing: a newline in the name shows as
    /// `\\n`, so it cannot start a line of its own.
    pub fn display_path(&self) -> std::borrow::Cow<'_, str> {
        crate::one_line(self.shown_path())
    }

    pub fn shown_path(&self) -> &str {
        if self.kinds.contains(&ConflictKind::FileDirectory)
            && let Some((p, id)) = self.path.rsplit_once('~')
            && id.len() >= 7
            && id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return p;
        }
        &self.path
    }

    /// One side deleted (or renamed away) the path: a choice of keeping or
    /// dropping a whole file, never a line edit.
    pub fn deleted_on_one_side(&self) -> bool {
        self.ours.is_none() || self.theirs.is_none()
    }

    /// Whether this conflict can be resolved by editing conflict markers in
    /// a text file.
    pub fn editable(&self) -> bool {
        !self.deleted_on_one_side()
            && self.kinds.iter().all(ConflictKind::has_markers)
            && !self.kinds.is_empty()
            && [&self.ours, &self.theirs].iter().all(|s| {
                s.as_ref()
                    .is_some_and(|s| s.mode == "100644" || s.mode == "100755")
            })
    }
}

/// An informational message from the merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub paths: Vec<String>,
    /// git's stable type string, such as `Auto-merging` or `CONFLICT (contents)`.
    pub kind: String,
    pub text: String,
}

/// The merge of two commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeResult {
    /// The merged tree. With conflicts it holds files with conflict markers,
    /// exactly what `git merge` would leave in a working tree.
    pub tree: Oid,
    pub clean: bool,
    pub conflicts: Vec<ConflictFile>,
    pub messages: Vec<Message>,
}

impl MergeResult {
    pub fn conflict_paths(&self) -> Vec<&str> {
        self.conflicts
            .iter()
            .map(ConflictFile::shown_path)
            .collect()
    }
}

/// Why two commits could not be merged at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NoMerge {
    /// No common history.
    Unrelated,
}

/// Merges `theirs` into `ours` (in that order: `ours` is the first parent
/// and stage 2). Attributes in the repository's working tree are ignored,
/// so the answer depends only on the two commits.
///
/// `Ok(Err(NoMerge::Unrelated))` when the histories share no commit.
pub fn merge_tree(
    repo: &Repo,
    ours: &Oid,
    theirs: &Oid,
) -> Result<Result<MergeResult, NoMerge>, Error> {
    merge_tree_styled(repo, ours, theirs, "merge")
}

/// [`merge_tree`] with conflict markers in `style` (`merge`, `diff3` or
/// `zdiff3`); `diff3` also shows the merge base's lines, which is what a
/// person or an agent resolving the conflict needs.
pub fn merge_tree_styled(
    repo: &Repo,
    ours: &Oid,
    theirs: &Oid,
    style: &str,
) -> Result<Result<MergeResult, NoMerge>, Error> {
    if !matches!(style, "merge" | "diff3" | "zdiff3") {
        return Err(Error::Invalid(format!("unknown conflict style `{style}`")));
    }
    let out = repo.run_with(
        &[
            "merge-tree",
            "--write-tree",
            "-z",
            "--messages",
            ours.as_str(),
            theirs.as_str(),
        ],
        &Opts {
            no_attributes: true,
            config: vec![format!("merge.conflictStyle={style}")],
            ..Opts::default()
        },
    )?;
    let clean = match out.code {
        Some(0) => true,
        Some(1) => false,
        _ if out.stderr.contains("unrelated histories") => return Ok(Err(NoMerge::Unrelated)),
        _ if out.stderr.contains("--write-tree")
            || out.stderr.contains("usage: git merge-tree") =>
        {
            return Err(Error::Git(
                "git 2.38 or newer is needed (merge-tree --write-tree)".into(),
            ));
        }
        code => {
            return Err(Error::Git(format!(
                "git merge-tree failed ({}): {}",
                code.map_or_else(|| "killed".into(), |c| c.to_string()),
                clip(out.stderr.trim(), 400)
            )));
        }
    };
    let mut result = parse(&out.stdout, clean)?;
    unmergeable(repo, ours, theirs, &mut result)?;
    lfs_pointers(repo, ours, &mut result)?;
    merge_drivers(repo, ours, &mut result)?;
    if !clean
        && result.conflicts.is_empty()
        && !result
            .messages
            .iter()
            .any(|m| m.kind.starts_with("CONFLICT"))
    {
        // rc 1 with nothing to show for it: never call that clean.
        return Err(Error::Git(
            "git merge-tree reported a conflict but listed none".into(),
        ));
    }
    Ok(Ok(result))
}

/// Notes on each conflict the `merge` attribute it was not merged with:
/// gitgo merges by line and runs no driver, so a `merge=union` changelog or
/// a custom lockfile merger that settles a conflict for `git merge` leaves
/// it to a person here, and the person should hear why.
fn merge_drivers(repo: &Repo, ours: &Oid, result: &mut MergeResult) -> Result<(), Error> {
    let paths: Vec<String> = result.conflicts.iter().map(|c| c.path.clone()).collect();
    if paths.is_empty() {
        return Ok(());
    }
    let attrs = repo.attr_at(ours, "merge", &paths)?;
    for c in &mut result.conflicts {
        if let Some(v) = attrs.get(&c.path)
            && !matches!(v.as_str(), "unspecified" | "set" | "text")
        {
            c.driver = Some(v.clone());
        }
    }
    Ok(())
}

/// The first line of a Git LFS pointer file.
const LFS_POINTER: &[u8] = b"version https://git-lfs.github.com/spec/v1";

/// An LFS pointer names one object: a hand edit that keeps both sides'
/// `oid` lines is no pointer at all. A text conflict in a file stored with
/// `filter=lfs` (or that is a pointer) becomes a pick.
fn lfs_pointers(repo: &Repo, ours: &Oid, result: &mut MergeResult) -> Result<(), Error> {
    let text: Vec<String> = result
        .conflicts
        .iter()
        .filter(|c| c.editable())
        .map(|c| c.path.clone())
        .collect();
    if text.is_empty() {
        return Ok(());
    }
    let lfs = repo.attr_at(ours, "filter", &text)?;
    let mut oids: Vec<&Oid> = Vec::new();
    let mut seen: HashSet<&Oid> = HashSet::new();
    for c in result.conflicts.iter().filter(|c| c.editable()) {
        if lfs.get(&c.path).is_some_and(|v| v == "lfs") {
            continue;
        }
        for s in [&c.ours, &c.theirs].into_iter().flatten() {
            if !s.is_submodule() && seen.insert(&s.oid) {
                oids.push(&s.oid);
            }
        }
    }
    let blobs: HashMap<Oid, Option<Vec<u8>>> = if oids.is_empty() {
        HashMap::new()
    } else {
        let bodies = repo.blobs(&oids, 1024)?;
        oids.into_iter().cloned().zip(bodies).collect()
    };
    for c in result.conflicts.iter_mut().filter(|c| c.editable()) {
        let mut pointer = lfs.get(&c.path).is_some_and(|v| v == "lfs");
        if !pointer {
            pointer = [&c.ours, &c.theirs]
                .into_iter()
                .flatten()
                .filter_map(|s| blobs.get(&s.oid).and_then(Option::as_deref))
                .any(|b| b.starts_with(LFS_POINTER));
        }
        if pointer {
            c.kinds = vec![ConflictKind::Unmergeable];
        }
    }
    Ok(())
}

/// The merge reads no `.gitattributes` (so `merge=union` cannot glue two
/// sides together and call it clean). It must still honour the project's
/// word that a file is not line-mergeable: a file both sides changed that
/// the first side's tree (or `info/attributes`) marks `-merge`,
/// `merge=binary` or a custom driver (`merge=ours`, a lockfile merger) is a
/// conflict. A line merge that came out clean is what `union` would give.
fn unmergeable(
    repo: &Repo,
    ours: &Oid,
    theirs: &Oid,
    result: &mut MergeResult,
) -> Result<(), Error> {
    let merged_by_line: Vec<String> = result
        .messages
        .iter()
        .filter(|m| m.kind == "Auto-merging")
        .flat_map(|m| m.paths.iter().cloned())
        .filter(|p| !result.conflicts.iter().any(|c| &c.path == p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if merged_by_line.is_empty() {
        return Ok(());
    }
    let marked: Vec<String> = repo
        .attr_at(ours, "merge", &merged_by_line)?
        .into_iter()
        .filter(|(_, v)| !matches!(v.as_str(), "unspecified" | "set" | "text" | "union"))
        .map(|(p, _)| p)
        .collect();
    if marked.is_empty() {
        return Ok(());
    }
    let base = repo.merge_bases(ours, theirs)?.into_iter().next();
    let base_entries = match &base {
        Some(b) => repo.tree_entries(b, &marked)?,
        None => HashMap::new(),
    };
    let ours_entries = repo.tree_entries(ours, &marked)?;
    let theirs_entries = repo.tree_entries(theirs, &marked)?;
    let stage = |map: &HashMap<String, crate::git::TreeEntry>, path: &str| {
        map.get(path).map(|e| Stage {
            mode: e.mode.clone(),
            oid: e.oid.clone(),
        })
    };
    for path in marked {
        result.conflicts.push(ConflictFile {
            base: stage(&base_entries, &path),
            ours: stage(&ours_entries, &path),
            theirs: stage(&theirs_entries, &path),
            kinds: vec![ConflictKind::Unmergeable],
            path,
            driver: None,
        });
    }
    result.conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    result.clean = false;
    Ok(())
}

/// Parses `merge-tree --write-tree -z --messages` output.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the three output sections"
)]
pub fn parse(stdout: &[u8], clean: bool) -> Result<MergeResult, Error> {
    let mut fields = stdout
        .split(|b| *b == 0)
        .map(|f| String::from_utf8_lossy(f).into_owned());
    let tree = fields
        .next()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| Error::Git("git merge-tree printed no tree".into()))?;
    let tree = Oid::parse(&tree)?;
    let rest: Vec<String> = fields.collect();
    let mut i = 0;
    let mut stages: BTreeMap<String, [Option<Stage>; 3]> = BTreeMap::new();
    // Conflicted entries: `<mode> <oid> <stage>\t<path>`, ended by an empty
    // field (or by the first field that is not one).
    while i < rest.len() {
        let f = &rest[i];
        if f.is_empty() {
            i += 1;
            break;
        }
        let Some((head, path)) = f.split_once('\t') else {
            break;
        };
        let mut p = head.split(' ');
        let (Some(mode), Some(oid), Some(stage)) = (p.next(), p.next(), p.next()) else {
            break;
        };
        let Ok(stage) = stage.parse::<usize>() else {
            break;
        };
        if !(1..=3).contains(&stage) || !mode.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        stages.entry(path.to_owned()).or_default()[stage - 1] = Some(Stage {
            mode: mode.to_owned(),
            oid: Oid::parse(oid)?,
        });
        i += 1;
    }
    // Messages: `<n>`, n paths, type, text.
    let mut messages = Vec::new();
    while i < rest.len() {
        let Ok(n) = rest[i].parse::<usize>() else {
            i += 1;
            continue;
        };
        if n > 4096 || i + n + 2 >= rest.len() {
            break;
        }
        let paths = rest[i + 1..=i + n].to_vec();
        let kind = rest.get(i + n + 1).cloned().unwrap_or_default();
        let text = rest
            .get(i + n + 2)
            .cloned()
            .unwrap_or_default()
            .trim_end()
            .to_owned();
        messages.push(Message { paths, kind, text });
        i += n + 3;
    }
    let conflicts = stages
        .into_iter()
        .map(|(path, [base, ours, theirs])| {
            let mut kinds: Vec<ConflictKind> = messages
                .iter()
                .filter(|m| m.paths.iter().any(|p| p == &path))
                .filter_map(|m| ConflictKind::from_git(&m.kind))
                .collect();
            // git files an add/add content conflict under `CONFLICT
            // (contents)`; the stages say what it is.
            if base.is_none()
                && ours.is_some()
                && theirs.is_some()
                && !kinds.contains(&ConflictKind::AddAdd)
            {
                kinds.push(ConflictKind::AddAdd);
            }
            if ours.is_none() || theirs.is_none() {
                // git names it modify/delete or rename/delete; make sure a
                // missing side is never taken for a content conflict.
                if !kinds
                    .iter()
                    .any(|k| matches!(k, ConflictKind::ModifyDelete | ConflictKind::RenameDelete))
                {
                    kinds.push(ConflictKind::ModifyDelete);
                }
            }
            if [&ours, &theirs]
                .iter()
                .any(|s| s.as_ref().is_some_and(Stage::is_submodule))
                && !kinds.contains(&ConflictKind::Submodule)
            {
                kinds.push(ConflictKind::Submodule);
            }
            kinds.sort();
            kinds.dedup();
            ConflictFile {
                path,
                base,
                ours,
                theirs,
                kinds,
                driver: None,
            }
        })
        .collect();
    Ok(MergeResult {
        tree,
        clean,
        conflicts,
        messages,
    })
}
