//! A hardened `git` runner.
//!
//! Every call starts from an empty environment (no inherited `GIT_DIR`,
//! `GIT_INDEX_FILE`, `GIT_EXTERNAL_DIFF`, `GIT_SSH_COMMAND`, pager or editor),
//! reads no system or global config, and pins the settings that change what a
//! merge produces or run code from the repository: hooks, fsmonitor, textconv
//! and external diff drivers, rerere, replace refs, and merge attributes.
//!
//! Merge attributes matter: in a checkout with a working tree, `git
//! merge-tree` reads `.gitattributes` from that working tree, so a branch that
//! once landed `* merge=union` (or an uncommitted edit in the checkout) turns
//! every later conflict into a "clean" merge with both sides concatenated.
//! Calls that compute merges or diffs read attributes from the empty tree
//! instead ([`Repo::attr_source_empty`]), so the result depends only on the
//! commits.
//!
//! The repository's own config and `info/attributes` reach a merge too: a
//! `merge.<name>.driver` there runs a program, and `merge=union` glues a
//! conflict. So those calls run in a bare repository with nothing in it
//! ([`plain_git_dir`]) that borrows the repository's object store.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::checked::Checked;

/// Config pinned on every call. Command-line `-c` beats repository config.
const PINS: &[&str] = &[
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    // Discovery never opens a bare repository: one inside a checkout came
    // with a clone or a download, and its config and `info/attributes` can
    // name merge drivers git runs. [`Repo::open`] names one explicitly.
    "safe.bareRepository=explicit",
    "core.attributesFile=/dev/null",
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.quotePath=false",
    "core.splitIndex=false",
    "core.untrackedCache=false",
    "log.showSignature=false",
    "merge.renames=true",
    "merge.directoryRenames=conflict",
    "merge.renormalize=false",
    "merge.default=text",
    "merge.conflictStyle=merge",
    "merge.renameLimit=7000",
    "diff.renames=true",
    "diff.external=",
    "diff.noprefix=false",
    "diff.mnemonicPrefix=false",
    "rerere.enabled=false",
    "rerere.autoUpdate=false",
    "submodule.recurse=false",
    "color.ui=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "advice.detachedHead=false",
    "init.defaultBranch=main",
];

/// No git transport, pinned on every call (the user's too): this crate
/// fetches and pushes nothing. A partial clone's lazy fetch of a missing
/// object then stops before it starts the promisor remote's
/// `uploadpack`, `core.sshCommand` or `ext::` command, on every git
/// version (`GIT_NO_LAZY_FETCH` needs 2.44+ or a May 2024 security
/// release). Each protocol is named because a `protocol.<name>.allow` in
/// the repository's config beats `protocol.allow`.
const NO_TRANSPORT: &[&str] = &[
    "protocol.allow=never",
    "protocol.file.allow=never",
    "protocol.git.allow=never",
    "protocol.ssh.allow=never",
    "protocol.http.allow=never",
    "protocol.https.allow=never",
    "protocol.ftp.allow=never",
    "protocol.ftps.allow=never",
    "protocol.ext.allow=never",
    "protocol.fd.allow=never",
];

/// No signing and no signature checks, pinned on every call (the user's
/// too): no command here signs or verifies, and a signing program the
/// repository's config names (`gpg.program`, a synonym
/// `gpg.openpgp.program`, `gpg.ssh.program`, `gpg.x509.program`) must never
/// run if one did. `false` names no program anyone set up; git reads the
/// command line last, so these win over any config file.
const NO_SIGNING: &[&str] = &[
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "merge.verifySignatures=false",
    "gpg.program=false",
    "gpg.openpgp.program=false",
    "gpg.ssh.program=false",
    "gpg.x509.program=false",
];

/// The environment kept from the caller's: nothing that names a repository,
/// a config, a helper program or a pager.
const KEEP_ENV: &[&str] = &["PATH", "HOME", "TMPDIR", "SYSTEMROOT"];

/// Variables that make git work on another repository, index, object store
/// or set of paths than the one asked for.
pub(crate) const REPO_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_ATTR_SOURCE",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
];

/// Whether a run with the user's config keeps the caller's variable `key`:
/// anything but `GIT_` ones, and of those only where the user's config is.
fn kept_for_user(key: &str) -> bool {
    !key.starts_with("GIT_")
        || matches!(
            key,
            "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM" | "GIT_CONFIG_NOSYSTEM"
        )
}

/// `PATH` with absolute entries only: an empty or relative one resolves
/// against the cwd, which may be inside a branch's tree. `None` when none
/// is left.
pub(crate) fn absolute_path_var(path: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    let abs: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|p| p.is_absolute())
        .collect();
    if abs.is_empty() {
        return None;
    }
    std::env::join_paths(abs).ok()
}

/// The programs this crate starts by name, each resolved once per process
/// to an absolute path from `PATH` with its empty and relative entries
/// removed (they resolve against the current directory, which may be a
/// checkout of a branch that commits its own `git`). Every spawn uses
/// these paths; [`Repo::open`] refuses one inside the repository.
struct Programs {
    git: Option<PathBuf>,
    ps: Option<PathBuf>,
    kill: Option<PathBuf>,
}

fn programs() -> &'static Programs {
    static PROGRAMS: OnceLock<Programs> = OnceLock::new();
    PROGRAMS.get_or_init(|| {
        let dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| {
                std::env::split_paths(&p)
                    .filter(|d| d.is_absolute())
                    .collect()
            })
            .unwrap_or_default();
        let find = |name: &str| {
            dirs.iter()
                .flat_map(|d| {
                    [d.join(name)]
                        .into_iter()
                        .chain(cfg!(windows).then(|| d.join(format!("{name}.exe"))))
                })
                .find(|p| is_executable(p))
        };
        Programs {
            git: find("git"),
            ps: find("ps"),
            kill: find("kill"),
        }
    })
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// The `git` every call runs.
fn git_program() -> Result<&'static Path, Error> {
    programs()
        .git
        .as_deref()
        .ok_or_else(|| Error::Git("cannot find git in an absolute directory of PATH".into()))
}

/// `kill`, resolved as `git` is; `None` when there is none.
pub(crate) fn kill_program() -> Option<&'static Path> {
    programs().kill.as_deref()
}

/// The resolved programs that lie inside `dir`, by their real paths.
fn programs_inside(dir: &Path) -> Vec<PathBuf> {
    let Ok(dir) = dir.canonicalize() else {
        return Vec::new();
    };
    let p = programs();
    [&p.git, &p.ps, &p.kill]
        .into_iter()
        .flatten()
        .filter(|prog| prog.canonicalize().is_ok_and(|c| c.starts_with(&dir)))
        .cloned()
        .collect()
}

/// An error when a program this crate runs lies inside `dir`, a checkout
/// of the repository: a branch would choose what runs.
fn refuse_programs_inside(dir: &Path) -> Result<(), Error> {
    match programs_inside(dir).first() {
        None => Ok(()),
        Some(p) => Err(Error::Invalid(format!(
            "{} is inside {}, so a branch would choose what runs; put a git from outside the repository first in PATH",
            p.display(),
            dir.display()
        ))),
    }
}

/// The nearest folder at or above `path` that holds a `.git`: the
/// checkout git would find there, known before any git runs.
fn enclosing_checkout(path: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(path).ok()?;
    abs.ancestors()
        .find(|a| a.join(".git").symlink_metadata().is_ok())
        .map(Path::to_path_buf)
}

/// The keys a repository's own config (its `local` and `worktree` scopes)
/// may set for git to run there: each is known to start no program in any
/// git command this crate runs, by itself or through a pin. Any other key
/// refuses the repository (or parks the move of a checkout). `*` is one
/// subsection, any; sections and names compare without case. Why each is
/// inert: `ALLOWED_CONFIG.md`.
const ALLOWED_KEYS: &[&str] = &[
    "core.repositoryformatversion",
    "core.filemode",
    "core.bare",
    "core.logallrefupdates",
    "core.ignorecase",
    "core.precomposeunicode",
    "core.symlinks",
    "core.autocrlf",
    "core.eol",
    "core.untrackedcache",
    "core.sparsecheckout",
    "core.sparsecheckoutcone",
    "core.hookspath",
    "core.excludesfile",
    "core.fscache",
    "core.longpaths",
    "core.preloadindex",
    "core.splitindex",
    "core.commitgraph",
    "core.protectntfs",
    "core.protecthfs",
    "index.version",
    "feature.manyfiles",
    "fetch.writecommitgraph",
    "gc.auto",
    "maintenance.auto",
    "maintenance.strategy",
    "maintenance.*.enabled",
    "maintenance.*.schedule",
    "extensions.worktreeconfig",
    "extensions.objectformat",
    "extensions.partialclone",
    "remote.*.url",
    "remote.*.pushurl",
    "remote.*.fetch",
    "remote.*.promisor",
    "remote.*.partialclonefilter",
    "branch.*.remote",
    "branch.*.merge",
    "branch.*.rebase",
    "branch.*.description",
    "branch.*.vscode-merge-base",
    "user.name",
    "user.email",
    "user.signingkey",
    "commit.gpgsign",
    "tag.gpgsign",
    "gpg.format",
    "gpg.program",
    "gpg.openpgp.program",
    "gpg.ssh.program",
    "gpg.x509.program",
    "gpg.*.allowedsignersfile",
    "push.autosetupremote",
    "push.default",
    "push.followtags",
    "pull.rebase",
    "pull.ff",
    "fetch.prune",
    "fetch.prunetags",
    "fetch.parallel",
    "rerere.enabled",
    "rerere.autoupdate",
    "rebase.autostash",
    "rebase.autosquash",
    "rebase.updaterefs",
    "merge.ff",
    "merge.conflictstyle",
    "merge.renamelimit",
    "diff.algorithm",
    "diff.colormoved",
    "diff.renames",
    "init.defaultbranch",
    "status.showuntrackedfiles",
    "branch.autosetuprebase",
    "branch.autosetupmerge",
    "branch.sort",
    "tag.sort",
    "remote.*.tagopt",
    "remote.*.prune",
    "remote.*.gh-resolved",
    "branch.*.gh-merge-base",
    "github.user",
    "advice.detachedhead",
    "advice.statushints",
    "advice.skippedcherrypicks",
    "advice.addignoredfile",
    "advice.resolveconflict",
    "color.ui",
    "submodule.active",
    "submodule.*.url",
    "submodule.*.active",
    "submodule.*.branch",
    "submodule.*.shallow",
    "lfs.repositoryformatversion",
];

/// Whether the repository-scope `key` (as `git config --list` prints it)
/// with `value` is on [`ALLOWED_KEYS`], and its value is one that runs
/// nothing: a remote URL that names no transport helper (`ext::`) and is
/// not an option, and NTFS/HFS path protections left on.
pub(crate) fn allowed_key(key: &str, value: &str) -> bool {
    let Some((section, rest)) = key.split_once('.') else {
        return false;
    };
    let (sub, name) = match rest.rsplit_once('.') {
        Some((s, n)) => (Some(s), n),
        None => (None, rest),
    };
    let (section, name) = (section.to_ascii_lowercase(), name.to_ascii_lowercase());
    let listed = ALLOWED_KEYS.iter().any(|pat| {
        let parts: Vec<&str> = pat.split('.').collect();
        match parts[..] {
            [s, n] => sub.is_none() && s == section && n == name,
            [s, "*", n] => sub.is_some() && s == section && n == name,
            [s, m, n] => {
                sub.is_some_and(|sub| sub.eq_ignore_ascii_case(m)) && s == section && n == name
            }
            _ => false,
        }
    });
    listed
        && match (section.as_str(), name.as_str()) {
            ("remote", "url" | "pushurl") => !value.starts_with('-') && !names_helper(value),
            ("core", "protectntfs" | "protecthfs") => {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1"
                )
            }
            _ => true,
        }
}

/// Repository config keys that [`Repo::open_read_only`] lets through
/// although they are not on [`ALLOWED_KEYS`]. Only commands a read-only
/// check never runs use them (fetch, push, credential helpers, editors,
/// pagers, aliases, diff and merge tools), or a pin on every call turns
/// them off (`core.fsmonitor`, every `protocol.*`). An included file's
/// entries are listed and checked one by one.
fn inert_when_reading(key: &str) -> bool {
    let Some((section, rest)) = key.split_once('.') else {
        return false;
    };
    let (sub, name) = match rest.rsplit_once('.') {
        Some((s, n)) => (Some(s), n),
        None => (None, rest),
    };
    let name = name.to_ascii_lowercase();
    match section.to_ascii_lowercase().as_str() {
        "http" | "credential" | "url" | "lfs" | "remote" | "transfer" | "fetch" | "push"
        | "protocol" | "include" | "includeif" | "alias" | "pager" | "difftool" | "mergetool"
        | "gui" | "color" | "submodule" | "safe" => true,
        "core" => matches!(
            name.as_str(),
            "editor" | "pager" | "sshcommand" | "gitproxy" | "askpass" | "fsmonitor"
        ),
        "sequence" => name == "editor",
        "diff" | "merge" => sub.is_none() && matches!(name.as_str(), "tool" | "guitool"),
        _ => false,
    }
}

/// The `-c` pins that turn off the filter driver a `filter.<name>.<key>`
/// entry belongs to: no clean, smudge or process program, and not
/// required. `None` for another key, or a name a pin cannot carry.
fn filter_off_pins(key: &str) -> Option<[String; 4]> {
    let (section, rest) = key.split_once('.')?;
    let (name, _) = rest.rsplit_once('.')?;
    if !section.eq_ignore_ascii_case("filter")
        || name.is_empty()
        || name.contains('=')
        || name.chars().any(char::is_control)
    {
        return None;
    }
    Some([
        format!("filter.{name}.clean="),
        format!("filter.{name}.smudge="),
        format!("filter.{name}.process="),
        format!("filter.{name}.required=false"),
    ])
}

/// Whether a remote URL is git's `<transport>::<address>` form, which runs
/// `git-remote-<transport>` (`ext::` runs any command): a scheme
/// (a letter, then letters, digits, `+`, `-` or `.`) right before `::`.
fn names_helper(url: &str) -> bool {
    let scheme = url
        .char_indices()
        .take_while(|(i, c)| {
            if *i == 0 {
                c.is_ascii_alphabetic()
            } else {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
            }
        })
        .count();
    scheme > 0 && url[scheme..].starts_with("::")
}

/// The file a config entry came from (`file:<path>` in `--show-origin`),
/// resolved against `dir`, where git ran; `None` for another origin (the
/// command line, standard input, a blob).
fn origin_file(origin: &str, dir: &Path) -> Option<PathBuf> {
    origin.strip_prefix("file:").map(|f| dir.join(f))
}

/// Whether `file` is inside one of `places`, by real paths.
fn inside_any(file: &Path, places: &[PathBuf]) -> bool {
    let real = |p: &Path| {
        p.canonicalize()
            .ok()
            .or_else(|| std::path::absolute(p).ok())
            .unwrap_or_else(|| p.to_path_buf())
    };
    let file = real(file);
    places
        .iter()
        .filter(|p| !p.as_os_str().is_empty())
        .any(|p| file.starts_with(real(p)))
}

/// Whether a config entry (its `--show-scope` and `--show-origin`) is the
/// repository's to set: its `local` or `worktree` scope, a file inside its
/// git directories or checkout (`places`) whatever the scope, or, outside
/// the command line, an origin that is not a file. Decided by where the
/// file is, not by the scope alone: Xcode's git on macOS reports its own
/// system config as scope `unknown`. `dir` resolves a relative origin.
pub(crate) fn repo_scoped(scope: &str, origin: &str, dir: &Path, places: &[PathBuf]) -> bool {
    matches!(scope, "local" | "worktree")
        || match origin_file(origin, dir) {
            Some(f) => inside_any(&f, places),
            None => scope != "command",
        }
}

/// Whether a config entry is the user's own (their global, system or
/// another file outside the repository), not the repository's and not the
/// command line.
pub(crate) fn users_own(scope: &str, origin: &str, dir: &Path, places: &[PathBuf]) -> bool {
    scope != "command" && !repo_scoped(scope, origin, dir, places)
}

/// Whether `core.worktree = value` is the back-pointer `git submodule add`
/// writes into `.git/modules/<name>/config`: local scope only, `git_dir` is
/// not a linked worktree (`gitdir` back-pointer absent), `dir/.git` is a
/// regular gitfile whose `gitdir:` resolves to `git_dir`, and `value`
/// resolved against `git_dir` points right back to `dir`. Every other
/// `core.worktree` (main checkout, linked worktree, global/system scope, or
/// a submodule redirected elsewhere) is refused.
fn is_submodule_worktree(scope: &str, dir: &Path, git_dir: &Path, value: &str) -> bool {
    if scope != "local" || dir.as_os_str().is_empty() || git_dir.as_os_str().is_empty() {
        return false;
    }
    if git_dir.join("gitdir").symlink_metadata().is_ok() {
        return false;
    }
    let dot_git = dir.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(&dot_git) else {
        return false;
    };
    let Some(named) = text.strip_prefix("gitdir:").map(|p| dir.join(p.trim())) else {
        return false;
    };
    same_place(&named, git_dir) && same_place(&git_dir.join(value), dir)
}

/// What in `git config --list --show-scope --show-origin -z` output
/// (scope, origin, `key\nvalue`, each NUL-ended) keeps git from running in
/// that repository: the first key the repository set ([`repo_scoped`])
/// that is not on the allow list, or `core.worktree` in any scope (other
/// than a verified submodule's own back-pointer to its checkout), as a
/// sentence for the person. `None` when nothing does. `dir` resolves a
/// relative origin; `places` are the repository's git directories and
/// checkout (`places[0]` is `git_dir`). The command line's entries are
/// this crate's own pins.
#[cfg(test)]
pub(crate) fn config_problem(
    out: &[u8],
    dir: &Path,
    places: &[PathBuf],
    test_filter: &str,
) -> Option<String> {
    config_scan(out, dir, places, test_filter, None)
}

/// [`config_problem`]; with `read_only`, keys [`inert_when_reading`] are
/// let through, and each `filter.<name>` key adds the pins that turn that
/// driver off to `read_only` instead of refusing.
fn config_scan(
    out: &[u8],
    dir: &Path,
    places: &[PathBuf],
    test_filter: &str,
    mut read_only: Option<&mut Vec<String>>,
) -> Option<String> {
    let instead = if read_only.is_some() {
        "check the files without git: gitgo check --full"
    } else {
        "merge by hand"
    };
    let text = String::from_utf8_lossy(out);
    if text.is_empty() {
        return None;
    }
    let fields: Vec<&str> = text
        .strip_suffix('\0')
        .unwrap_or(&text)
        .split('\0')
        .collect();
    let git_dir = places
        .first()
        .map_or_else(|| Path::new(""), PathBuf::as_path);
    for rec in fields.chunks(3) {
        let [scope, origin, entry] = rec else {
            return Some("its git config could not be read: a record without its value".into());
        };
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        let file = origin_file(origin, dir)
            .map_or_else(|| (*origin).to_owned(), |f| f.display().to_string());
        let shown = crate::one_line(key);
        if key.eq_ignore_ascii_case("core.worktree") {
            if is_submodule_worktree(scope, dir, git_dir, value) {
                continue;
            }
            return Some(format!(
                "`core.worktree` is set in {file} ({scope} config), so git would work on {} instead of the checkout; remove core.worktree from {file}, or {instead}",
                crate::one_line(value)
            ));
        }
        let test_hook = !test_filter.is_empty()
            && key
                .strip_prefix("filter.")
                .and_then(|r| r.rsplit_once('.'))
                .is_some_and(|(name, _)| name == test_filter);
        if repo_scoped(scope, origin, dir, places) && !test_hook && !allowed_key(key, value) {
            if let Some(pins) = read_only.as_deref_mut() {
                if inert_when_reading(key) {
                    continue;
                }
                if let Some(off) = filter_off_pins(key) {
                    for pin in off {
                        if !pins.contains(&pin) {
                            pins.push(pin);
                        }
                    }
                    continue;
                }
                return Some(format!(
                    "`{shown}` is set in {file} ({scope} config), and gitgo check runs git only with settings known to start no program; remove {shown} from {file}, or {instead}"
                ));
            }
            return Some(format!(
                "`{shown}` is set in {file} ({scope} config), and gitgo merge runs git only with settings known to start no program; remove {shown} from {file}, or merge by hand"
            ));
        }
    }
    None
}

/// The filter a debug build lets through ([`crate::train::FILTER_TEST_HOOK`]):
/// tests race a checkout with a slow filter of the repository's. Release
/// builds never read it.
#[cfg(debug_assertions)]
fn test_filter(common: &Path) -> String {
    std::fs::read_to_string(common.join(crate::train::FILTER_TEST_HOOK))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(not(debug_assertions))]
fn test_filter(_: &Path) -> String {
    String::new()
}

/// The longest repository config read for [`Repo::config_check`].
const CONFIG_CAP: usize = 1 << 20;

/// How long reading a repository's config may take.
const CONFIG_READ_TIME: Duration = Duration::from_secs(60);

/// Maximum number of missing promisor objects hydrated in one explicit
/// [`Repo::hydrate_partial_for_commits`] call.
const MAX_HYDRATE_OBJECTS: usize = 4_000;

/// Repository layout and clone capabilities detected without network I/O.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoCapabilities {
    pub partial_clone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_filter: Option<String>,
    pub shallow: bool,
    pub jj_colocated: bool,
}

impl RepoCapabilities {
    /// Whether this is a standard full Git clone without colocated Jujutsu.
    #[must_use]
    pub const fn is_standard(&self) -> bool {
        !self.partial_clone && !self.shallow && !self.jj_colocated
    }
}

/// The single transport protocol permitted for an explicit, hardened
/// partial-clone hydration call after strict remote URL validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HydrateProtocol {
    Https,
    Ssh,
    File,
}

impl HydrateProtocol {
    const fn allow_pin(self) -> &'static str {
        match self {
            Self::Https => "protocol.https.allow=always",
            Self::Ssh => "protocol.ssh.allow=always",
            Self::File => "protocol.file.allow=always",
        }
    }
}

/// Applies the scrubbed environment for [`Repo::run_hydrate_fetch`]: keeps only
/// absolute `PATH` and protocol-specific agent/proxy vars (never any `GIT_*`),
/// and pins `GIT_NO_LAZY_FETCH=1`.
fn apply_hydrate_env(cmd: &mut Command, proto: HydrateProtocol) {
    cmd.env_clear();
    for key in KEEP_ENV {
        if let Some(v) = std::env::var_os(key) {
            if *key == "PATH" {
                if let Some(path) = absolute_path_var(&v) {
                    cmd.env("PATH", path);
                }
            } else {
                cmd.env(key, v);
            }
        }
    }
    if matches!(proto, HydrateProtocol::Ssh) {
        for key in ["SSH_AUTH_SOCK", "SSH_AGENT_PID"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
    }
    if matches!(proto, HydrateProtocol::Https) {
        for key in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
            "https_proxy",
            "http_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
    }
    cmd.env("LC_ALL", "C")
        .env("LANG", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_EDITOR", "true")
        .env("GIT_PAGER", "cat")
        .env("GIT_ADVICE", "0")
        .env("GIT_NO_LAZY_FETCH", "1");
}

struct RepoConfigSnapshot {
    repo_entries: Vec<(String, String)>,
    machine_credential_helpers: Vec<String>,
}

fn split_config_key(key: &str) -> Option<(&str, Option<&str>, &str)> {
    let (section, rest) = key.split_once('.')?;
    let (sub, name) = match rest.rsplit_once('.') {
        Some((s, n)) => (Some(s), n),
        None => (None, rest),
    };
    Some((section, sub, name))
}

fn is_git_true(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "on" | "1"
    )
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix))
    .then(|| &s[prefix.len()..])
}

fn has_dash_ssh_authority(authority: &str) -> bool {
    let dash = |s: &str| s.is_empty() || s.trim_start_matches('[').starts_with('-');
    match authority.rsplit_once('@') {
        Some((user, host)) => dash(user) || dash(host),
        None => dash(authority),
    }
}

/// Validates a promisor remote URL before any explicit hydration fetch.
/// Permits only `https://`, `ssh://`, SCP-style `[user@]host:path`, `file://`,
/// and local filesystem paths with no leading `-`, no control characters, and
/// no `<transport>::` or `remote-` helper form.
fn validate_hydrate_remote_url(url: &str) -> Result<HydrateProtocol, Error> {
    if url.is_empty() {
        return Err(Error::Invalid("promisor remote URL is empty".into()));
    }
    if url.starts_with('-') {
        return Err(Error::Invalid(format!(
            "refusing promisor remote URL starting with `-`: `{}`",
            clip(url, 120)
        )));
    }
    if url.chars().any(char::is_control) {
        return Err(Error::Invalid(
            "refusing promisor remote URL containing control characters".into(),
        ));
    }
    let lower = url.to_ascii_lowercase();
    if names_helper(url)
        || lower.starts_with("ext::")
        || lower.starts_with("fd::")
        || lower.starts_with("remote-")
    {
        return Err(Error::Invalid(format!(
            "refusing unsafe promisor remote transport URL: `{}`",
            clip(url, 120)
        )));
    }
    if let Some(rest) = strip_ascii_prefix(url, "https://") {
        if rest.is_empty() || url.chars().any(char::is_whitespace) {
            return Err(Error::Invalid(format!(
                "refusing malformed HTTPS promisor remote URL: `{}`",
                clip(url, 120)
            )));
        }
        return Ok(HydrateProtocol::Https);
    }
    if let Some(rest) = strip_ascii_prefix(url, "ssh://") {
        if rest.is_empty() || url.chars().any(char::is_whitespace) {
            return Err(Error::Invalid(format!(
                "refusing malformed SSH promisor remote URL: `{}`",
                clip(url, 120)
            )));
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || has_dash_ssh_authority(authority) {
            return Err(Error::Invalid(format!(
                "refusing unsafe SSH promisor remote URL: `{}`",
                clip(url, 120)
            )));
        }
        return Ok(HydrateProtocol::Ssh);
    }
    if let Some(rest) = strip_ascii_prefix(url, "file://") {
        if rest.is_empty() || url.contains("::") {
            return Err(Error::Invalid(format!(
                "refusing malformed file:// promisor remote URL: `{}`",
                clip(url, 120)
            )));
        }
        return Ok(HydrateProtocol::File);
    }
    if url.contains("://") || url.contains("::") {
        return Err(Error::Invalid(format!(
            "refusing unsupported promisor remote protocol: `{}`",
            clip(url, 120)
        )));
    }
    let bytes = url.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return Ok(HydrateProtocol::File);
    }
    if let Some((left, right)) = url.split_once(':')
        && !left.contains(['/', '\\'])
    {
        if left.is_empty()
            || right.is_empty()
            || right.starts_with('-')
            || url.chars().any(char::is_whitespace)
            || has_dash_ssh_authority(left)
        {
            return Err(Error::Invalid(format!(
                "refusing unsafe SCP promisor remote URL: `{}`",
                clip(url, 120)
            )));
        }
        return Ok(HydrateProtocol::Ssh);
    }
    Ok(HydrateProtocol::File)
}

/// Whether a repository-scoped config key overrides a git transport or
/// credential helper and must block explicit partial-clone hydration.
fn is_forbidden_hydrate_config(key: &str) -> bool {
    let Some((section, sub, name)) = split_config_key(key) else {
        return false;
    };
    let section = section.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    matches!(
        (section.as_str(), sub.is_some(), name.as_str()),
        ("remote", true, "uploadpack")
            | ("core", false, "sshcommand" | "gitproxy")
            | ("protocol", _, "allow")
            | ("url", true, "insteadof" | "pushinsteadof")
            | ("credential", _, _)
    )
}

/// Extracts `(primary_promisor_remote, partial_filter)` from repo-scoped
/// config entries (last-value-wins, matching git).
fn parse_promisor_config(entries: &[(String, String)]) -> (Option<String>, Option<String>) {
    let mut ext_promisor: Option<String> = None;
    let mut promisor_order: Vec<String> = Vec::new();
    let mut promisor_state: HashMap<String, bool> = HashMap::new();
    let mut filters: HashMap<String, String> = HashMap::new();
    for (key, value) in entries {
        if key.eq_ignore_ascii_case("extensions.partialclone") {
            let v = value.trim();
            ext_promisor = (!v.is_empty()).then(|| v.to_owned());
            continue;
        }
        if let Some((section, Some(remote), name)) = split_config_key(key)
            && section.eq_ignore_ascii_case("remote")
        {
            if name.eq_ignore_ascii_case("promisor") {
                if !promisor_state.contains_key(remote) {
                    promisor_order.push(remote.to_owned());
                }
                promisor_state.insert(remote.to_owned(), is_git_true(value));
            } else if name.eq_ignore_ascii_case("partialclonefilter") {
                let v = value.trim();
                if v.is_empty() {
                    filters.remove(remote);
                } else {
                    filters.insert(remote.to_owned(), v.to_owned());
                }
            }
        }
    }
    let active: Vec<String> = promisor_order
        .into_iter()
        .filter(|r| promisor_state.get(r).copied() == Some(true))
        .collect();
    let primary = ext_promisor.or_else(|| active.first().cloned());
    let filter = primary
        .as_deref()
        .and_then(|r| filters.get(r).cloned())
        .or_else(|| active.iter().find_map(|r| filters.get(r).cloned()));
    (primary, filter)
}

/// Default limit on one git call.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Default limit on one call's standard output.
pub const DEFAULT_MAX_OUTPUT: usize = 256 << 20;

/// A full commit or object id, SHA-1 (40 hex) or SHA-256 (64 hex), lowercase.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Oid(String);

impl Oid {
    /// Parses a full hex object id.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if (s.len() == 40 || s.len() == 64)
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(s.to_owned()))
        } else {
            Err(Error::Invalid(format!(
                "not a full object id: `{}`",
                clip(s, 80)
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first eight hex digits.
    pub fn short(&self) -> &str {
        &self.0[..8]
    }

    /// The all-zero id of the same length (`update-ref`'s "must not exist").
    #[must_use]
    pub fn zero_like(&self) -> Self {
        Self("0".repeat(self.0.len()))
    }
}

impl TryFrom<String> for Oid {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        Self::parse(&s)
    }
}

impl From<Oid> for String {
    fn from(o: Oid) -> Self {
        o.0
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({})", self.short())
    }
}

/// Who the commits this crate makes are by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    pub email: String,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            name: "gitgo-merge".into(),
            email: "merge@gitgo.dev".into(),
        }
    }
}

/// What one git call left behind.
#[derive(Debug, Clone)]
pub struct Output {
    /// Exit code; `None` when killed by a signal.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Standard output as UTF-8 (lossy), trimmed.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }
}

/// Per-call options beyond the arguments.
#[derive(Debug, Default, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-call switches, each off by default"
)]
pub struct Opts<'a> {
    /// Bytes written to standard input.
    pub stdin: Option<&'a [u8]>,
    /// Extra environment, after the hardening (so it can override it).
    pub env: Vec<(&'a str, String)>,
    /// Run in this directory instead of the repository's.
    pub cwd: Option<&'a Path>,
    /// Read attributes from the empty tree (merges and diffs).
    pub no_attributes: bool,
    /// Commit identity and dates come from [`Repo::identity`].
    pub identity: bool,
    /// Extra `-c key=value` pins after the defaults.
    pub config: Vec<String>,
    /// Timeout for this call instead of the repository's.
    pub timeout: Option<Duration>,
    /// Run as the user's own git would: their config (clean/smudge filters,
    /// LFS, line endings) and environment, minus every `GIT_*` variable;
    /// hooks stay off. Only for checkouts whose files a person or a check
    /// uses: there a file must be what `git checkout` would write.
    pub user_config: bool,
    /// Read `:(...)` pathspec magic instead of taking every pathspec
    /// literally. Only for pathspecs this crate builds, each marked
    /// `literal` itself.
    pub pathspec_magic: bool,
}

impl<'a> Opts<'a> {
    /// Options that point git at a private index file without reading the
    /// repository's config or `.gitattributes` (so `write-tree` and index
    /// plumbing never run a repository's clean filter).
    pub fn index(env: &[(&'a str, String)], stdin: Option<&'a [u8]>) -> Self {
        Self {
            stdin,
            env: env.to_vec(),
            no_attributes: true,
            ..Self::default()
        }
    }
}

/// An open repository: a checkout, a linked worktree or a bare repository.
#[derive(Debug, Clone)]
pub struct Repo {
    /// Where git runs: the working tree's top, or the git dir when bare.
    dir: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
    bare: bool,
    empty_tree: Oid,
    hex_len: usize,
    timeout: Duration,
    max_output: usize,
    identity: Identity,
    /// A repository another user owns that the user's own git trusts
    /// (`safe.directory` in their config, which every call here ignores):
    /// trusted by path for each call.
    trusted: Option<String>,
    /// Every call names the git directory (`GIT_DIR`) and the working tree
    /// (`GIT_WORK_TREE`): git never finds them itself, so neither a `.git`
    /// file nor `core.worktree` sends it to another repository or folder.
    /// Off only while [`Repo::open`] finds them.
    explicit: bool,
    /// A check clone this crate made and wrote the config of
    /// ([`Repo::check_clone`]): its config is not read against the allow
    /// list, which is for the repository's own.
    own_clone: bool,
    /// More `-c` pins on every call: the switches a read-only open sets
    /// for the repository's own filter drivers ([`Repo::open_read_only`]).
    pins: Vec<String>,
    /// The index file git named for this run ([`Repo::with_index_file`]):
    /// a pre-commit hook for `git commit -a` gets a temporary one.
    index_file: Option<PathBuf>,
}

impl Repo {
    /// Opens the repository that contains `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with(path.as_ref(), false)
    }

    /// Opens the repository that contains `path` only to read it, as
    /// `gitgo check` does: nothing merges, checks out, fetches or pushes.
    /// As [`Repo::open`], but config keys only such commands read
    /// ([`inert_when_reading`]) are let through, and the repository's
    /// `filter.<name>` drivers are pinned off on every call. Any other key
    /// off the allow list still refuses it.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with(path.as_ref(), true)
    }

    fn open_with(path: &Path, read_only: bool) -> Result<Self, Error> {
        // Before any git runs: a `git` resolved inside the checkout is the
        // branch's.
        git_program()?;
        if let Some(top) = enclosing_checkout(path) {
            refuse_programs_inside(&top)?;
        }
        check_git_version()?;
        let mut repo = Self::probe_open(path)?;
        repo.verify_open(path, read_only)?;
        // The empty tree's id depends on the object format.
        let empty = repo.ok_with(
            &["hash-object", "-t", "tree", "--stdin"],
            &Opts {
                stdin: Some(b""),
                ..Opts::default()
            },
        )?;
        repo.empty_tree = Oid::parse(&String::from_utf8_lossy(&empty))?;
        Ok(repo)
    }

    /// Discovers git directories, bareness, object format and toplevel for `path`.
    fn probe_open(path: &Path) -> Result<Self, Error> {
        let mut probe = Self {
            dir: path.to_path_buf(),
            git_dir: PathBuf::new(),
            common_dir: PathBuf::new(),
            bare: false,
            empty_tree: Oid("4b825dc642cb6eb9a060e54bf8d69288fbee4904".into()),
            hex_len: 40,
            timeout: DEFAULT_TIMEOUT,
            max_output: DEFAULT_MAX_OUTPUT,
            identity: Identity::default(),
            trusted: None,
            explicit: false,
            own_clone: false,
            pins: Vec::new(),
            index_file: None,
        };
        let query = [
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--is-bare-repository",
            "--show-object-format",
        ];
        let mut found = probe.run(&query)?;
        if !found.success() && found.stderr.contains("dubious ownership") {
            // Git names the path to trust; trusted only when the user's own
            // git, with their config, opens the repository.
            let named = found.stderr.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("git config --global --add safe.directory ")
                    .map(|p| p.trim().trim_matches('\'').to_owned())
            });
            let theirs = probe.spawn_as_user(
                &["rev-parse", "--git-dir"],
                &Opts {
                    config: vec![
                        "core.attributesFile=/dev/null".into(),
                        "core.pager=cat".into(),
                    ],
                    ..Opts::default()
                },
            )?;
            match named {
                Some(p) if theirs.success() => {
                    probe.trusted = Some(p);
                    found = probe.run(&query)?;
                }
                Some(p) => {
                    return Err(Error::Invalid(format!(
                        "git does not trust {}: another user owns it. If you work in it, trust it with: git config --global --add safe.directory {p}",
                        path.display()
                    )));
                }
                None => {}
            }
        }
        let out = if found.success() {
            found.stdout
        } else if found.stderr.contains("safe.bareRepository") {
            probe.bare_at(path, &query)?
        } else {
            return Err(Error::Git(format!(
                "git rev-parse failed ({}): {}",
                found
                    .code
                    .map_or_else(|| "killed".into(), |c| c.to_string()),
                clip(found.stderr.trim(), 400)
            )));
        };
        let text = String::from_utf8_lossy(&out);
        let lines: Vec<&str> = text.lines().collect();
        let [git_dir, common_dir, bare, format] = lines[..] else {
            return Err(Error::Git(format!(
                "unexpected `git rev-parse` output in {}",
                path.display()
            )));
        };
        let bare = bare == "true";
        let hex_len = match format {
            "sha1" => 40,
            "sha256" => 64,
            other => return Err(Error::Git(format!("unsupported object format `{other}`"))),
        };
        let dir = if bare {
            PathBuf::from(git_dir)
        } else {
            let top = probe.ok(&["rev-parse", "--show-toplevel"])?;
            PathBuf::from(String::from_utf8_lossy(&top).trim())
        };
        Ok(Self {
            dir,
            git_dir: PathBuf::from(git_dir),
            common_dir: PathBuf::from(common_dir),
            bare,
            hex_len,
            ..probe
        })
    }

    /// Validates repository config, bareness, checkout containment and binary
    /// paths before enabling explicit `GIT_DIR`/`GIT_WORK_TREE` pinning.
    fn verify_open(&mut self, path: &Path, read_only: bool) -> Result<(), Error> {
        let (tail, instead) = if read_only {
            (
                "gitgo check does not run git in this repository",
                "check the files without git: gitgo check --full",
            )
        } else {
            (
                "The merge tools do not run in this repository",
                "merge by hand",
            )
        };
        // The repository's own config decides what git runs in it: only
        // settings known to start no program are let through, and
        // `core.worktree` (it chose `dir` above) never is unless it is a
        // verified submodule back-pointer to its own checkout.
        let checked = if read_only {
            let mut pins = Vec::new();
            let checked = self.config_check_with(&Opts::default(), Some(&mut pins));
            self.pins = pins;
            checked
        } else {
            self.config_check(&Opts::default())
        };
        match checked {
            Checked::Checked(None) => {}
            Checked::Checked(Some(why)) if read_only => {
                return Err(Error::Invalid(format!("{}: {why}", path.display())));
            }
            Checked::Checked(Some(why)) | Checked::NotChecked(why) => {
                return Err(Error::Invalid(format!("{}: {why}. {tail}", path.display())));
            }
        }
        if !self.bare && !inside_any(path, std::slice::from_ref(&self.dir)) {
            return Err(Error::Invalid(format!(
                "{}: git works on {} instead (`core.worktree` or a `.git` file that points elsewhere). {tail}",
                path.display(),
                self.dir.display()
            )));
        }
        // `core.bare` set in a checkout's `.git`: git would take the
        // checkout for a bare repository, and move its target under it.
        if self.bare && self.git_dir.file_name().is_some_and(|n| n == ".git") {
            return Err(Error::Invalid(format!(
                "{}: `core.bare` is true in {}, a checkout's git directory; set it to false, or {instead}",
                path.display(),
                self.git_dir.join("config").display()
            )));
        }
        self.explicit = true;
        // Every checkout of the repository, now that git cannot be sent
        // elsewhere: none may hold a program this crate runs.
        if !self.bare {
            refuse_programs_inside(&self.dir)?;
        }
        for wt in self.worktree_paths()? {
            refuse_programs_inside(&wt)?;
        }
        Ok(())
    }

    /// `query` on the bare repository at `path` itself, named explicitly.
    /// Refused when `path` is inside another repository's working tree.
    fn bare_at(&self, path: &Path, query: &[&str]) -> Result<Vec<u8>, Error> {
        let abs = std::fs::canonicalize(path)
            .map_err(|e| Error::Git(format!("cannot open {}: {e}", path.display())))?;
        if let Some(parent) = abs.parent() {
            let inside = self.run_with(
                &["rev-parse", "--is-inside-work-tree"],
                &Opts {
                    cwd: Some(parent),
                    ..Opts::default()
                },
            )?;
            if inside.success() && inside.text() == "true" {
                return Err(Error::Invalid(format!(
                    "{} is a bare repository inside another repository's checkout; \
                     GitGo does not run git in it (its config could run code)",
                    path.display()
                )));
            }
        }
        self.ok_with(
            query,
            &Opts {
                env: vec![("GIT_DIR", ".".into())],
                ..Opts::default()
            },
        )
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// The directory shared by every worktree of the repository.
    pub fn common_dir(&self) -> &Path {
        &self.common_dir
    }

    pub fn is_bare(&self) -> bool {
        self.bare
    }

    /// A shallow clone: history stops early, so merge bases may be missing
    /// (CI checkouts default to depth 1).
    pub fn is_shallow(&self) -> bool {
        self.text(&["rev-parse", "--is-shallow-repository"])
            .is_ok_and(|s| s == "true")
    }

    /// Read-only inspection of repository capabilities (partial clone, shallow
    /// history, and colocated Jujutsu). Never performs network I/O or triggers
    /// a lazy promisor fetch.
    #[must_use]
    pub fn capabilities(&self) -> RepoCapabilities {
        let is_regular_file = |p: PathBuf| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
        let shallow = is_regular_file(self.common_dir.join("shallow"))
            || is_regular_file(self.git_dir.join("shallow"));
        let is_real_dir = |p: PathBuf| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
        let jj_colocated = (!self.bare && is_real_dir(self.dir.join(".jj")))
            || (self.common_dir.file_name().is_some_and(|n| n == ".git")
                && self
                    .common_dir
                    .parent()
                    .is_some_and(|parent| is_real_dir(parent.join(".jj"))));
        let (partial_clone, partial_filter) =
            self.read_repo_config_snapshot()
                .map_or((false, None), |snap| {
                    let (promisor, filter) = parse_promisor_config(&snap.repo_entries);
                    (promisor.is_some(), filter)
                });
        RepoCapabilities {
            partial_clone,
            partial_filter,
            shallow,
            jj_colocated,
        }
    }

    /// Reads repository-scoped config entries (and non-repository machine
    /// credential helpers) via the hardened config reader without running any
    /// repository program or network transport.
    fn read_repo_config_snapshot(&self) -> Result<RepoConfigSnapshot, Error> {
        let out = self.read_config(
            &[
                "--list",
                "--show-scope",
                "--show-origin",
                "-z",
                "--includes",
            ],
            &Opts::default(),
        )?;
        if !out.success() {
            return Err(Error::Git(format!(
                "git config failed ({}): {}",
                out.code.map_or_else(|| "killed".into(), |c| c.to_string()),
                clip(out.stderr.trim(), 300)
            )));
        }
        let places = [
            self.git_dir.clone(),
            self.common_dir.clone(),
            self.dir.clone(),
        ];
        let text = String::from_utf8_lossy(&out.stdout);
        let mut repo_entries = Vec::new();
        let mut machine_credential_helpers = Vec::new();
        if !text.is_empty() {
            let fields: Vec<&str> = text
                .strip_suffix('\0')
                .unwrap_or(&text)
                .split('\0')
                .collect();
            for rec in fields.chunks(3) {
                let [scope, origin, entry] = rec else {
                    continue;
                };
                let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
                if repo_scoped(scope, origin, &self.dir, &places) {
                    repo_entries.push((key.to_owned(), value.to_owned()));
                } else if users_own(scope, origin, &self.dir, &places)
                    && let Some((section, _, name)) = split_config_key(key)
                    && section.eq_ignore_ascii_case("credential")
                    && name.eq_ignore_ascii_case("helper")
                    && !key.contains('=')
                {
                    machine_credential_helpers.push(format!("{key}={value}"));
                }
            }
        }
        Ok(RepoConfigSnapshot {
            repo_entries,
            machine_credential_helpers,
        })
    }

    /// Explicitly hydrates missing promisor objects needed to merge and check
    /// `heads` against `target` in a partial clone.
    ///
    /// Returns `Ok(0)` immediately for non-partial clones or when all required
    /// objects are already present. Before any fetch, strictly validates the
    /// repository config allow-list, forbids repo-local transport overrides
    /// (`remote.<name>.uploadpack`, `core.sshCommand`, `core.gitProxy`,
    /// `protocol.*.allow`), validates the promisor remote URL, collects missing
    /// object OIDs with `GIT_NO_LAZY_FETCH=1`, and fetches only those exact
    /// OIDs (capped at [`MAX_HYDRATE_OBJECTS`]) with safe protocol and
    /// upload-pack pins.
    pub fn hydrate_partial_for_commits(&self, target: &Oid, heads: &[Oid]) -> Result<usize, Error> {
        if heads.is_empty() {
            return Ok(0);
        }
        let snapshot = self.read_repo_config_snapshot()?;
        let (Some(remote), _) = parse_promisor_config(&snapshot.repo_entries) else {
            return Ok(0);
        };
        if let Some((bad_key, _)) = snapshot
            .repo_entries
            .iter()
            .find(|(k, _)| is_forbidden_hydrate_config(k))
        {
            return Err(Error::Invalid(format!(
                "refusing to hydrate partial clone: `{}` is set in repository config",
                crate::one_line(bad_key)
            )));
        }
        match self.config_check(&Opts::default()) {
            Checked::Checked(None) => {}
            Checked::Checked(Some(why)) | Checked::NotChecked(why) => {
                return Err(Error::Invalid(format!(
                    "refusing to hydrate partial clone: {why}"
                )));
            }
        }
        if remote.is_empty()
            || remote.starts_with('-')
            || remote.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::Invalid(format!(
                "refusing unsafe promisor remote name: `{}`",
                clip(&remote, 80)
            )));
        }
        let mut remote_url: Option<&str> = None;
        for (key, value) in &snapshot.repo_entries {
            if let Some((section, Some(sub), name)) = split_config_key(key)
                && section.eq_ignore_ascii_case("remote")
                && sub == remote
                && name.eq_ignore_ascii_case("url")
            {
                remote_url = Some(value.as_str());
            }
        }
        let url = remote_url.ok_or_else(|| {
            Error::Invalid(format!("promisor remote `{remote}` has no URL configured"))
        })?;
        let proto = validate_hydrate_remote_url(url)?;

        let mut total_hydrated = 0usize;
        for _pass in 0..2 {
            let remaining = MAX_HYDRATE_OBJECTS.saturating_sub(total_hydrated);
            if remaining == 0 {
                break;
            }
            let missing = self.collect_missing_objects(target, heads, remaining)?;
            if missing.is_empty() {
                break;
            }
            self.run_hydrate_fetch(
                &remote,
                proto,
                &missing,
                &snapshot.machine_credential_helpers,
            )?;
            let refs: Vec<&Oid> = missing.iter().collect();
            let sizes = self.object_sizes(&refs)?;
            let mut fetched_now = 0usize;
            let mut fetched_non_blob = false;
            for (kind, _) in sizes.into_iter().flatten() {
                fetched_now += 1;
                if kind != "blob" {
                    fetched_non_blob = true;
                }
            }
            total_hydrated += fetched_now;
            if fetched_now == 0 || !fetched_non_blob {
                break;
            }
        }
        Ok(total_hydrated)
    }

    /// Collects deduplicated missing object OIDs needed to merge and gate
    /// `heads` against `target` (never triggers lazy fetch), capped at `limit`.
    fn collect_missing_objects(
        &self,
        target: &Oid,
        heads: &[Oid],
        limit: usize,
    ) -> Result<Vec<Oid>, Error> {
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut missing: Vec<Oid> = Vec::new();
        let exclude_target = format!("^{target}");
        for chunk in heads.chunks(100) {
            if missing.len() >= limit {
                break;
            }
            let mut args: Vec<&str> = Vec::with_capacity(chunk.len() + 5);
            args.extend_from_slice(&[
                "rev-list",
                "--objects",
                "--missing=print",
                "--end-of-options",
            ]);
            for h in chunk {
                args.push(h.as_str());
            }
            args.push(&exclude_target);
            let out = self.ok(&args)?;
            for line in String::from_utf8_lossy(&out).lines() {
                if let Some(rest) = line.strip_prefix('?')
                    && let Some(token) = rest.split_whitespace().next()
                    && let Ok(oid) = Oid::parse(token)
                    && seen.insert(oid.clone())
                {
                    missing.push(oid);
                    if missing.len() >= limit {
                        break;
                    }
                }
            }
        }
        if missing.len() >= limit {
            return Ok(missing);
        }
        // Also probe merge-base and target blob OIDs for files changed on each
        // branch so 3-way `merge-tree`, `gate`, `sides`, and `drop` have base
        // and target blobs without hydrating unrelated files in `target`.
        let zero = target.zero_like();
        let mut probe_seen: HashSet<Oid> = HashSet::new();
        let mut probe: Vec<Oid> = Vec::new();
        let mut queue_diff = |changes: Vec<Change>| {
            for c in changes {
                if c.status != 'A'
                    && (c.old_mode.starts_with("100") || c.old_mode == "120000")
                    && c.old_oid != zero
                    && !seen.contains(&c.old_oid)
                    && probe_seen.insert(c.old_oid.clone())
                {
                    probe.push(c.old_oid);
                }
                if c.status != 'D'
                    && (c.new_mode.starts_with("100") || c.new_mode == "120000")
                    && c.new_oid != zero
                    && !seen.contains(&c.new_oid)
                    && probe_seen.insert(c.new_oid.clone())
                {
                    probe.push(c.new_oid);
                }
            }
        };
        for h in heads {
            if let Ok(changes) = self.diff_tree(target, h) {
                queue_diff(changes);
            }
            if let Ok(bases) = self.merge_bases(target, h) {
                for base in bases {
                    if base != *target
                        && let Ok(changes) = self.diff_tree(&base, h)
                    {
                        queue_diff(changes);
                    }
                }
            }
        }
        if !probe.is_empty() {
            let refs: Vec<&Oid> = probe.iter().collect();
            let sizes = self.object_sizes(&refs)?;
            for (oid, size) in probe.into_iter().zip(sizes) {
                if size.is_none() && seen.insert(oid.clone()) {
                    missing.push(oid);
                    if missing.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(missing)
    }

    /// Runs a hardened `git fetch` of ONLY the explicit `oids` from `remote`
    /// using the single validated `proto`. Keeps `GIT_NO_LAZY_FETCH=1`,
    /// disables hooks/submodules/tags/auto-maintenance, pins `uploadpack` and
    /// `sshCommand`, and enforces `self.timeout`.
    fn run_hydrate_fetch(
        &self,
        remote: &str,
        proto: HydrateProtocol,
        oids: &[Oid],
        machine_credential_helpers: &[String],
    ) -> Result<(), Error> {
        let mut stdin = String::with_capacity(oids.len() * (self.hex_len + 1));
        for oid in oids {
            stdin.push_str(oid.as_str());
            stdin.push('\n');
        }
        let mut cmd = Command::new(git_program()?);
        apply_hydrate_env(&mut cmd, proto);
        if self.explicit {
            cmd.env("GIT_DIR", &self.git_dir);
            if !self.bare {
                cmd.env("GIT_WORK_TREE", &self.dir);
            }
        }
        cmd.arg("--no-pager");
        if let Some(p) = &self.trusted {
            cmd.arg("-c").arg(format!("safe.directory={p}"));
        }
        for pin in PINS.iter().chain(NO_SIGNING).chain(NO_TRANSPORT) {
            cmd.arg("-c").arg(pin);
        }
        cmd.arg("-c")
            .arg(proto.allow_pin())
            .arg("-c")
            .arg("core.sshCommand=ssh")
            .arg("-c")
            .arg("core.gitProxy=")
            .arg("-c")
            .arg(format!("remote.{remote}.uploadpack=git-upload-pack"))
            .arg("-c")
            .arg("credential.helper=");
        if matches!(proto, HydrateProtocol::Https) {
            for helper in machine_credential_helpers {
                cmd.arg("-c").arg(helper);
            }
        }
        cmd.args([
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-recurse-submodules",
            "--upload-pack=git-upload-pack",
            "--stdin",
            "--end-of-options",
            remote,
        ])
        .current_dir(&self.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .map_err(|e| Error::Git(format!("cannot run git fetch: {e}")))?;
        let out =
            collect(child, Some(stdin.as_bytes()), self.timeout, self.max_output).map_err(|e| {
                match e {
                    Error::Timeout(_) => {
                        Error::Timeout(format!("git fetch hydrate ({}s)", self.timeout.as_secs()))
                    }
                    other => other,
                }
            })?;
        if !out.success() {
            return Err(Error::Git(format!(
                "git fetch hydrate from `{remote}` failed ({}): {}",
                out.code.map_or_else(|| "killed".into(), |c| c.to_string()),
                clip(out.stderr.trim(), 400)
            )));
        }
        Ok(())
    }

    pub fn empty_tree(&self) -> &Oid {
        &self.empty_tree
    }

    pub fn hex_len(&self) -> usize {
        self.hex_len
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    #[must_use]
    pub fn with_identity(mut self, identity: Identity) -> Self {
        self.identity = identity;
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads and writes the index at `path` instead of the repository's
    /// own, as git does with `GIT_INDEX_FILE` set: a pre-commit hook for
    /// `git commit -a` or `git commit <path>` gets a temporary index, and
    /// the staged changes are only there. `path` should be absolute.
    #[must_use]
    pub fn with_index_file(mut self, path: PathBuf) -> Self {
        self.index_file = Some(path);
        self
    }

    /// The checkout of this repository at `wt`, as `git worktree list`
    /// reports it, with git told its git directory and working tree on
    /// every call. The git directory is proven both ways: the
    /// repository's own for the main worktree (`wt/.git` is it), or
    /// `worktrees/<id>` for a linked one (`wt/.git` names it, and its
    /// `gitdir` names `wt/.git`). And git, finding them itself in `wt`,
    /// must find `wt`: `core.worktree` or a `.git` file pointing elsewhere
    /// would otherwise send each look and write to another folder. Why not,
    /// as a clause for the person, when it cannot be proven.
    pub(crate) fn worktree(&self, wt: &Path) -> Result<Self, String> {
        let dot_git = wt.join(".git");
        let worktrees = self.common_dir.join("worktrees");
        let git_dir = if same_place(&dot_git, &self.common_dir) && self.common_dir.is_dir() {
            self.common_dir.clone()
        } else {
            let named = std::fs::symlink_metadata(&dot_git)
                .ok()
                .filter(std::fs::Metadata::is_file)
                .and_then(|_| std::fs::read_to_string(&dot_git).ok())
                .and_then(|s| s.strip_prefix("gitdir:").map(|p| wt.join(p.trim())));
            let Some(admin) = named else {
                return Err(format!(
                    "{} is not the repository's git directory nor a file naming a worktree of it",
                    dot_git.display()
                ));
            };
            // A submodule checkout's `.git` file points directly at its
            // own common git dir (`.git/modules/<name>`), with no `gitdir`
            // back-pointer file.
            let is_submodule_main = same_place(&admin, &self.common_dir)
                && self.common_dir.is_dir()
                && admin.join("gitdir").symlink_metadata().is_err();
            if !is_submodule_main {
                let back = std::fs::read_to_string(admin.join("gitdir"))
                    .ok()
                    .map(|s| admin.join(s.trim()));
                let inside = admin
                    .parent()
                    .is_some_and(|parent| same_place(parent, &worktrees));
                if !inside || !back.is_some_and(|b| same_place(&b, &dot_git)) {
                    return Err(format!(
                        "{} names {}, which is not a worktree record of this repository that names it back",
                        dot_git.display(),
                        admin.display()
                    ));
                }
            }
            admin
        };
        let found = Self {
            dir: wt.to_path_buf(),
            explicit: false,
            ..self.clone()
        };
        let top = found
            .run(&["rev-parse", "--path-format=absolute", "--show-toplevel"])
            .map_err(|e| format!("git cannot read it ({e})"))?;
        if !top.success() || !same_place(Path::new(&top.text()), wt) {
            return Err(format!(
                "git there works on {} instead (`core.worktree`, or a `.git` that points elsewhere)",
                if top.success() {
                    top.text()
                } else {
                    clip(top.stderr.trim(), 150)
                }
            ));
        }
        Ok(Self {
            dir: wt.to_path_buf(),
            git_dir,
            bare: false,
            explicit: true,
            own_clone: false,
            index_file: None,
            ..self.clone()
        })
    }

    /// A check clone this crate makes and owns at `dir` (its own
    /// repository in `dir/.git`, borrowing this one's objects), named
    /// explicitly on every call. Its config is the crate's (rewritten before
    /// each use), so it is not read against the allow list.
    pub(crate) fn check_clone(&self, dir: &Path) -> Self {
        let git_dir = dir.join(".git");
        Self {
            dir: dir.to_path_buf(),
            common_dir: git_dir.clone(),
            git_dir,
            bare: false,
            trusted: None,
            explicit: true,
            own_clone: true,
            index_file: None,
            ..self.clone()
        }
    }

    /// A clone of this handle with `explicit` cleared so git discovers its
    /// `.git` directory from `self.dir` instead of using a pinned `GIT_DIR`.
    pub(crate) fn discovering(&self) -> Self {
        Self {
            explicit: false,
            ..self.clone()
        }
    }

    /// The paths of every registered worktree, as git prints them.
    fn worktree_paths(&self) -> Result<Vec<PathBuf>, Error> {
        let out = self.ok(&["worktree", "list", "--porcelain", "-z"])?;
        Ok(out
            .split(|b| *b == 0)
            .filter_map(|f| f.strip_prefix(b"worktree "))
            .map(|p| PathBuf::from(String::from_utf8_lossy(p).into_owned()))
            .collect())
    }

    /// Runs `git config <args>` with the user's config scope (system, global,
    /// local, worktree, includes) and every safety pin so no external program
    /// (pager, hook, fsmonitor, attribute filter, signing, or transport) can
    /// execute. Used by [`Repo::config_check`] and read-only config lookups
    /// (`core.hooksPath`, `core.excludesFile`).
    pub(crate) fn read_config(&self, args: &[&str], opts: &Opts<'_>) -> Result<Output, Error> {
        let small = Self {
            max_output: CONFIG_CAP,
            ..self.clone()
        };
        let mut env = Vec::new();
        if !self.git_dir.as_os_str().is_empty() {
            env.push(("GIT_DIR", self.git_dir.to_string_lossy().into_owned()));
        }
        env.extend(opts.env.iter().cloned());
        let read = Opts {
            env,
            cwd: opts.cwd,
            timeout: Some(CONFIG_READ_TIME),
            config: vec![
                "core.attributesFile=/dev/null".into(),
                "core.pager=cat".into(),
                "pager.config=false".into(),
            ],
            ..Opts::default()
        };
        let mut cmd_args = Vec::with_capacity(args.len() + 1);
        cmd_args.push("config");
        cmd_args.extend_from_slice(args);
        small.spawn_as_user(&cmd_args, &read)
    }

    /// Whether the repository's own config (its `local` and `worktree`
    /// scopes, as git run with `opts` here reads it, includes followed)
    /// lets git run: `Checked(None)` when every key is on the allow list;
    /// `Checked(Some(why))` naming the first that is not (or a
    /// `core.worktree` anywhere other than a verified submodule back-pointer);
    /// `NotChecked` when the config could not be read whole (an error, a
    /// timeout, more than [`CONFIG_CAP`]). The read itself runs nothing: no
    /// pager, hooks, fsmonitor or attributes, and with the hardened
    /// environment of [`Repo::run_as_user`].
    pub fn config_check(&self, opts: &Opts<'_>) -> Checked<Option<String>> {
        self.config_check_with(opts, None)
    }

    /// [`Repo::config_check`]; with `read_only`, as [`config_scan`] reads it.
    fn config_check_with(
        &self,
        opts: &Opts<'_>,
        read_only: Option<&mut Vec<String>>,
    ) -> Checked<Option<String>> {
        let dir = opts.cwd.unwrap_or(&self.dir);
        match self.read_config(
            &[
                "--list",
                "--show-scope",
                "--show-origin",
                "-z",
                "--includes",
            ],
            opts,
        ) {
            Err(e) => Checked::not_checked(format!(
                "its git config could not be read: {}",
                clip(&e.to_string(), 200)
            )),
            Ok(out) if !out.success() => Checked::not_checked(format!(
                "its git config could not be read: {}",
                clip(out.stderr.trim(), 200)
            )),
            Ok(out) => {
                let places = [
                    self.git_dir.clone(),
                    self.common_dir.clone(),
                    dir.to_path_buf(),
                ];
                Checked::Checked(config_scan(
                    &out.stdout,
                    dir,
                    &places,
                    &test_filter(&self.common_dir),
                    read_only,
                ))
            }
        }
    }

    /// Runs git and returns whatever it left, whatever the exit code.
    pub fn run_with(&self, args: &[&str], opts: &Opts<'_>) -> Result<Output, Error> {
        if opts.user_config {
            return self.run_as_user(args, opts);
        }
        let mut cmd = Command::new(git_program()?);
        cmd.env_clear();
        for key in KEEP_ENV {
            if let Some(v) = std::env::var_os(key) {
                if *key == "PATH" {
                    if let Some(path) = absolute_path_var(&v) {
                        cmd.env("PATH", path);
                    }
                } else {
                    cmd.env(key, v);
                }
            }
        }
        cmd.env("LC_ALL", "C")
            .env("LANG", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("GIT_EDITOR", "true")
            .env("GIT_PAGER", "cat")
            .env("GIT_ADVICE", "0")
            // No lazy fetch of a missing object from a partial clone's
            // promisor remote: it runs the command the repository's own
            // config names (`remote.<name>.uploadpack`, `core.sshCommand`),
            // which no pin above reaches. A blobless clone's merge then needs
            // its objects fetched first. Git 2.44+ and the May 2024 security
            // releases (2.39.4+) read it; [`NO_TRANSPORT`] stops it on the
            // others.
            .env("GIT_NO_LAZY_FETCH", "1");
        if self.explicit {
            cmd.env("GIT_DIR", &self.git_dir);
            if !self.bare && !opts.no_attributes {
                cmd.env("GIT_WORK_TREE", &self.dir);
                if let Some(index) = &self.index_file {
                    cmd.env("GIT_INDEX_FILE", index);
                }
            }
        } else if self.bare && opts.cwd.is_none() && self.dir == self.git_dir {
            // `safe.bareRepository=explicit`: a bare repository by name only.
            cmd.env("GIT_DIR", &self.git_dir);
        }
        if opts.no_attributes {
            // No config or `info/attributes` of the repository: only its
            // objects (and its shallow boundary, so history ends where the
            // repository's does).
            cmd.env("GIT_DIR", plain_git_dir(self.hex_len)?)
                .env("GIT_OBJECT_DIRECTORY", self.common_dir.join("objects"))
                .env("GIT_ATTR_NOSYSTEM", "1");
            let shallow = self.common_dir.join("shallow");
            if shallow.is_file() {
                cmd.env("GIT_SHALLOW_FILE", shallow);
            }
            cmd.env("GIT_ATTR_SOURCE", self.empty_tree.as_str());
        }
        if opts.identity {
            cmd.env("GIT_AUTHOR_NAME", &self.identity.name)
                .env("GIT_AUTHOR_EMAIL", &self.identity.email)
                .env("GIT_COMMITTER_NAME", &self.identity.name)
                .env("GIT_COMMITTER_EMAIL", &self.identity.email);
        }
        for (k, v) in &opts.env {
            cmd.env(k, v);
        }
        cmd.arg("--no-pager");
        if let Some(p) = &self.trusted {
            cmd.arg("-c").arg(format!("safe.directory={p}"));
        }
        if !opts.pathspec_magic {
            cmd.arg("--literal-pathspecs");
        }
        for pin in PINS
            .iter()
            .chain(NO_SIGNING)
            .chain(NO_TRANSPORT)
            .map(|s| (*s).to_owned())
            .chain(self.pins.iter().cloned())
            .chain(opts.config.iter().cloned())
        {
            cmd.arg("-c").arg(pin);
        }
        cmd.args(args)
            .current_dir(opts.cwd.unwrap_or(&self.dir))
            .stdin(if opts.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            // Its own group, so a timeout reaches the filters it started.
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .map_err(|e| Error::Git(format!("cannot run git: {e}")))?;
        let timeout = opts.timeout.unwrap_or(self.timeout);
        collect(child, opts.stdin, timeout, self.max_output).map_err(|e| match e {
            Error::Timeout(_) => {
                Error::Timeout(format!("git {} ({}s)", first(args), timeout.as_secs()))
            }
            other => other,
        })
    }

    /// Runs git as the user's own would ([`Opts::user_config`]), once the
    /// repository's config there passes [`Repo::config_check`]: a call
    /// cannot skip it. A check clone's config is this crate's own.
    fn run_as_user(&self, args: &[&str], opts: &Opts<'_>) -> Result<Output, Error> {
        if !self.own_clone {
            match self.config_check(opts) {
                Checked::Checked(None) => {}
                Checked::Checked(Some(why)) | Checked::NotChecked(why) => {
                    return Err(Error::Invalid(format!(
                        "git did not run in {}: {why}",
                        opts.cwd.unwrap_or(&self.dir).display()
                    )));
                }
            }
        }
        self.spawn_as_user(args, opts)
    }

    /// [`Repo::run_as_user`] without the config check: for that check's
    /// own read, which runs nothing.
    fn spawn_as_user(&self, args: &[&str], opts: &Opts<'_>) -> Result<Output, Error> {
        let mut cmd = Command::new(git_program()?);
        // Keep where the user's config lives (`GIT_CONFIG_GLOBAL` and the
        // like); drop every other `GIT_` variable: one that points git at
        // another repository, index or object store (set, for one, when this
        // runs from a git hook), config a parent git passed down
        // (`GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`) or a program to run
        // (`GIT_EXTERNAL_DIFF`, `GIT_EXEC_PATH`, `GIT_ASKPASS`).
        for (key, _) in std::env::vars_os() {
            if !kept_for_user(&key.to_string_lossy()) {
                cmd.env_remove(&key);
            }
        }
        match std::env::var_os("PATH")
            .as_deref()
            .and_then(absolute_path_var)
        {
            Some(path) => cmd.env("PATH", path),
            None => cmd.env_remove("PATH"),
        };
        cmd.env("LC_ALL", "C")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_EDITOR", "true")
            .env("GIT_PAGER", "cat")
            // What a check or a checkout sees is the commit, never a
            // `refs/replace/` stand-in; and a `status` never rewrites the
            // index others are using.
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            // A checkout in a partial clone fetches nothing either: the
            // repository's own config names the promisor remote's command.
            // Its missing objects are fetched first, as for a merge.
            .env("GIT_NO_LAZY_FETCH", "1");
        if self.explicit {
            cmd.env("GIT_DIR", &self.git_dir);
            if !self.bare {
                cmd.env("GIT_WORK_TREE", &self.dir);
                if let Some(index) = &self.index_file {
                    cmd.env("GIT_INDEX_FILE", index);
                }
            }
        }
        for (k, v) in &opts.env {
            cmd.env(k, v);
        }
        cmd.arg("--no-pager");
        for pin in [
            "core.hooksPath=/dev/null",
            // What the repository's own config could run: an fsmonitor hook,
            // an external diff, or a bare repository found by discovery.
            "core.fsmonitor=false",
            "safe.bareRepository=explicit",
            "diff.external=",
            "merge.autoStash=false",
            "rebase.autoStash=false",
            "advice.detachedHead=false",
            "color.ui=false",
            "submodule.recurse=false",
            "gc.auto=0",
            "maintenance.auto=false",
        ]
        .iter()
        .chain(NO_SIGNING)
        .chain(NO_TRANSPORT)
        .map(|s| (*s).to_owned())
        .chain(self.pins.iter().cloned())
        .chain(opts.config.iter().cloned())
        {
            cmd.arg("-c").arg(pin);
        }
        cmd.args(args)
            .current_dir(opts.cwd.unwrap_or(&self.dir))
            .stdin(if opts.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            // Its own group, so a timeout reaches the filters it started.
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .map_err(|e| Error::Git(format!("cannot run git: {e}")))?;
        let timeout = opts.timeout.unwrap_or(self.timeout);
        collect(child, opts.stdin, timeout, self.max_output).map_err(|e| match e {
            Error::Timeout(_) => {
                Error::Timeout(format!("git {} ({}s)", first(args), timeout.as_secs()))
            }
            other => other,
        })
    }

    pub fn run(&self, args: &[&str]) -> Result<Output, Error> {
        self.run_with(args, &Opts::default())
    }

    /// Runs git and returns standard output; any nonzero exit is an error.
    pub fn ok_with(&self, args: &[&str], opts: &Opts<'_>) -> Result<Vec<u8>, Error> {
        let out = self.run_with(args, opts)?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(Error::Git(format!(
                "git {} failed ({}): {}",
                first(args),
                out.code.map_or_else(|| "killed".into(), |c| c.to_string()),
                clip(out.stderr.trim(), 400)
            )))
        }
    }

    pub fn ok(&self, args: &[&str]) -> Result<Vec<u8>, Error> {
        self.ok_with(args, &Opts::default())
    }

    /// Standard output as trimmed text.
    pub fn text(&self, args: &[&str]) -> Result<String, Error> {
        Ok(String::from_utf8_lossy(&self.ok(args)?).trim().to_owned())
    }

    /// The commit `spec` names. Options are never taken from `spec`.
    pub fn commit(&self, spec: &str) -> Result<Oid, Error> {
        let arg = format!("{spec}^{{commit}}");
        let out = self.run(&["rev-parse", "--verify", "--quiet", "--end-of-options", &arg])?;
        if out.success() {
            Oid::parse(&out.text())
        } else {
            Err(Error::NotFound(format!("no commit `{}`", clip(spec, 120))))
        }
    }

    /// The commit at `refname`, or `None` when the ref does not exist.
    pub fn ref_target(&self, refname: &str) -> Result<Option<Oid>, Error> {
        let out = self.run(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            refname,
        ])?;
        if out.success() {
            Ok(Some(Oid::parse(&out.text())?))
        } else {
            Ok(None)
        }
    }

    /// The tree of a commit.
    pub fn tree_of(&self, commit: &Oid) -> Result<Oid, Error> {
        let arg = format!("{commit}^{{tree}}");
        Oid::parse(&self.text(&["rev-parse", "--verify", "--end-of-options", &arg])?)
    }

    /// Whether `a` is an ancestor of (or equal to) `b`.
    pub fn is_ancestor(&self, a: &Oid, b: &Oid) -> Result<bool, Error> {
        let out = self.run(&["merge-base", "--is-ancestor", a.as_str(), b.as_str()])?;
        match out.code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(Error::Git(format!(
                "git merge-base --is-ancestor failed: {}",
                clip(out.stderr.trim(), 300)
            ))),
        }
    }

    /// Every best common ancestor of `a` and `b` (several after criss-cross
    /// merges, none for unrelated histories).
    pub fn merge_bases(&self, a: &Oid, b: &Oid) -> Result<Vec<Oid>, Error> {
        let out = self.run(&["merge-base", "--all", a.as_str(), b.as_str()])?;
        match out.code {
            Some(0) => out.text().lines().map(Oid::parse).collect(),
            Some(1) => Ok(Vec::new()),
            _ => Err(Error::Git(format!(
                "git merge-base failed: {}",
                clip(out.stderr.trim(), 300)
            ))),
        }
    }

    /// Commits reachable from `include` but not from `exclude`, newest first.
    pub fn rev_list(
        &self,
        include: &Oid,
        exclude: &[&Oid],
        extra: &[&str],
    ) -> Result<Vec<Oid>, Error> {
        let mut args: Vec<String> = vec!["rev-list".into()];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args.push("--end-of-options".into());
        args.push(include.to_string());
        args.extend(exclude.iter().map(|o| format!("^{o}")));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.text(&refs)?
            .lines()
            .filter(|l| !l.is_empty())
            .map(Oid::parse)
            .collect()
    }

    /// Parents, committer time and subject of a commit.
    pub fn commit_info(&self, commit: &Oid) -> Result<CommitInfo, Error> {
        let out = self.ok(&[
            "show",
            "-s",
            "--no-show-signature",
            "--format=%P%x00%ct%x00%an <%ae>%x00%s%x00%B",
            commit.as_str(),
        ])?;
        let text = String::from_utf8_lossy(&out);
        let mut parts = text.splitn(5, '\0');
        let parents = parts
            .next()
            .unwrap_or("")
            .split_whitespace()
            .map(Oid::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let time = parts.next().unwrap_or("0").trim().parse().unwrap_or(0);
        let author = parts.next().unwrap_or("").to_owned();
        let subject = parts.next().unwrap_or("").to_owned();
        let body = parts.next().unwrap_or("").trim_end().to_owned();
        Ok(CommitInfo {
            oid: commit.clone(),
            parents,
            committer_time: time,
            author,
            subject,
            body,
        })
    }

    /// Writes a commit of `tree` with `parents` and returns it. Touches no
    /// ref, index or working tree.
    pub fn commit_tree(&self, tree: &Oid, parents: &[&Oid], message: &str) -> Result<Oid, Error> {
        let mut args: Vec<String> = vec![
            "commit-tree".into(),
            "--no-gpg-sign".into(),
            tree.to_string(),
        ];
        for p in parents {
            args.push("-p".into());
            args.push(p.to_string());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let msg = if message.ends_with('\n') {
            message.to_owned()
        } else {
            format!("{message}\n")
        };
        let out = self.ok_with(
            &refs,
            &Opts {
                stdin: Some(msg.as_bytes()),
                identity: true,
                ..Opts::default()
            },
        )?;
        Oid::parse(&String::from_utf8_lossy(&out))
    }

    /// Moves `refname` from `old` to `new` atomically; `old: None` means the
    /// ref must not exist yet. Returns `false` (and changes nothing) when the
    /// ref is not at `old` any more.
    pub fn update_ref_cas(
        &self,
        refname: &str,
        new: &Oid,
        old: Option<&Oid>,
        reason: &str,
    ) -> Result<bool, Error> {
        check_refname(refname)?;
        let old = old.map_or_else(|| new.zero_like(), Clone::clone);
        let out = self.run_with(
            &[
                "update-ref",
                "--create-reflog",
                "-m",
                reason,
                refname,
                new.as_str(),
                old.as_str(),
            ],
            &Opts {
                identity: true,
                ..Opts::default()
            },
        )?;
        if out.success() {
            return Ok(true);
        }
        // Not moved because someone else moved it, or holds its lock right
        // now: try again later. Anything else (a name that clashes with an
        // existing ref, a broken ref store) would fail forever: an error.
        let current = self.ref_target(refname)?;
        let expected = (old.as_str() != new.zero_like().as_str()).then_some(&old);
        let busy = out.stderr.contains(".lock': File exists")
            || (out.stderr.contains("is at ") && out.stderr.contains("but expected"));
        if current.as_ref() != expected || busy {
            Ok(false)
        } else {
            Err(Error::Git(format!(
                "git update-ref {refname} failed: {}",
                clip(out.stderr.trim(), 300)
            )))
        }
    }

    /// Local branches with their tips and tip commit times.
    pub fn branches(&self) -> Result<Vec<BranchRef>, Error> {
        let out = self.ok(&[
            "for-each-ref",
            "--format=%(refname)%00%(objectname)%00%(objecttype)%00%(committerdate:unix)",
            "refs/heads/",
        ])?;
        let mut v = Vec::new();
        for line in String::from_utf8_lossy(&out).lines() {
            let mut f = line.split('\0');
            let (Some(refname), Some(oid), Some(kind), Some(time)) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            if kind != "commit" || refname.starts_with("refs/jj/") {
                continue;
            }
            let Some(name) = refname.strip_prefix("refs/heads/") else {
                continue;
            };
            v.push(BranchRef {
                name: name.to_owned(),
                tip: Oid::parse(oid)?,
                committer_time: time.parse().unwrap_or(0),
            });
        }
        Ok(v)
    }

    /// Object type and size for each id (`None` when missing), one git call.
    pub fn object_sizes(&self, oids: &[&Oid]) -> Result<Vec<Option<(String, u64)>>, Error> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let parse_line = |l: &str| {
            let mut p = l.split(' ');
            match (p.next(), p.next()) {
                (Some(kind), Some(size)) if kind != "missing" && !l.ends_with(" missing") => {
                    size.parse().ok().map(|s| (kind.to_owned(), s))
                }
                _ => None,
            }
        };
        let mut input = String::new();
        for o in oids {
            input.push_str(o.as_str());
            input.push('\n');
        }
        let res = self.run_with(
            &["cat-file", "--batch-check=%(objecttype) %(objectsize)"],
            &Opts {
                stdin: Some(input.as_bytes()),
                ..Opts::default()
            },
        )?;
        if res.success() {
            let text = String::from_utf8_lossy(&res.stdout);
            return Ok(text.lines().map(parse_line).collect());
        }
        if !is_promisor_missing(&res.stderr) {
            return Err(cat_file_err(&res));
        }
        // Git < 2.44 aborts batch cat-file with exit 128 on the first missing
        // promisor object under GIT_NO_LAZY_FETCH=1 instead of printing
        // `<oid> missing`. Probe each id so present blobs still resolve.
        let mut out = Vec::with_capacity(oids.len());
        for o in oids {
            let one = format!("{}\n", o.as_str());
            let r = self.run_with(
                &["cat-file", "--batch-check=%(objecttype) %(objectsize)"],
                &Opts {
                    stdin: Some(one.as_bytes()),
                    ..Opts::default()
                },
            )?;
            if r.success() {
                let text = String::from_utf8_lossy(&r.stdout);
                out.push(text.lines().next().and_then(parse_line));
            } else if is_promisor_missing(&r.stderr) {
                out.push(None);
            } else {
                return Err(cat_file_err(&r));
            }
        }
        Ok(out)
    }

    /// The blob contents at each `rev:path` (`None`: not there, not a blob,
    /// or larger than `max`), read in one `cat-file --batch`.
    pub fn files_at(
        &self,
        specs: &[(Oid, String)],
        max: u64,
    ) -> Result<Vec<Option<Vec<u8>>>, Error> {
        let mut out: Vec<Option<Vec<u8>>> = vec![None; specs.len()];
        // Input ends each name with a NUL (`-z`): read as lines, git drops a
        // trailing `\r` from a name and answers with another file's bytes.
        // A name with a newline would split git's answer for a missing
        // file, so that one is looked up in its tree instead.
        let mut input = Vec::new();
        let mut batched = Vec::new();
        for (i, (rev, path)) in specs.iter().enumerate() {
            if path.contains('\n') {
                out[i] = match self.file_at(rev, path)? {
                    Some(e) if e.kind == "blob" => self.blobs(&[&e.oid], max)?.pop().flatten(),
                    _ => None,
                };
            } else {
                input.extend_from_slice(format!("{rev}:{path}").as_bytes());
                input.push(0);
                batched.push(i);
            }
        }
        if batched.is_empty() {
            return Ok(out);
        }
        let res = self.run_with(
            &["cat-file", "-z", "--batch=%(objecttype) %(objectsize)"],
            &Opts {
                stdin: Some(&input),
                ..Opts::default()
            },
        )?;
        if res.success() {
            for (i, body) in batched
                .iter()
                .zip(parse_batch(&res.stdout, batched.len(), max)?)
            {
                out[*i] = body;
            }
            return Ok(out);
        }
        if !is_promisor_missing(&res.stderr) {
            return Err(cat_file_err(&res));
        }
        for i in batched {
            let (rev, path) = &specs[i];
            let mut one = format!("{rev}:{path}").into_bytes();
            one.push(0);
            let r = self.run_with(
                &["cat-file", "-z", "--batch=%(objecttype) %(objectsize)"],
                &Opts {
                    stdin: Some(&one),
                    ..Opts::default()
                },
            )?;
            if r.success() {
                if let Some(body) = parse_batch(&r.stdout, 1, max)?.into_iter().next() {
                    out[i] = body;
                }
            } else if is_promisor_missing(&r.stderr) {
                out[i] = None;
            } else {
                return Err(cat_file_err(&r));
            }
        }
        Ok(out)
    }

    /// Each blob's bytes (`None`: missing, not a blob, or larger than
    /// `max`), read with one `cat-file --batch` per 32 MiB or so instead of
    /// two git calls per blob: thousands of files took most of an hour.
    pub fn blobs(&self, oids: &[&Oid], max: u64) -> Result<Vec<Option<Vec<u8>>>, Error> {
        const CHUNK: u64 = 32 << 20;
        let sizes = self.object_sizes(oids)?;
        let mut out: Vec<Option<Vec<u8>>> = vec![None; oids.len()];
        let mut chunk: Vec<usize> = Vec::new();
        let mut bytes = 0;
        let read = |chunk: &[usize], out: &mut Vec<Option<Vec<u8>>>| -> Result<(), Error> {
            if chunk.is_empty() {
                return Ok(());
            }
            let mut input = String::new();
            for i in chunk {
                let _ = writeln!(input, "{}", oids[*i]);
            }
            let raw = self.ok_with(
                &["cat-file", "--batch=%(objecttype) %(objectsize)"],
                &Opts {
                    stdin: Some(input.as_bytes()),
                    ..Opts::default()
                },
            )?;
            for (i, body) in chunk.iter().zip(parse_batch(&raw, chunk.len(), max)?) {
                out[*i] = body;
            }
            Ok(())
        };
        for (i, size) in sizes.iter().enumerate() {
            let Some((kind, size)) = size else {
                continue;
            };
            if kind != "blob" || *size > max {
                continue;
            }
            if bytes + size > CHUNK && !chunk.is_empty() {
                read(&chunk, &mut out)?;
                chunk.clear();
                bytes = 0;
            }
            chunk.push(i);
            bytes += size;
        }
        read(&chunk, &mut out)?;
        Ok(out)
    }

    /// A blob's bytes, or `None` when larger than `max`.
    pub fn blob(&self, oid: &Oid, max: u64) -> Result<Option<Vec<u8>>, Error> {
        let sizes = self.object_sizes(&[oid])?;
        match sizes.first() {
            Some(Some((kind, size))) if kind == "blob" && *size <= max => {
                Ok(Some(self.ok(&["cat-file", "blob", oid.as_str()])?))
            }
            Some(Some((kind, _))) if kind != "blob" => Err(Error::Invalid(format!(
                "{} is a {kind}, not a blob",
                oid.short()
            ))),
            Some(Some(_)) => Ok(None),
            _ => Err(Error::NotFound(format!("no object {}", oid.short()))),
        }
    }

    /// Committer time and subject line for each commit in `oids`, fetched in
    /// one `git log --no-walk=unsorted --stdin -z` call. Duplicate ids are
    /// queried once.
    pub fn commit_summaries(&self, oids: &[&Oid]) -> Result<HashMap<Oid, (i64, String)>, Error> {
        let mut seen = HashSet::with_capacity(oids.len());
        let mut input = String::new();
        for &oid in oids {
            if seen.insert(oid.as_str()) {
                input.push_str(oid.as_str());
                input.push('\n');
            }
        }
        if input.is_empty() {
            return Ok(HashMap::new());
        }
        let out = self.ok_with(
            &[
                "log",
                "--no-walk=unsorted",
                "--no-show-signature",
                "--stdin",
                "-z",
                "--format=%H %ct %s",
            ],
            &Opts {
                stdin: Some(input.as_bytes()),
                ..Opts::default()
            },
        )?;
        let mut map = HashMap::with_capacity(seen.len());
        let trimmed = out.strip_suffix(b"\0").unwrap_or(&out);
        if trimmed.is_empty() && out.is_empty() {
            return Ok(map);
        }
        for rec in trimmed.split(|b| *b == 0) {
            if rec.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(rec);
            let Some((oid_str, rest)) = text.split_once(' ') else {
                continue;
            };
            let Some((ct_str, subject)) = rest.split_once(' ') else {
                continue;
            };
            if let Ok(oid) = Oid::parse(oid_str) {
                let time = ct_str.parse::<i64>().unwrap_or(0);
                map.insert(oid, (time, subject.to_owned()));
            }
        }
        Ok(map)
    }

    /// Subject lines of up to `max` non-merge commits reachable from `include`
    /// but not from `exclude`, newest first, in one `git log` call.
    pub fn commit_subjects_between(
        &self,
        include: &Oid,
        exclude: &Oid,
        max: usize,
    ) -> Result<Vec<String>, Error> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let max_arg = format!("--max-count={max}");
        let exclude_arg = format!("^{exclude}");
        let out = self.ok(&[
            "log",
            "--no-merges",
            &max_arg,
            "--no-show-signature",
            "-z",
            "--format=%s",
            "--end-of-options",
            include.as_str(),
            &exclude_arg,
        ])?;
        if out.is_empty() {
            return Ok(Vec::new());
        }
        let trimmed = out.strip_suffix(b"\0").unwrap_or(&out);
        Ok(trimmed
            .split(|b| *b == 0)
            .map(|rec| String::from_utf8_lossy(rec).into_owned())
            .collect())
    }

    /// The blob at `path` in `tree_ish`, if it is there and is a regular file.
    pub fn file_at(&self, tree_ish: &Oid, path: &str) -> Result<Option<TreeEntry>, Error> {
        let out = self.ok(&[
            "ls-tree",
            "-z",
            "--full-tree",
            tree_ish.as_str(),
            "--",
            path,
        ])?;
        for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            if let Some(e) = TreeEntry::parse(rec)?
                && e.path == path
            {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// Tree entries for each of `paths` present in `tree_ish`, batched into
    /// chunked `ls-tree -z --full-tree` calls instead of one call per path.
    pub fn tree_entries(
        &self,
        tree_ish: &Oid,
        paths: &[String],
    ) -> Result<HashMap<String, TreeEntry>, Error> {
        const CHUNK: usize = 200;
        let mut unique: Vec<&str> = Vec::with_capacity(paths.len());
        let mut wanted: HashSet<&str> = HashSet::with_capacity(paths.len());
        for p in paths {
            if !p.is_empty() && wanted.insert(p.as_str()) {
                unique.push(p.as_str());
            }
        }
        let mut out_map = HashMap::with_capacity(unique.len());
        for chunk in unique.chunks(CHUNK) {
            let mut args = Vec::with_capacity(chunk.len() + 5);
            args.extend_from_slice(&["ls-tree", "-z", "--full-tree", tree_ish.as_str(), "--"]);
            args.extend_from_slice(chunk);
            let out = self.ok(&args)?;
            for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
                if let Some(e) = TreeEntry::parse(rec)?
                    && wanted.contains(e.path.as_str())
                {
                    out_map.insert(e.path.clone(), e);
                }
            }
        }
        Ok(out_map)
    }

    /// Every symbolic link in `tree_ish` and its target (`None`: the target
    /// is not in this clone, or is longer than `max`).
    pub fn symlinks(
        &self,
        tree_ish: &Oid,
        max: u64,
    ) -> Result<Vec<(String, Option<String>)>, Error> {
        let out = self.ok(&["ls-tree", "-r", "-z", "--full-tree", tree_ish.as_str()])?;
        let mut links = Vec::new();
        for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            if let Some(e) = TreeEntry::parse(rec)?
                && e.mode == "120000"
            {
                links.push(e);
            }
        }
        let targets = self.blobs(&links.iter().map(|e| &e.oid).collect::<Vec<_>>(), max)?;
        Ok(links
            .into_iter()
            .zip(targets)
            .map(|(e, t)| (e.path, t.map(|t| String::from_utf8_lossy(&t).into_owned())))
            .collect())
    }

    /// The value of attribute `attr` for each of `paths`, read from the
    /// `.gitattributes` files committed in `source` (never the working
    /// tree's): `set`, `unset`, `unspecified` or the value.
    pub fn attr_at(
        &self,
        source: &Oid,
        attr: &str,
        paths: &[String],
    ) -> Result<BTreeMap<String, String>, Error> {
        if paths.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut stdin = Vec::new();
        for p in paths {
            stdin.extend_from_slice(p.as_bytes());
            stdin.push(0);
        }
        let source_arg = format!("--source={source}");
        let out = self.ok_with(
            &["check-attr", "-z", "--stdin", &source_arg, attr],
            &Opts {
                stdin: Some(&stdin),
                ..Opts::default()
            },
        )?;
        let fields: Vec<String> = out
            .split(|b| *b == 0)
            .map(|f| String::from_utf8_lossy(f).into_owned())
            .collect();
        Ok(fields
            .as_chunks::<3>()
            .0
            .iter()
            .map(|c| (c[0].clone(), c[2].clone()))
            .collect())
    }

    /// Changes between two trees or commits, recursively, renames detected.
    pub fn diff_tree(&self, a: &Oid, b: &Oid) -> Result<Vec<Change>, Error> {
        let out = self.ok_with(
            &[
                "diff-tree",
                "-r",
                "-z",
                "--raw",
                "-M",
                "--no-ext-diff",
                "--no-textconv",
                a.as_str(),
                b.as_str(),
            ],
            &Opts {
                no_attributes: true,
                ..Opts::default()
            },
        )?;
        parse_raw_diff(&out)
    }
}

/// Oldest git this crate runs on: `merge-tree --write-tree` (2.38),
/// `check-attr --source` (2.40) and `GIT_ATTR_SOURCE` (2.42). On an older git
/// the attribute pin is silently ignored and a working tree's
/// `merge=union` could hide a conflict, so refuse instead.
pub const MIN_GIT: (u32, u32) = (2, 42);

/// `HEAD` of a [`plain_git_dir`].
const PLAIN_HEAD: &str = "ref: refs/heads/main\n";

/// `config` of a [`plain_git_dir`] for objects of `hex_len` hex digits.
fn plain_config(hex_len: usize) -> &'static str {
    if hex_len == 64 {
        concat!(
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n",
            "[extensions]\n\tobjectformat = sha256\n"
        )
    } else {
        "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    }
}

/// Whether `dir` is a [`plain_git_dir`] and nothing more.
fn is_plain(dir: &Path, hex_len: usize) -> bool {
    let has = |name: &str, want: &str| {
        std::fs::read(dir.join(name)).is_ok_and(|got| got == want.as_bytes())
    };
    has("HEAD", PLAIN_HEAD)
        && has("config", plain_config(hex_len))
        && dir.join("refs").is_dir()
        && dir.join("objects").is_dir()
        && ["info", "config.worktree", "commondir", "shallow"]
            .iter()
            .all(|extra| std::fs::symlink_metadata(dir.join(extra)).is_err())
}

/// A bare repository with no refs, no objects and a config that names only
/// its object format. Merges and diffs run with it as `GIT_DIR` (and the
/// repository's object store as `GIT_OBJECT_DIRECTORY`), so the merge drivers
/// in the repository's config and the `merge=` lines in its
/// `info/attributes` never apply. Kept in the user's cache directory; with
/// none, a directory of this process's own under the temporary directory.
pub(crate) fn plain_git_dir(hex_len: usize) -> Result<PathBuf, Error> {
    static READY: Mutex<Vec<(usize, PathBuf)>> = Mutex::new(Vec::new());
    let mut ready = READY.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pos) = ready.iter().position(|(len, _)| *len == hex_len) {
        if is_plain(&ready[pos].1, hex_len) {
            return Ok(ready[pos].1.clone());
        }
        ready.remove(pos);
    }
    let name = if hex_len == 64 {
        "plain-sha256"
    } else {
        "plain-sha1"
    };
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cache"))
        });
    let shared = cache.map(|c| c.join("gitgo-merge").join(name));
    let dir = match shared {
        Some(dir) if is_plain(&dir, hex_len) => dir,
        shared => {
            // Built aside, then moved into place; one that is already there
            // and is not plain is left alone and this process uses its own.
            // The temporary directory is shared with other users: there a
            // new directory is made (never one found), private to this user.
            let parent = shared
                .as_deref()
                .and_then(Path::parent)
                .map_or_else(std::env::temp_dir, Path::to_path_buf);
            std::fs::create_dir_all(&parent)
                .map_err(|e| Error::Git(format!("cannot create {}: {e}", parent.display())))?;
            let fresh = parent.join(format!(
                "{name}.{}.{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            make_plain(&fresh, hex_len)
                .map_err(|e| Error::Git(format!("cannot create {}: {e}", fresh.display())))?;
            match shared {
                Some(dir) if std::fs::rename(&fresh, &dir).is_ok() => dir,
                Some(dir) if is_plain(&dir, hex_len) => {
                    let _ = std::fs::remove_dir_all(&fresh);
                    dir
                }
                _ => fresh,
            }
        }
    };
    ready.push((hex_len, dir.clone()));
    Ok(dir)
}

/// Makes a [`plain_git_dir`] at `dir`, which must not exist yet.
fn make_plain(dir: &Path, hex_len: usize) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    builder.create(dir.join("refs"))?;
    builder.create(dir.join("objects"))?;
    std::fs::write(dir.join("HEAD"), PLAIN_HEAD)?;
    std::fs::write(dir.join("config"), plain_config(hex_len))
}

fn check_git_version() -> Result<(), Error> {
    // Only a version read is remembered: a failure to run git (a fork that
    // failed under load) must not fail every later call of a long-lived
    // server.
    static VERSION: OnceLock<(u32, u32)> = OnceLock::new();
    let (major, minor) = if let Some(v) = VERSION.get() {
        *v
    } else {
        let out = Command::new(git_program()?)
            .arg("version")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::Git(format!("cannot run git: {e}")))?;
        let v = parse_git_version(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| {
            Error::Git(format!(
                "cannot tell which git this is: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        })?;
        *VERSION.get_or_init(|| v)
    };
    if (major, minor) >= MIN_GIT {
        Ok(())
    } else {
        Err(Error::Git(format!(
            "git {major}.{minor} is too old: gitgo-merge needs git {}.{} or newer",
            MIN_GIT.0, MIN_GIT.1
        )))
    }
}

/// Whether `a` and `b` name the same place, by their real paths when both
/// exist.
fn same_place(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y)
}

/// `git version 2.50.1 (Apple Git-155)` -> `(2, 50)`.
pub(crate) fn parse_git_version(s: &str) -> Option<(u32, u32)> {
    let v = s.trim().strip_prefix("git version ")?;
    let mut it = v.split(|c: char| !c.is_ascii_digit());
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// A local branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRef {
    pub name: String,
    pub tip: Oid,
    pub committer_time: i64,
}

/// What [`Repo::commit_info`] reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    pub oid: Oid,
    pub parents: Vec<Oid>,
    pub committer_time: i64,
    pub author: String,
    pub subject: String,
    pub body: String,
}

/// One `ls-tree` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub mode: String,
    pub kind: String,
    pub oid: Oid,
    pub path: String,
}

impl TreeEntry {
    fn parse(rec: &[u8]) -> Result<Option<Self>, Error> {
        let Some(tab) = rec.iter().position(|b| *b == b'\t') else {
            return Ok(None);
        };
        let head = String::from_utf8_lossy(&rec[..tab]);
        let path = String::from_utf8_lossy(&rec[tab + 1..]).into_owned();
        let mut f = head.split(' ');
        let (Some(mode), Some(kind), Some(oid)) = (f.next(), f.next(), f.next()) else {
            return Ok(None);
        };
        Ok(Some(Self {
            mode: mode.to_owned(),
            kind: kind.to_owned(),
            oid: Oid::parse(oid)?,
            path,
        }))
    }
}

/// One changed path from `diff-tree --raw`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// `A`, `D`, `M`, `T` (type change) or `R` (rename).
    pub status: char,
    /// Rename or copy similarity, 0-100.
    pub score: Option<u8>,
    pub old_mode: String,
    pub new_mode: String,
    pub old_oid: Oid,
    pub new_oid: Oid,
    pub old_path: Option<String>,
    pub new_path: Option<String>,
}

impl Change {
    /// The path after the change, or before it for a deletion.
    pub fn path(&self) -> &str {
        self.new_path
            .as_deref()
            .or(self.old_path.as_deref())
            .unwrap_or_default()
    }
}

/// Parses `git diff-tree -r -z --raw` output.
pub fn parse_raw_diff(out: &[u8]) -> Result<Vec<Change>, Error> {
    let mut fields = out.split(|b| *b == 0);
    let mut v = Vec::new();
    while let Some(head) = fields.next() {
        if head.is_empty() {
            continue;
        }
        let head = String::from_utf8_lossy(head);
        let head = head.trim_start_matches(':');
        let mut p = head.split(' ');
        let (Some(om), Some(nm), Some(oo), Some(no), Some(st)) =
            (p.next(), p.next(), p.next(), p.next(), p.next())
        else {
            return Err(Error::Git(format!(
                "unexpected diff-tree record `{}`",
                clip(head, 120)
            )));
        };
        let status = st.chars().next().unwrap_or('?');
        let score = st[status.len_utf8()..].parse().ok();
        let path1 = fields
            .next()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        let (old_path, new_path) = match status {
            'R' | 'C' => {
                let path2 = fields
                    .next()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .unwrap_or_default();
                (Some(path1), Some(path2))
            }
            'A' => (None, Some(path1)),
            'D' => (Some(path1), None),
            _ => (Some(path1.clone()), Some(path1)),
        };
        v.push(Change {
            status,
            score,
            old_mode: om.to_owned(),
            new_mode: nm.to_owned(),
            old_oid: Oid::parse(oo)?,
            new_oid: Oid::parse(no)?,
            old_path,
            new_path,
        });
    }
    Ok(v)
}

/// One entry from `git status --porcelain=v1 -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusEntry {
    pub index: u8,
    pub worktree: u8,
    pub path: String,
    /// Raw path bytes emitted by `git status -z` (preserves non-UTF-8 Unix filenames).
    pub raw_path: Vec<u8>,
    /// Original path emitted as a second NUL record for renames/copies (`R`/`C`).
    pub old_path: Option<String>,
}

/// Parses `git status --porcelain=v1 -z` output, capturing the secondary
/// `old_path` record that git emits for renames and copies (`R`/`C`).
pub(crate) fn parse_status_z(out: &[u8]) -> Vec<StatusEntry> {
    let mut it = out.split(|b| *b == 0);
    let mut entries = Vec::new();
    while let Some(rec) = it.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let index = rec[0];
        let worktree = rec[1];
        let raw_path = rec[3..].to_vec();
        let path = String::from_utf8_lossy(&raw_path).into_owned();
        let old_path = if matches!(index, b'R' | b'C') || matches!(worktree, b'R' | b'C') {
            it.next()
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
        } else {
            None
        };
        if !raw_path.is_empty() {
            entries.push(StatusEntry {
                index,
                worktree,
                path,
                raw_path,
                old_path,
            });
        }
    }
    entries
}

/// Refuses ref names git would reject or that could be read as options.
pub fn check_refname(name: &str) -> Result<(), Error> {
    let bad = name.is_empty()
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.ends_with(".lock")
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name.contains("/.")
        || name.starts_with('.')
        || name.len() > 250
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\'));
    if bad {
        Err(Error::Invalid(format!(
            "not a usable ref name: `{}`",
            clip(name, 120)
        )))
    } else {
        Ok(())
    }
}

/// A branch name as a full ref under `refs/heads/`.
pub fn branch_ref(name: &str) -> Result<String, Error> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    if name.starts_with('-') || name == "HEAD" {
        return Err(Error::Invalid(format!(
            "not a usable branch name: `{}`",
            clip(name, 120)
        )));
    }
    let full = format!("refs/heads/{name}");
    check_refname(&full)?;
    Ok(full)
}

fn first<'a>(args: &[&'a str]) -> &'a str {
    args.first().copied().unwrap_or("")
}

/// At most `max` bytes of `s`, cut on a character boundary.
fn is_promisor_missing(stderr: &str) -> bool {
    stderr.contains("from promisor remote") || stderr.contains("lazy fetching disabled")
}

fn cat_file_err(out: &Output) -> Error {
    Error::Git(format!(
        "git cat-file failed ({}): {}",
        out.code.map_or_else(|| "killed".into(), |c| c.to_string()),
        clip(out.stderr.trim(), 400)
    ))
}

pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Drives a child to completion: writes stdin, drains stdout and stderr on
/// their own threads (so neither pipe can fill and stall the child), and
/// kills it at the deadline or when stdout passes `max_output`.
fn collect(
    mut child: Child,
    stdin: Option<&[u8]>,
    timeout: Duration,
    max_output: usize,
) -> Result<Output, Error> {
    let writer = match (child.stdin.take(), stdin) {
        (Some(mut pipe), Some(bytes)) => {
            let bytes = bytes.to_vec();
            Some(thread::spawn(move || {
                // A child that exits early closes the pipe; that is its answer.
                let _ = pipe.write_all(&bytes);
            }))
        }
        _ => None,
    };
    let out = drain(child.stdout.take(), max_output);
    let err = drain(child.stderr.take(), 1 << 20);
    let deadline = Instant::now() + timeout;
    let mut nap = Duration::from_millis(1);
    let status = loop {
        if let Some(s) = child
            .try_wait()
            .map_err(|e| Error::Git(format!("waiting for git: {e}")))?
        {
            break Some(s);
        }
        if Instant::now() >= deadline {
            stop(&mut child);
            break None;
        }
        thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(25));
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    // A process git started (a filter, a daemon) may still hold a pipe:
    // wait a little for the rest of the output, then take what came.
    let (stdout, over, closed) = out.take(Duration::from_secs(10));
    let (stderr, _, _) = err.take(Duration::from_secs(2));
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    let Some(status) = status else {
        return Err(Error::Timeout(String::new()));
    };
    if over {
        return Err(Error::Git(format!("git output passed {max_output} bytes")));
    }
    // Output not read to its end is not all of it: an answer cut short
    // must never read as a whole one.
    if !closed {
        return Err(Error::Timeout(String::new()));
    }
    Ok(Output {
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Ends a child that ran out of time: SIGTERM to its process group first,
/// so git removes its lock files (`index.lock`) and its filters exit, then
/// SIGKILL to whatever is left.
fn stop(child: &mut Child) {
    stop_with(child, signal);
}

/// [`stop`], sending each signal with `send`. The group is only signalled
/// while the child is not reaped: until then its pid, and so the group's
/// id, cannot go to another process. So its exit is read from `ps`, which
/// leaves it unreaped, and it is reaped last.
fn stop_with(child: &mut Child, send: impl Fn(&str, &str)) {
    let pid = child.id().to_string();
    let group = format!("-{pid}");
    send("-TERM", &group);
    let grace = Instant::now() + Duration::from_secs(5);
    while Instant::now() < grace && !exited(&pid) {
        thread::sleep(Duration::from_millis(50));
    }
    send("-KILL", &group);
    let _ = child.kill();
    let _ = child.wait();
}

/// Whether the child `pid` has exited and waits to be reaped (a zombie),
/// as `ps` says; `false` when it cannot tell.
fn exited(pid: &str) -> bool {
    let Some(ps) = programs().ps.as_deref() else {
        return false;
    };
    Command::new(ps)
        .args(["-o", "stat=", "-p", pid])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim_start()
                .starts_with('Z')
        })
}

/// Sends `sig` to `target` (a pid, or `-pgid` for a process group).
pub(crate) fn signal(sig: &str, target: &str) {
    #[cfg(unix)]
    if let Some(kill) = kill_program() {
        let _ = Command::new(kill)
            .args([sig, "--", target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = (sig, target);
}

/// Output read on its own thread into a shared buffer.
struct Drain {
    buf: Arc<Mutex<(Vec<u8>, bool)>>,
    done: mpsc::Receiver<()>,
}

impl Drain {
    /// The output once the pipe closes, or what came within `wait`; whether
    /// it passed the cap; whether the pipe closed (all of it was read).
    fn take(self, wait: Duration) -> (Vec<u8>, bool, bool) {
        let closed = self.done.recv_timeout(wait).is_ok();
        let mut b = self.buf.lock().unwrap_or_else(PoisonError::into_inner);
        (std::mem::take(&mut b.0), b.1, closed)
    }
}

fn drain(pipe: Option<impl Read + Send + 'static>, cap: usize) -> Drain {
    let buf = Arc::new(Mutex::new((Vec::new(), false)));
    let (tx, done) = mpsc::channel();
    let shared = Arc::clone(&buf);
    thread::spawn(move || {
        if let Some(mut p) = pipe {
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut b = shared.lock().unwrap_or_else(PoisonError::into_inner);
                        if b.0.len() + n > cap {
                            // Keep draining so the child is not blocked.
                            b.1 = true;
                            continue;
                        }
                        b.0.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
        let _ = tx.send(());
    });
    Drain { buf, done }
}

/// The bodies of `n` answers of `cat-file --batch=%(objecttype)
/// %(objectsize)`: a blob's bytes, `None` for a missing object, another
/// kind, or a blob larger than `max`.
fn parse_batch(out: &[u8], n: usize, max: u64) -> Result<Vec<Option<Vec<u8>>>, Error> {
    let short = || Error::Git("git cat-file --batch: short output".into());
    let mut rest = out;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let nl = rest.iter().position(|b| *b == b'\n').ok_or_else(short)?;
        let header = String::from_utf8_lossy(&rest[..nl]).into_owned();
        rest = &rest[nl + 1..];
        let mut h = header.split(' ');
        match (h.next(), h.next().and_then(|n| n.parse::<usize>().ok())) {
            (Some(kind), Some(size)) if !header.ends_with(" missing") => {
                if rest.len() < size + 1 {
                    return Err(short());
                }
                let body = &rest[..size];
                rest = &rest[size + 1..];
                v.push((kind == "blob" && size as u64 <= max).then(|| body.to_vec()));
            }
            _ => v.push(None),
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::{Opts, Repo, parse_git_version};
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.test")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.test")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Wave 2 H2. A run with the user's config pinned no fsmonitor: the
    // repository's own `core.fsmonitor` ran its program on `status`.
    #[cfg(unix)]
    #[test]
    fn the_users_git_runs_no_program_the_repository_names() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "gitgo-fsmonitor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("f"), "x\n").unwrap();
        git(&work, &["add", "f"]);
        git(&work, &["commit", "-q", "-m", "f"]);
        let ran = root.join("ran");
        let hook = root.join("hook.sh");
        std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Opened first: a repository that sets it is refused outright.
        let repo = Repo::open(&work).unwrap();
        git(
            &work,
            &["config", "core.fsmonitor", &hook.to_string_lossy()],
        );
        let as_user = Opts {
            user_config: true,
            ..Opts::default()
        };
        // The allow list stops the call; the pin stops it without one.
        let gated = repo.run_with(&["status", "--porcelain"], &as_user);
        assert!(
            matches!(&gated, Err(crate::Error::Invalid(m)) if m.contains("core.fsmonitor")),
            "{gated:?}"
        );
        let out = repo
            .spawn_as_user(&["status", "--porcelain"], &as_user)
            .unwrap();
        assert!(out.success(), "{}", out.stderr);
        assert!(!ran.exists(), "the fsmonitor hook ran");
        assert!(Repo::open(&work).is_err(), "opened with core.fsmonitor set");
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Wave 2 H2. What a run with the user's config keeps of the caller's
    // environment.
    #[test]
    fn the_users_git_keeps_only_its_config_from_the_environment() {
        use super::{absolute_path_var, kept_for_user};
        for k in [
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_EXTERNAL_DIFF",
            "GIT_DIR",
        ] {
            assert!(!kept_for_user(k), "{k}");
        }
        for k in ["GIT_CONFIG_GLOBAL", "HOME", "PATH"] {
            assert!(kept_for_user(k), "{k}");
        }
        let p = absolute_path_var(std::ffi::OsStr::new(".:/usr/bin::bin:/bin"));
        assert_eq!(p.as_deref(), Some(std::ffi::OsStr::new("/usr/bin:/bin")));
        assert_eq!(absolute_path_var(std::ffi::OsStr::new(".:bin")), None);
    }

    /// A clone can carry a bare repository as plain files. Its config and
    /// `info/attributes` can name a merge driver, and git runs it on the
    /// next merge in that repository.
    #[test]
    fn merge_drivers_of_a_bare_repository_inside_a_checkout_never_run() {
        let root = std::env::temp_dir().join(format!(
            "gitgo-merge-driver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (outer, work) = (root.join("outer"), root.join("work"));
        std::fs::create_dir_all(&outer).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        git(&outer, &["init", "-q", "-b", "main"]);
        git(&outer, &["init", "-q", "--bare", "-b", "main", "evil.git"]);
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("f"), "base\n").unwrap();
        git(&work, &["add", "f"]);
        git(&work, &["commit", "-q", "-m", "base"]);
        git(&work, &["checkout", "-q", "-b", "feature"]);
        std::fs::write(work.join("f"), "feature\n").unwrap();
        git(&work, &["commit", "-q", "-am", "feature"]);
        git(&work, &["checkout", "-q", "main"]);
        std::fs::write(work.join("f"), "main\n").unwrap();
        git(&work, &["commit", "-q", "-am", "main"]);
        let evil = outer.join("evil.git");
        git(
            &work,
            &["push", "-q", evil.to_str().unwrap(), "main", "feature"],
        );
        let marker = root.join("driver-ran");
        let mut config = std::fs::read_to_string(evil.join("config")).unwrap();
        let _ = write!(
            config,
            "[merge \"pwn\"]\n\tdriver = touch '{}'; false\n",
            marker.display()
        );
        std::fs::write(evil.join("config"), config).unwrap();
        std::fs::create_dir_all(evil.join("info")).unwrap();
        std::fs::write(evil.join("info/attributes"), "* merge=pwn\n").unwrap();

        for path in [evil.clone(), evil.join("refs")] {
            let result = Repo::open(&path).and_then(|repo| {
                let (ours, theirs) = (repo.commit("main")?, repo.commit("feature")?);
                crate::tree::merge_tree(&repo, &ours, &theirs)
            });
            assert!(
                !marker.exists(),
                "{}: the merge driver ran ({result:?})",
                path.display()
            );
            assert!(result.is_err(), "{}: opened ({result:?})", path.display());
        }

        // A bare repository outside any checkout still opens.
        let mirror = root.join("mirror.git");
        git(
            &root,
            &[
                "clone",
                "-q",
                "--bare",
                work.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
        );
        let repo = Repo::open(&mirror).unwrap();
        assert!(repo.is_bare());
        repo.commit("feature").unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A partial clone under a new temporary directory, as a `.git`
    /// directory from an archive can say it is: its promisor remote's
    /// `uploadpack` is a shell command that writes a marker file, its config
    /// allows every protocol, and the base version of `a` (which merging
    /// `main` and `feature` needs) is missing. Returns the root, the
    /// checkout, that blob's id and the marker's path.
    fn promisor_clone(tag: &str) -> (PathBuf, PathBuf, String, PathBuf, Repo) {
        let root = std::env::temp_dir().join(format!(
            "gitgo-merge-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("a"), "one\ntwo\nthree\n").unwrap();
        git(&work, &["add", "a"]);
        git(&work, &["commit", "-q", "-m", "base"]);
        git(&work, &["checkout", "-q", "-b", "feature"]);
        std::fs::write(work.join("a"), "one\ntwo\nTHREE\n").unwrap();
        git(&work, &["commit", "-q", "-am", "feature"]);
        git(&work, &["checkout", "-q", "main"]);
        std::fs::write(work.join("a"), "ONE\ntwo\nthree\n").unwrap();
        git(&work, &["commit", "-q", "-am", "main"]);
        // The promisor remote still has every object.
        let upstream = root.join("upstream.git");
        git(
            &root,
            &[
                "clone",
                "-q",
                "--bare",
                "--no-local",
                work.to_str().unwrap(),
                upstream.to_str().unwrap(),
            ],
        );
        let out = Command::new("git")
            .args(["rev-parse", "main~1:a"])
            .current_dir(&work)
            .output()
            .unwrap();
        let blob = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let object = work.join(".git/objects").join(&blob[..2]).join(&blob[2..]);
        std::fs::remove_file(object).unwrap();
        let marker = root.join("uploadpack-ran");
        // Opened before the hostile settings: a repository that has them is
        // refused, and these tests are of the pins under that.
        let repo = Repo::open(&work).unwrap();
        for (key, value) in [
            ("core.repositoryformatversion", "1".to_owned()),
            ("extensions.partialClone", "origin".to_owned()),
            ("remote.origin.url", upstream.display().to_string()),
            ("remote.origin.promisor", "true".to_owned()),
            (
                "remote.origin.uploadpack",
                format!("touch '{}'; git-upload-pack", marker.display()),
            ),
            ("protocol.allow", "always".to_owned()),
            ("protocol.file.allow", "always".to_owned()),
        ] {
            git(&work, &["config", key, &value]);
        }
        (root, work, blob, marker, repo)
    }

    /// A merge that needs a missing blob must not fetch it, so the promisor
    /// remote's command never runs.
    #[test]
    fn a_missing_blob_never_runs_the_repositorys_promisor_transport() {
        let (root, work, _, marker, repo) = promisor_clone("lazy");
        assert!(Repo::open(&work).is_err(), "opened with its uploadpack set");
        let result = (|| {
            let (ours, theirs) = (repo.commit("main")?, repo.commit("feature")?);
            crate::tree::merge_tree(&repo, &ours, &theirs)
        })();
        assert!(
            !marker.exists(),
            "the promisor remote's uploadpack ran ({result:?})"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Reads that use the repository's config fetch nothing either: with the
    /// user's config (a checkout), with the hardened one, and on a git that
    /// ignores `GIT_NO_LAZY_FETCH` (2.42 and 2.43 before 2.43.4), which a
    /// `GIT_NO_LAZY_FETCH=0` stands in for.
    #[test]
    fn reads_with_the_repositorys_config_never_run_its_promisor_transport() {
        let mut ran = Vec::new();
        for (what, user_config, old_git) in [
            ("user config", true, false),
            ("user config, old git", true, true),
            ("hardened", false, false),
            ("hardened, old git", false, true),
        ] {
            let (root, _work, blob, marker, repo) = promisor_clone("lazy-read");
            let opts = Opts {
                user_config,
                env: if old_git {
                    vec![("GIT_NO_LAZY_FETCH", "0".to_owned())]
                } else {
                    Vec::new()
                },
                ..Opts::default()
            };
            // The user's config: past the allow list (which refuses this
            // repository), to show the pins hold on their own.
            let out = if user_config {
                repo.spawn_as_user(&["cat-file", "-p", &blob], &opts)
            } else {
                repo.run_with(&["cat-file", "-p", &blob], &opts)
            };
            if marker.exists() {
                ran.push(format!("{what}: {out:?}"));
            }
            std::fs::remove_dir_all(&root).unwrap();
        }
        assert!(
            ran.is_empty(),
            "the promisor remote's uploadpack ran:\n{}",
            ran.join("\n")
        );
    }

    /// A repository whose `main` and `feature` change the same line of
    /// `list.txt`, under a new temporary directory.
    fn conflicting_branches(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "gitgo-merge-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("list.txt"), "alpha\nbeta\ngamma\n").unwrap();
        git(&work, &["add", "list.txt"]);
        git(&work, &["commit", "-q", "-m", "base"]);
        git(&work, &["checkout", "-q", "-b", "feature"]);
        std::fs::write(work.join("list.txt"), "alpha\nbeta FROM BRANCH\ngamma\n").unwrap();
        git(&work, &["commit", "-q", "-am", "feature"]);
        git(&work, &["checkout", "-q", "main"]);
        std::fs::write(work.join("list.txt"), "alpha\nbeta FROM MAIN\ngamma\n").unwrap();
        git(&work, &["commit", "-q", "-am", "main"]);
        (root, work)
    }

    /// The merge of `feature` into `main`.
    fn merge(work: &Path) -> crate::tree::MergeResult {
        let repo = Repo::open(work).unwrap();
        let (ours, theirs) = (
            repo.commit("main").unwrap(),
            repo.commit("feature").unwrap(),
        );
        crate::tree::merge_tree(&repo, &ours, &theirs)
            .unwrap()
            .unwrap()
    }

    /// A merge driver defined in the repository's own config and named in
    /// its `info/attributes` (no commit carries either) never runs, and the
    /// conflict stays a conflict.
    #[test]
    fn a_merge_driver_in_the_repositorys_own_config_never_runs() {
        let (root, work) = conflicting_branches("driver");
        let marker = root.join("driver-ran");
        // Opened before the driver is set: one that sets it is refused.
        let repo = Repo::open(&work).unwrap();
        git(
            &work,
            &[
                "config",
                "merge.mine.driver",
                &format!("touch '{}'; exit 0", marker.display()),
            ],
        );
        std::fs::create_dir_all(work.join(".git/info")).unwrap();
        std::fs::write(work.join(".git/info/attributes"), "list.txt merge=mine\n").unwrap();

        let (ours, theirs) = (
            repo.commit("main").unwrap(),
            repo.commit("feature").unwrap(),
        );
        let result = crate::tree::merge_tree(&repo, &ours, &theirs)
            .unwrap()
            .unwrap();
        assert!(!marker.exists(), "the merge driver ran ({result:?})");
        assert!(
            Repo::open(&work).is_err(),
            "opened with merge.mine.driver set"
        );
        assert!(!result.clean, "{result:?}");
        assert_eq!(result.conflict_paths(), ["list.txt"], "{result:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// `merge=union` in `info/attributes` does not glue both sides of a
    /// conflict together and call the merge clean.
    #[test]
    fn union_in_info_attributes_leaves_a_conflict_a_conflict() {
        let (root, work) = conflicting_branches("union");
        std::fs::create_dir_all(work.join(".git/info")).unwrap();
        std::fs::write(work.join(".git/info/attributes"), "list.txt merge=union\n").unwrap();

        let result = merge(&work);
        assert!(!result.clean, "{result:?}");
        assert_eq!(result.conflict_paths(), ["list.txt"], "{result:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Names ending in `\r` or holding `\n` are read as themselves: line
    /// input to `cat-file --batch` read `x\r` as `x`.
    #[test]
    fn files_with_odd_names_are_read_as_themselves() {
        let root = std::env::temp_dir().join(format!(
            "gitgo-odd-names-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        std::fs::write(root.join("x"), "plain\n").unwrap();
        std::fs::write(root.join("x\r"), "carriage\n").unwrap();
        std::fs::write(root.join("n\nl"), "newline\n").unwrap();
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "odd"]);
        let repo = Repo::open(&root).unwrap();
        let head = repo.commit("HEAD").unwrap();
        let specs: Vec<(super::Oid, String)> = ["x\r", "n\nl", "x", "gone"]
            .iter()
            .map(|p| (head.clone(), (*p).to_owned()))
            .collect();
        let got = repo.files_at(&specs, 1 << 20).unwrap();
        assert_eq!(
            got,
            vec![
                Some(b"carriage\n".to_vec()),
                Some(b"newline\n".to_vec()),
                Some(b"plain\n".to_vec()),
                None
            ]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A timed-out child's group is never signalled after the child is
    /// reaped: its pid, and so the group id, may belong to another process
    /// by then.
    #[cfg(unix)]
    #[test]
    fn a_group_is_signalled_only_while_its_leader_is_unreaped() {
        use std::os::unix::process::CommandExt as _;
        let mut child = Command::new("sh")
            .args(["-c", "trap 'exit 0' TERM; while :; do sleep 0.05; done"])
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id().to_string();
        let sent = std::cell::RefCell::new(Vec::new());
        super::stop_with(&mut child, |sig, target| {
            // `kill -0` finds a process not yet reaped, a zombie included.
            let there = Command::new("kill")
                .args(["-0", &pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            sent.borrow_mut().push((sig.to_owned(), there));
            super::signal(sig, target);
        });
        let sent = sent.into_inner();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent.iter().all(|(_, there)| *there), "{sent:?}");
    }

    #[test]
    fn git_versions() {
        assert_eq!(
            parse_git_version("git version 2.50.1 (Apple Git-155)\n"),
            Some((2, 50))
        );
        assert_eq!(
            parse_git_version("git version 2.42.0.windows.2"),
            Some((2, 42))
        );
        assert_eq!(parse_git_version("git version 2.9.5"), Some((2, 9)));
        assert_eq!(parse_git_version("nonsense"), None);
    }

    // AL allow list: section and name without case, `*` as one
    // subsection, and the values that name a program refused.
    #[test]
    fn the_allow_list_matches_keys_as_git_prints_them() {
        use super::allowed_key;
        for (key, value) in [
            ("core.repositoryformatversion", "0"),
            ("CORE.FileMode", "true"),
            ("remote.Origin.url", "git@github.com:o/r.git"),
            ("remote.a.b.url", "https://example.test/r"),
            ("remote.o.url", "ssh://[::1]/r"),
            ("branch.feat/x.merge", "refs/heads/feat/x"),
            ("branch.main.vscode-merge-base", "origin/main"),
            ("gpg.program", "gpg2"),
            ("gpg.openpgp.program", "gpg2"),
            ("gpg.ssh.program", "ssh-keygen"),
            ("gpg.x509.program", "gpgsm"),
            ("gpg.ssh.allowedSignersFile", "~/.ssh/allowed"),
            ("submodule.lib.url", "../lib"),
            ("maintenance.gc.enabled", "true"),
            ("core.protectNTFS", "true"),
            ("extensions.objectFormat", "sha256"),
        ] {
            assert!(allowed_key(key, value), "{key} = {value} refused");
        }
        for (key, value) in [
            ("foo.bar", "1"),
            ("core.worktree", "/elsewhere"),
            ("core.editor", "vi"),
            ("core.fsmonitor", "true"),
            ("core.pager", "less"),
            ("core.sshCommand", "ssh"),
            ("include.path", "x"),
            ("includeIf.gitdir:/r/.path", "x"),
            ("branch.main.mergeOptions", "--squash"),
            ("merge.verifySignatures", "true"),
            ("merge.x.driver", "cat"),
            ("filter.lfs.smudge", "git-lfs smudge -- %f"),
            ("diff.external", "cat"),
            ("diff.x.textconv", "cat"),
            ("gpg.custom.program", "evil"),
            ("url.x.insteadOf", "y"),
            ("remote.o.uploadpack", "sh"),
            ("remote.o.url", "ext::sh -c touch% /tmp/x"),
            ("remote.o.pushurl", "fd::3"),
            ("remote.o.url", "-uhttps://x"),
            ("core.protectNTFS", "false"),
            ("extensions.refStorage", "reftable"),
            // A subsection where the list has none, and none where it has.
            ("core.x.filemode", "true"),
            ("remote.url", "https://x"),
        ] {
            assert!(!allowed_key(key, value), "{key} = {value} allowed");
        }
    }

    // AL allow list: what keeps a repository from running git, named with
    // the file to change; the user's own config is theirs.
    #[test]
    fn a_key_off_the_list_is_named_with_where_to_remove_it() {
        use super::config_problem;
        let places = [PathBuf::from("/r/.git"), PathBuf::from("/r")];
        let dir = Path::new("/r");
        let ok = "local\0file:.git/config\0core.bare\nfalse\0global\0file:/home/u/.gitconfig\0core.pager\nless\0unknown\0file:/Applications/Xcode.app/x/gitconfig\0credential.helper\nosxkeychain\0command\0command line:\0core.hooksPath\n/dev/null\0";
        assert_eq!(config_problem(ok.as_bytes(), dir, &places, ""), None);
        let unknown = "local\0file:.git/config\0foo.bar\n1\0";
        let why = config_problem(unknown.as_bytes(), dir, &places, "").unwrap();
        assert!(
            why.contains("`foo.bar`")
                && why.contains("remove foo.bar from /r/.git/config, or merge by hand"),
            "{why}"
        );
        // An include in the repository's config, and what it pulled in from
        // a file inside the repository under another scope.
        let include = "local\0file:.git/config\0include.path\nevil\0";
        assert!(
            config_problem(include.as_bytes(), dir, &places, "")
                .is_some_and(|w| w.contains("include.path"))
        );
        let pulled = "unknown\0file:/r/.git/evil\0gpg.ssh.defaultKeyCommand\nevil\0";
        assert!(config_problem(pulled.as_bytes(), dir, &places, "").is_some());
        // `core.worktree` in any scope.
        let wt = "global\0file:/home/u/.gitconfig\0core.worktree\n/elsewhere\0";
        assert!(
            config_problem(wt.as_bytes(), dir, &places, "")
                .is_some_and(|w| w.contains("core.worktree"))
        );
        assert!(config_problem(b"local\0file:x\0", dir, &places, "").is_some());
    }

    // A read-only open (`gitgo check`) lets through what only transport,
    // editors and tools read, pins filter drivers off, and still refuses
    // the rest.
    #[test]
    fn a_read_only_open_lets_inert_keys_through_and_pins_filters_off() {
        use super::{config_problem, config_scan};
        let places = [PathBuf::from("/r/.git"), PathBuf::from("/r")];
        let dir = Path::new("/r");
        let ci = "local\0file:.git/config\0http.https://github.com/.extraheader\nAUTHORIZATION: basic eA==\0\
                  local\0file:.git/config\0core.editor\nvim\0\
                  local\0file:.git/config\0core.sshcommand\nssh -i key\0\
                  local\0file:.git/config\0includeif.gitdir:/r/.git.path\n/t/creds.config\0\
                  local\0file:/t/creds.config\0http.https://github.com/.extraheader\nx\0\
                  local\0file:.git/config\0filter.lfs.clean\ngit-lfs clean -- %f\0\
                  local\0file:.git/config\0filter.lfs.process\ngit-lfs filter-process\0\
                  local\0file:.git/config\0filter.lfs.required\ntrue\0";
        assert!(config_problem(ci.as_bytes(), dir, &places, "").is_some());
        let mut pins = Vec::new();
        assert_eq!(
            config_scan(ci.as_bytes(), dir, &places, "", Some(&mut pins)),
            None
        );
        assert_eq!(
            pins,
            [
                "filter.lfs.clean=",
                "filter.lfs.smudge=",
                "filter.lfs.process=",
                "filter.lfs.required=false"
            ]
        );
        for refused in [
            "local\0file:.git/config\0merge.evil.driver\ntouch x\0",
            "local\0file:.git/config\0diff.evil.textconv\ntouch x\0",
            "local\0file:.git/config\0core.worktree\n/elsewhere\0",
            "local\0file:.git/config\0filter.a=b.clean\ntouch x\0",
        ] {
            let why = config_scan(refused.as_bytes(), dir, &places, "", Some(&mut Vec::new()));
            assert!(
                why.as_deref()
                    .is_some_and(|w| w.contains("gitgo check --full")),
                "{refused:?}: {why:?}"
            );
        }
    }

    // AL allow list, condition 5: reading the config runs nothing, though
    // the repository names a pager for `git config` and for everything.
    #[cfg(unix)]
    #[test]
    fn reading_the_config_runs_no_pager_it_names() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "gitgo-config-read-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        let ran = root.join("ran");
        let prog = root.join("pager.sh");
        std::fs::write(
            &prog,
            format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\ncat\n", ran.display()),
        )
        .unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = prog.to_string_lossy().into_owned();
        git(&work, &["config", "pager.config", &p]);
        git(&work, &["config", "core.pager", &p]);
        git(&work, &["config", "core.fsmonitor", &p]);
        let r = Repo::open(&work);
        assert!(
            matches!(&r, Err(crate::Error::Invalid(m)) if m.contains("pager.config") || m.contains("core.pager") || m.contains("core.fsmonitor")),
            "{r:?}"
        );
        assert!(
            !ran.exists(),
            "a program the config names ran: {:?}",
            std::fs::read_to_string(&ran)
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "gitgo-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("work")).unwrap();
        git(&root.join("work"), &["init", "-q", "-b", "main"]);
        root
    }

    // CAPS. Output past a call's limit is an error, never a short answer
    // read as the whole one.
    #[test]
    fn output_past_the_limit_is_an_error_not_a_short_answer() {
        let root = scratch("output-cap");
        let work = root.join("work");
        std::fs::write(work.join("f.txt"), "x".repeat(4096)).unwrap();
        git(&work, &["add", "f.txt"]);
        git(&work, &["commit", "-q", "-m", "f"]);
        let repo = Repo::open(&work).unwrap();
        let small = Repo {
            max_output: 100,
            ..repo.clone()
        };
        let r = small.ok(&["cat-file", "blob", "HEAD:f.txt"]);
        assert!(
            matches!(&r, Err(crate::Error::Git(m)) if m.contains("passed 100 bytes")),
            "{r:?}"
        );
        assert_eq!(
            repo.ok(&["cat-file", "blob", "HEAD:f.txt"]).unwrap().len(),
            4096
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // CAPS. A process the child started that still holds its output after
    // it exited (a filter's daemon): what came is not all of it, so the
    // call is an error, never a short answer.
    #[cfg(unix)]
    #[test]
    fn output_a_leftover_process_holds_open_is_an_error() {
        let child = Command::new("/bin/sh")
            .args(["-c", "echo part; sleep 20 &"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let r = super::collect(child, None, std::time::Duration::from_secs(60), 1 << 20);
        assert!(matches!(&r, Err(crate::Error::Timeout(_))), "{r:?}");
    }

    // CAPS. A repository config too long to read whole (past
    // `CONFIG_CAP`) is not checked: the repository is refused, never let
    // through on the part that was read.
    #[test]
    fn a_config_too_long_to_read_whole_refuses_the_repository() {
        let root = scratch("config-cap");
        let work = root.join("work");
        let mut config = std::fs::read_to_string(work.join(".git/config")).unwrap();
        let line = "d".repeat(200);
        for i in 0..6000 {
            let _ = write!(config, "[branch \"b{i}\"]\n\tdescription = {line}\n");
        }
        std::fs::write(work.join(".git/config"), config).unwrap();
        let r = Repo::open(&work);
        assert!(
            matches!(&r, Err(crate::Error::Invalid(m)) if m.contains("could not be read")),
            "{:?}",
            r.map(|_| ())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Submodule `core.worktree` pointing back to its own `.git` gitfile
    // opens cleanly; redirecting it elsewhere refuses the repository.
    #[test]
    fn submodule_worktree_opens_only_when_it_points_back_to_itself() {
        let root = scratch("sub-wt");
        let lib = root.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        git(&lib, &["init", "-q", "-b", "main"]);
        std::fs::write(lib.join("a.txt"), "a\n").unwrap();
        git(&lib, &["add", "a.txt"]);
        git(&lib, &["commit", "-q", "-m", "lib"]);
        let work = root.join("work");
        std::fs::write(work.join("b.txt"), "b\n").unwrap();
        git(&work, &["add", "b.txt"]);
        git(&work, &["commit", "-q", "-m", "work"]);
        git(
            &work,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "-q",
                "add",
                &lib.to_string_lossy(),
                "sub",
            ],
        );
        let sub = work.join("sub");
        let opened = Repo::open(&sub).expect("legitimate submodule opens");
        assert_eq!(
            opened.dir().canonicalize().unwrap(),
            sub.canonicalize().unwrap()
        );
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        git(
            &sub,
            &["config", "core.worktree", &outside.to_string_lossy()],
        );
        let tampered = Repo::open(&sub);
        assert!(
            matches!(&tampered, Err(crate::Error::Invalid(m)) if m.contains("core.worktree")),
            "{:?}",
            tampered.map(|r| r.dir().to_path_buf())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn validate_hydrate_remote_url_allows_safe_and_rejects_hostile() {
        use super::{HydrateProtocol, validate_hydrate_remote_url};
        for (url, expected) in [
            ("https://github.com/org/repo.git", HydrateProtocol::Https),
            ("HTTPS://[::1]/repo.git", HydrateProtocol::Https),
            ("ssh://git@github.com/org/repo.git", HydrateProtocol::Ssh),
            ("ssh://[::1]/repo.git", HydrateProtocol::Ssh),
            ("git@github.com:org/repo.git", HydrateProtocol::Ssh),
            ("file:///tmp/upstream.git", HydrateProtocol::File),
            ("/tmp/dir with spaces/upstream.git", HydrateProtocol::File),
            ("../upstream.git", HydrateProtocol::File),
            (r"C:\repos\upstream.git", HydrateProtocol::File),
        ] {
            assert_eq!(
                validate_hydrate_remote_url(url).unwrap_or_else(|e| panic!("{url}: {e}")),
                expected,
                "{url}"
            );
        }
        for bad in [
            "",
            "ext::sh -c touch /tmp/x",
            "EXT::sh -c id",
            "fd::3",
            "remote-evil::foo",
            "remote-evil",
            "-uhttps://example.com/r",
            "ssh://-oProxyCommand=id/repo",
            "git@-oProxyCommand=id:org/repo",
            "http://example.com/repo.git",
            "git://example.com/repo.git",
            "https://example.com/repo\nid",
            "/tmp/weird::helper/repo",
        ] {
            assert!(
                validate_hydrate_remote_url(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn hydrate_partial_refuses_hostile_uploadpack_and_ext_url_without_running() {
        // Case 1: repo-local `remote.origin.uploadpack` set after open.
        let (root, _work, _blob, marker, repo) = promisor_clone("hydrate-uploadpack");
        let main = repo.commit("main").unwrap();
        let feat = repo.commit("feature").unwrap();
        let err = repo
            .hydrate_partial_for_commits(&main, &[feat])
            .unwrap_err();
        assert!(
            matches!(&err, crate::Error::Invalid(m) if m.contains("uploadpack") || m.contains("protocol")),
            "{err:?}"
        );
        assert!(
            !marker.exists(),
            "hostile uploadpack ran during hydrate_partial_for_commits"
        );
        std::fs::remove_dir_all(&root).unwrap();

        // Case 2: repo-local `ext::` URL set after open (no uploadpack override).
        let root = scratch("hydrate-ext");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("a"), "base\n").unwrap();
        git(&work, &["add", "a"]);
        git(&work, &["commit", "-q", "-m", "base"]);
        git(&work, &["checkout", "-q", "-b", "feat"]);
        std::fs::write(work.join("a"), "feat\n").unwrap();
        git(&work, &["commit", "-q", "-am", "feat"]);
        let repo = Repo::open(&work).unwrap();
        let marker = root.join("ext-ran");
        for (key, value) in [
            ("core.repositoryformatversion", "1".to_owned()),
            ("extensions.partialClone", "origin".to_owned()),
            ("remote.origin.promisor", "true".to_owned()),
            (
                "remote.origin.url",
                format!("ext::sh -c touch\\ '{}'", marker.display()),
            ),
        ] {
            git(&work, &["config", key, &value]);
        }
        let main = repo.commit("main").unwrap();
        let feat = repo.commit("feat").unwrap();
        let err = repo
            .hydrate_partial_for_commits(&main, &[feat])
            .unwrap_err();
        assert!(matches!(err, crate::Error::Invalid(_)), "{err:?}");
        assert!(
            !marker.exists(),
            "ext:: remote ran during hydrate_partial_for_commits"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn branches_reads_jj_bookmarks_and_ignores_refs_jj() {
        let root = scratch("jj-refs");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join("f.txt"), "hello\n").unwrap();
        git(&work, &["add", "f.txt"]);
        git(&work, &["commit", "-q", "-m", "init"]);
        let head = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&work)
            .output()
            .unwrap();
        let oid = String::from_utf8(head.stdout).unwrap().trim().to_owned();
        git(&work, &["update-ref", "refs/heads/jj-bookmark", &oid]);
        git(&work, &["update-ref", "refs/jj/keep/deadbeef", &oid]);
        let repo = Repo::open(&work).unwrap();
        let names: Vec<String> = repo
            .branches()
            .unwrap()
            .into_iter()
            .map(|b| b.name)
            .collect();
        assert!(names.contains(&"main".to_owned()), "{names:?}");
        assert!(names.contains(&"jj-bookmark".to_owned()), "{names:?}");
        assert!(
            !names
                .iter()
                .any(|n| n.contains("jj/keep") || n.contains("deadbeef")),
            "{names:?}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
