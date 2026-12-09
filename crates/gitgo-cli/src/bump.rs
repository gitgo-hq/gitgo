//! `gitgo bump`: the vendor SDK and API version changes between two
//! commits, and the code each one breaks. The GitHub Action runs it on pull
//! requests; GitGo's GitHub App runs the same check on its side.
//!
//! The command never goes online. `--list-specs` prints the API
//! descriptions a check needs and where to download them; the check reads
//! them from `--specs DIR`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command as Process, ExitCode};

use clap::{Args, ValueEnum};
use gitgo_ast::{EXCLUDED_DIRS, OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_bump::report::{self, Conclusion, Context, Finding, FixAction, Outcome};
use gitgo_bump::resolve::{Note, Why};
use gitgo_bump::tables::stripe::{
    api_version_gte, default_api as stripe_default_api, known_field_removal,
    known_operation_removal,
};
use gitgo_bump::tables::{DefaultApi, built_for};
use gitgo_bump::{
    ApiRef, CodePin, Ecosystem, FileChange, PinChange, SdkChange, SourceKind, Vendor,
    VersionChange, detect, errata, is_candidate, reaches, resolve, stripe_spec_url, uses_sdk,
    wording,
};
use gitgo_core::{
    ApiUsage, ChangeKind, FieldSegment, Impact, MatchConfidence, NullSink, OperationRef, Severity,
    SpecDiff, UsageKind,
};
use gitgo_spec::{DiffOptions, diff_documents, field_owner};
use ignore::WalkBuilder;
use serde::Serialize;

use crate::render::{clean, plural};
use crate::{CliError, FailOn, one_line, read_spec, write_stdout};

/// Files larger than this are not read for versions.
const MAX_FILE_BYTES: u64 = 8 << 20;
/// Changed code files read in full to compare pinned versions.
const MAX_CODE_FILES: usize = 50;
/// Changed manifests and lockfiles read, each at both commits and up to
/// [`MAX_FILE_BYTES`]: a pull request from anyone may change thousands.
const MAX_VERSION_FILES: usize = 100;

#[derive(Debug, Clone, Args)]
pub(crate) struct BumpArgs {
    /// The repository, checked out at `--head`.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// The commit to compare with: the pull request's base.
    #[arg(long, value_name = "REF")]
    base: String,
    /// The commit to check; it must be the one checked out at PATH.
    #[arg(long, value_name = "REF", default_value = "HEAD")]
    head: String,
    /// Directory of API descriptions, `<vendor>/<version>.json`.
    #[arg(long, value_name = "DIR")]
    specs: Option<PathBuf>,
    /// Print the API descriptions the check needs, one per line:
    /// vendor, version, download URL (`-` when GitGo knows none) and the
    /// file name under `--specs`. Then exit.
    #[arg(long)]
    list_specs: bool,
    #[arg(long, value_enum, default_value_t = BumpFormat::Text)]
    format: BumpFormat,
    /// Exit 1 when an impact is at or above this severity.
    #[arg(long, value_enum, default_value_t = FailOn::Breaking)]
    fail_on: FailOn,
    /// Link locations in the Markdown to this prefix, such as
    /// `https://github.com/OWNER/REPO/blob/SHA/`.
    #[arg(long, value_name = "URL")]
    link_base: Option<String>,
    /// Also report impacts matched by field name only, on calls whose
    /// operation could not be resolved.
    #[arg(long)]
    include_heuristic: bool,
    /// Scan test files too.
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum BumpFormat {
    Text,
    Markdown,
    Json,
}

/// Config for every git call on a checkout that may come from anyone, set on
/// the command line, which beats the checkout's `.git/config`: no fsmonitor
/// or hook, no bare repository found by searching, no external diff, and no
/// transport of any kind, each protocol by name too (the checkout's
/// `protocol.ext.allow=always` beats `protocol.allow=never`). A partial
/// clone's lazy fetch would run its promisor remote's `uploadpack`, and
/// `GIT_NO_LAZY_FETCH` stops that only in git 2.44 and later.
const UNTRUSTED_GIT: [&str; 11] = [
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "safe.bareRepository=explicit",
    "diff.external=",
    "protocol.allow=never",
    "protocol.file.allow=never",
    "protocol.git.allow=never",
    "protocol.ssh.allow=never",
    "protocol.http.allow=never",
    "protocol.https.allow=never",
    "protocol.ext.allow=never",
];

/// Runs git read-only in a checkout that may come from anyone, so its
/// `.git/config` must not get to run a program ([`UNTRUSTED_GIT`], no lazy
/// fetch, no replace refs). Every `diff` also passes `--no-ext-diff
/// --no-textconv`, and every revision or object comes after
/// `--end-of-options`. The global and system config stay: they are this
/// machine's, not the checkout's, and CI sets `safe.directory` there for a
/// checkout another user owns.
fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let mut command = Process::new("git");
    command.arg("--no-pager").arg("-C").arg(repo);
    for setting in UNTRUSTED_GIT {
        command.args(["-c", setting]);
    }
    let out = command
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .output()
        .map_err(|e| CliError::Git(format!("cannot run git: {e}")))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(CliError::Git(format!(
            "git {} failed: {}",
            args.join(" "),
            one_line(&String::from_utf8_lossy(&out.stderr))
        )))
    }
}

/// Same as [`git`], piping `input` on stdin without risking pipe deadlock.
fn git_with_stdin(repo: &Path, args: &[&str], input: Vec<u8>) -> Result<Vec<u8>, CliError> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut command = Process::new("git");
    command.arg("--no-pager").arg("-C").arg(repo);
    for setting in UNTRUSTED_GIT {
        command.args(["-c", setting]);
    }
    let mut child = command
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CliError::Git(format!("cannot run git: {e}")))?;
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        })
    });
    let out = child
        .wait_with_output()
        .map_err(|e| CliError::Git(format!("cannot run git: {e}")))?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(CliError::Git(format!(
            "git {} failed: {}",
            args.join(" "),
            one_line(&String::from_utf8_lossy(&out.stderr))
        )))
    }
}

/// The file at `path` in `commit`, or `None` when it is not there, is not a
/// file or is too large.
fn show(repo: &Path, commit: &str, path: &str) -> Option<String> {
    let object = format!("{commit}:{path}");
    let kind = git(repo, &["cat-file", "-t", "--end-of-options", &object]).ok()?;
    if kind.trim_ascii() != b"blob" {
        return None;
    }
    let size = git(repo, &["cat-file", "-s", "--end-of-options", &object]).ok()?;
    let size: u64 = std::str::from_utf8(&size).ok()?.trim().parse().ok()?;
    if size > MAX_FILE_BYTES {
        return None;
    }
    let bytes = git(repo, &["cat-file", "--end-of-options", "blob", &object]).ok()?;
    Some(gitgo_core::encoding::decode_text_lossy(&bytes).text)
}

fn batch_input(requests: &[(&str, &str)], indices: &[usize]) -> Vec<u8> {
    let mut input = Vec::with_capacity(indices.len() * 64);
    for &idx in indices {
        let (commit, path) = requests[idx];
        input.extend_from_slice(commit.as_bytes());
        input.push(b':');
        input.extend_from_slice(path.as_bytes());
        input.push(b'\n');
    }
    input
}

fn show_fallback(
    repo: &Path,
    requests: &[(&str, &str)],
    indices: &[usize],
    results: &mut [Option<String>],
) {
    for &idx in indices {
        let (commit, path) = requests[idx];
        results[idx] = show(repo, commit, path);
    }
}

fn parse_blob_size(header: &[u8]) -> Option<u64> {
    std::str::from_utf8(header)
        .ok()?
        .trim_end_matches('\r')
        .strip_prefix("blob ")?
        .parse::<u64>()
        .ok()
        .filter(|&size| size <= MAX_FILE_BYTES)
}

/// Batched version of [`show`]: reads every `(commit, path)` blob up to
/// [`MAX_FILE_BYTES`] in two `git cat-file` processes (`--batch-check` then
/// `--batch`) instead of three per file. Falls back to [`show`] for paths
/// containing newlines/NULs or on any unexpected output.
fn show_batch(repo: &Path, requests: &[(&str, &str)]) -> Vec<Option<String>> {
    let mut results: Vec<Option<String>> = vec![None; requests.len()];
    if requests.is_empty() {
        return results;
    }
    let mut batchable: Vec<usize> = Vec::with_capacity(requests.len());
    for (idx, &(commit, path)) in requests.iter().enumerate() {
        let safe = !commit.is_empty()
            && !commit.starts_with('-')
            && !commit.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
            && !path.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0));
        if safe {
            batchable.push(idx);
        } else {
            results[idx] = show(repo, commit, path);
        }
    }
    if batchable.is_empty() {
        return results;
    }
    let Ok(check_out) = git_with_stdin(
        repo,
        &["cat-file", "--batch-check=%(objecttype) %(objectsize)"],
        batch_input(requests, &batchable),
    ) else {
        show_fallback(repo, requests, &batchable, &mut results);
        return results;
    };
    let check_lines: Vec<&[u8]> = check_out
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    if check_lines.len() != batchable.len() {
        show_fallback(repo, requests, &batchable, &mut results);
        return results;
    }
    let wanted: Vec<usize> = batchable
        .iter()
        .zip(&check_lines)
        .filter_map(|(&idx, &line)| parse_blob_size(line).map(|_| idx))
        .collect();
    if wanted.is_empty() {
        return results;
    }
    let Ok(blob_out) = git_with_stdin(
        repo,
        &["cat-file", "--batch=%(objecttype) %(objectsize)"],
        batch_input(requests, &wanted),
    ) else {
        show_fallback(repo, requests, &wanted, &mut results);
        return results;
    };
    let mut pos = 0usize;
    for (i, &idx) in wanted.iter().enumerate() {
        let parsed = blob_out[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .and_then(|rel_nl| {
                let size = usize::try_from(parse_blob_size(&blob_out[pos..pos + rel_nl])?).ok()?;
                let data_start = pos + rel_nl + 1;
                let data_end = data_start.checked_add(size)?;
                (data_end < blob_out.len() && blob_out[data_end] == b'\n')
                    .then_some((data_start, data_end))
            });
        let Some((data_start, data_end)) = parsed else {
            show_fallback(repo, requests, &wanted[i..], &mut results);
            break;
        };
        results[idx] =
            Some(gitgo_core::encoding::decode_text_lossy(&blob_out[data_start..data_end]).text);
        pos = data_end + 1;
    }
    results
}

fn nul_separated(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// A changed file's path at base and at head; `None` where it is absent.
type ChangedPath = (Option<String>, Option<String>);

/// Every changed file as (path at base, path at head).
fn changed_files(repo: &Path, base: &str, head: &str) -> Result<Vec<ChangedPath>, CliError> {
    let out = git(
        repo,
        &[
            "diff",
            "--name-status",
            "-z",
            "-M",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--end-of-options",
            base,
            head,
        ],
    )?;
    let mut tokens = nul_separated(&out).into_iter();
    let mut files = Vec::new();
    while let Some(status) = tokens.next() {
        let Some(first) = tokens.next() else { break };
        let entry = match status.chars().next() {
            Some('A') => (None, Some(first)),
            Some('D') => (Some(first), None),
            Some('R' | 'C') => {
                let Some(second) = tokens.next() else { break };
                (Some(first), Some(second))
            }
            _ => (Some(first.clone()), Some(first)),
        };
        files.push(entry);
    }
    Ok(files)
}

/// Code files whose diff adds or removes a line that could set an API
/// version.
fn code_files_touching_versions(
    repo: &Path,
    base: &str,
    head: &str,
) -> Result<BTreeSet<String>, CliError> {
    // Any case (`apiVersion`, `api_version`, `STRIPE_API_VERSION`) or Shopify `Session(`.
    // Single POSIX ERE pass avoids walking the diff twice.
    let names = git(
        repo,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-color",
            // `-G` searches what a textconv program prints, which the
            // checkout's config names.
            "--no-ext-diff",
            "--no-textconv",
            "-G([Vv][Ee][Rr][Ss][Ii][Oo][Nn]|Session[(])",
            "--end-of-options",
            base,
            head,
        ],
    )?;
    Ok(nul_separated(&names).into_iter().collect())
}

fn is_code(path: &str) -> bool {
    gitgo_core::Language::from_path(path).is_some()
}

/// Changed files [`file_changes`] left out over its limits: what they
/// change is not compared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Skipped {
    /// Code files that change a version line, past [`MAX_CODE_FILES`].
    code: usize,
    /// Manifests and lockfiles past [`MAX_VERSION_FILES`].
    versions: usize,
}

impl Skipped {
    fn total(self) -> usize {
        self.code + self.versions
    }

    /// One sentence per limit hit, after "not compared: ".
    fn lines(self) -> Vec<String> {
        let mut out = Vec::new();
        if self.code > 0 {
            out.push(format!(
                "{} over the limit of {MAX_CODE_FILES} code files that change a version line; \
                 versions pinned in them were not read",
                plural(self.code, "code file", "code files")
            ));
        }
        if self.versions > 0 {
            out.push(format!(
                "{} over the limit of {MAX_VERSION_FILES}; SDK releases in them were not read",
                plural(
                    self.versions,
                    "manifest or lockfile",
                    "manifests and lockfiles"
                )
            ));
        }
        out
    }

    /// The lines for the text output, after the changes.
    fn text(self) -> String {
        let mut out = String::new();
        if self.total() > 0 {
            out.push('\n');
        }
        for line in self.lines() {
            let _ = writeln!(out, "not compared: {line}");
        }
        out
    }

    /// Files that were not read leave the check unfinished: a pass becomes
    /// neutral, as a version change that was not compared does (the exit
    /// code stays 0), and the Markdown opens with what was left out, since
    /// no section below covers it.
    fn mark(self, rendered: &mut report::Rendered) {
        if self.total() == 0 {
            return;
        }
        if rendered.conclusion == Conclusion::Success {
            rendered.conclusion = Conclusion::Neutral;
            "Changed files over the limit not checked".clone_into(&mut rendered.title);
        }
        let mut head = String::new();
        for line in self.lines() {
            let _ = write!(head, "Not compared: {line}.\n\n");
        }
        rendered.summary.insert_str(0, &head);
    }
}

fn file_changes(
    repo: &Path,
    base: &str,
    head: &str,
    changed: &[ChangedPath],
) -> Result<(Vec<FileChange>, Skipped), CliError> {
    let touching = code_files_touching_versions(repo, base, head)?;
    let (mut code, mut versions) = (0, 0);
    let mut skipped = Skipped::default();
    let mut selected: Vec<(Option<String>, Option<String>, String)> = Vec::new();
    for (old, new) in changed {
        let old = old.clone();
        let new = new.clone();
        let path = new.clone().or_else(|| old.clone()).unwrap_or_default();
        if !is_candidate(&path) {
            continue;
        }
        if is_code(&path) {
            let touched = [&old, &new]
                .into_iter()
                .flatten()
                .any(|p| touching.contains(p));
            if !touched {
                continue;
            }
            if code >= MAX_CODE_FILES {
                skipped.code += 1;
                continue;
            }
            code += 1;
        } else {
            if versions >= MAX_VERSION_FILES {
                skipped.versions += 1;
                continue;
            }
            versions += 1;
        }
        selected.push((old, new, path));
    }
    let mut requests: Vec<(&str, &str)> = Vec::with_capacity(selected.len() * 2);
    for (old, new, _) in &selected {
        if let Some(p) = old.as_deref() {
            requests.push((base, p));
        }
        if let Some(p) = new.as_deref() {
            requests.push((head, p));
        }
    }
    let mut blobs = show_batch(repo, &requests).into_iter();
    let mut out = Vec::with_capacity(selected.len());
    for (old, new, path) in selected {
        let base_content = old.and_then(|_| blobs.next().flatten());
        let head_content = new.and_then(|_| blobs.next().flatten());
        out.push(FileChange {
            base: base_content,
            head: head_content,
            path,
        });
    }
    Ok((out, skipped))
}

fn scan(root: &Path, options: &ScanOptions) -> Result<ScanReport, CliError> {
    crate::check_root(root)?;
    let report = scan_repo(root, options, &NullSink);
    crate::warn_file_errors(&report);
    Ok(report)
}

fn api_text(api: &ApiRef) -> String {
    match api {
        ApiRef::Version(v) => v.clone(),
        ApiRef::AccountDefault => "account-default".to_owned(),
        ApiRef::Unknown => "unknown".to_owned(),
    }
}

fn spec_file(vendor: Vendor, api: &str) -> String {
    format!("{}/{api}.json", vendor.as_str())
}

enum Checked {
    Unchanged,
    Compared {
        diff: SpecDiff,
        impacts: Vec<Impact>,
    },
    NotCompared(String),
}

/// What a comparison reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// Every change between the two versions, on the code that sends the
    /// new one.
    Everything,
    /// Only operations removed between the versions an SDK release is built
    /// for: the SDK has no methods for them, whatever version a request
    /// carries. Only code that installs one of the change's releases uses
    /// them.
    SdkMethods,
}

/// Compares one version change, reading both descriptions from `specs`.
#[allow(clippy::too_many_lines)]
fn compare(
    args: &BumpArgs,
    roots: &[String],
    change: &VersionChange,
    (from, to): (&str, &str),
    look: Look,
) -> Result<Checked, CliError> {
    let vendor = change.vendor;
    let Some(dir) = &args.specs else {
        return Ok(Checked::NotCompared(
            "run with `--specs DIR` to compare; `--list-specs` prints what to download.".into(),
        ));
    };
    let mut docs = Vec::new();
    for api in [from, to] {
        let file = dir.join(spec_file(vendor, api));
        if !file.is_file() {
            let source = match vendor {
                Vendor::Stripe => stripe_spec_url(api),
                Vendor::Shopify => None,
            };
            return Ok(Checked::NotCompared(match source {
                Some(url) => format!(
                    "no description of {vendor} API version `{api}` at `{}` (download it from {url}).",
                    file.display()
                ),
                None => match vendor {
                    Vendor::Shopify => "GitGo cannot compare Shopify API versions yet.".to_owned(),
                    Vendor::Stripe => {
                        format!("GitGo has no description of Stripe API version `{api}`.")
                    }
                },
            }));
        }
        let doc = read_spec(&file)?;
        // Stripe's descriptions state their version; one saved under another
        // version's name diffs the wrong pair.
        let described = doc.api_version();
        if vendor == Vendor::Stripe && !described.is_empty() && described != api {
            eprintln!(
                "gitgo: warning: {} describes Stripe API version {}, not {}",
                clean(&file.display().to_string()),
                clean(described),
                clean(api)
            );
        }
        docs.push(doc);
    }
    let (old, new) = (&docs[0], &docs[1]);
    // A reverted upgrade: what the diff calls removed was added after `to`.
    // Dated versions (`2025-03-31.basil`, `2025-01`) sort by date.
    let older = to < from;
    // Additions and relaxations break nothing; the check reports only
    // breaking and risky changes, and skipping the rest saves most of the
    // diff's work on Stripe's 6 MB descriptions.
    let options = DiffOptions {
        include_info: false,
        ..DiffOptions::default()
    };
    let mut diff = diff_documents(old, new, &options).map_err(|source| CliError::Spec {
        path: format!("{vendor} {from} -> {to}"),
        source,
    })?;
    if look == Look::SdkMethods {
        diff.changes
            .retain(|c| matches!(c.kind, ChangeKind::OperationRemoved));
    }
    // Changes that only exist because one version's description is wrong.
    diff.changes
        .retain(|c| errata::erratum(c, from, to).is_none());
    let mut index = OperationIndex::from_document(old);
    index.merge(OperationIndex::from_document(new));
    let report = scan(
        &args.path,
        &ScanOptions {
            scan_id: format!("bump-{}-{from}-{to}", vendor.as_str()),
            diff: Some(diff.clone()),
            index,
            include_heuristic: args.include_heuristic,
            include_tests: args.include_tests,
            ..ScanOptions::default()
        },
    )?;
    let pins: Vec<CodePin> = report
        .usages
        .iter()
        .filter_map(CodePin::from_usage)
        .collect();
    let mut impacts = report.impacts;
    match look {
        // Code under a package that pins another version does not send
        // this one (a monorepo with an app per directory).
        Look::Everything => {
            impacts.retain(|i| reaches(change, &i.usage.span.file, &pins, roots));
            for impact in &mut impacts {
                // A removed field is only in the old description.
                let (first, second) = if impact.change.kind == ChangeKind::PropertyRemoved {
                    (old, new)
                } else {
                    (new, old)
                };
                let location = &impact.change.location;
                let owner = field_owner(first, location).or_else(|| field_owner(second, location));
                impact.change.message = wording::finding_message_for_span(
                    &impact.change,
                    owner,
                    vendor,
                    Some(from),
                    to,
                    older,
                );
            }
        }
        Look::SdkMethods => {
            impacts.retain(|i| uses_sdk(change, &i.usage.span.file));
            for impact in &mut impacts {
                impact.change.message =
                    wording::removed_from_sdk(&impact.change, vendor, to, older);
            }
        }
    }
    Ok(Checked::Compared { diff, impacts })
}

/// Directories holding a package manifest (`Cargo.toml`, `package.json`,
/// `requirements.txt`, `pyproject.toml`, ...), repository-relative, `""` for
/// the root: the packages a monorepo builds on their own.
fn package_roots(repo: &Path) -> Result<Vec<String>, CliError> {
    let files = git(repo, &["ls-files", "-z"])?;
    let mut roots: BTreeSet<String> = BTreeSet::new();
    roots.insert(String::new());
    for path in nul_separated(&files) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        let manifest = matches!(
            name,
            "Cargo.toml" | "package.json" | "pyproject.toml" | "setup.py" | "setup.cfg" | "Pipfile"
        ) || (name.starts_with("requirements")
            && Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("txt")));
        if manifest && !dir.split('/').any(|s| s == "node_modules") {
            roots.insert(dir.to_owned());
        }
    }
    Ok(roots.into_iter().collect())
}

/// The change's message, naming the operation when the message does not.
fn impact_message(impact: &Impact) -> String {
    let surface = impact.change.location.surface.to_string();
    let mut message = impact.change.message.clone();
    if !message.contains(&surface) {
        let _ = write!(message, " ({surface})");
    }
    if impact.confidence == MatchConfidence::Heuristic {
        message.push_str("; matched by field name only");
    }
    message
}

#[derive(Serialize)]
struct ChangeJson {
    vendor: &'static str,
    from: String,
    to: String,
    /// `unchanged`, `compared` or `not_compared`.
    outcome: &'static str,
    /// Why the change was not compared, or, for `compared`, which SDK
    /// releases the comparison left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    breaking: usize,
    risky: usize,
    /// The SDK releases that changed, from manifests and lockfiles.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sdk_changes: Vec<SdkChange>,
    /// The API versions pinned in code that changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pin_changes: Vec<PinChange>,
}

/// One impact, one-based like the other commands' findings.
#[derive(Serialize)]
struct FindingJson {
    file: String,
    line: u64,
    column: u64,
    severity: Severity,
    rule_id: String,
    vendor: String,
    message: String,
}

#[derive(Serialize)]
struct BumpJson<'a> {
    conclusion: Conclusion,
    title: &'a str,
    /// The report as GitHub Markdown, for a job summary or a comment.
    markdown: &'a str,
    changes: Vec<ChangeJson>,
    findings: Vec<FindingJson>,
    /// Changed files left out over the limits, whose changes were not
    /// compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    not_compared_files: Option<usize>,
    /// What the check did not cover, one sentence each: files over the
    /// limits, clients created without an API version.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

fn json(
    results: &[(VersionChange, Checked)],
    conformance: &[ApiConformanceFinding],
    rendered: &report::Rendered,
    skipped: Skipped,
    warnings: &[String],
) -> Result<String, CliError> {
    let mut changes = Vec::new();
    let mut findings = Vec::new();
    for (change, checked) in results {
        let vendor = change.vendor.as_str();
        let count = |s: Severity| match checked {
            Checked::Compared { impacts, .. } => {
                impacts.iter().filter(|i| i.change.severity == s).count()
            }
            _ => 0,
        };
        changes.push(ChangeJson {
            vendor,
            from: api_text(&change.from),
            to: api_text(&change.to),
            outcome: match checked {
                Checked::Unchanged => "unchanged",
                Checked::Compared { .. } => "compared",
                Checked::NotCompared(_) => "not_compared",
            },
            reason: match checked {
                Checked::NotCompared(reason) => Some(match unknown_besides(change, reason) {
                    Some(unknown) => format!("{reason} {unknown}"),
                    None => reason.clone(),
                }),
                Checked::Compared { .. } => change.built_for_unknown_reason(),
                Checked::Unchanged => None,
            },
            breaking: count(Severity::Breaking),
            risky: count(Severity::Risky),
            sdk_changes: change.sdk_changes.clone(),
            pin_changes: change.pin_changes.clone(),
        });
        if let Checked::Compared { impacts, .. } = checked {
            findings.extend(impacts.iter().map(|impact| {
                let focus = impact.focus();
                FindingJson {
                    file: focus.file.clone(),
                    line: u64::from(focus.start.line) + 1,
                    column: u64::from(focus.start.column) + 1,
                    severity: impact.change.severity,
                    rule_id: impact.change.rule_id(),
                    vendor: vendor.to_owned(),
                    message: impact_message(impact),
                }
            }));
        }
    }
    findings.extend(conformance.iter().map(|finding| FindingJson {
        file: finding.path.clone(),
        line: u64::try_from(finding.line).unwrap_or(u64::MAX),
        column: 1,
        severity: if finding.blocking {
            Severity::Breaking
        } else {
            Severity::Risky
        },
        rule_id: finding.rule_code.clone(),
        vendor: finding.vendor.clone(),
        message: format!("{} — {}", finding.title, finding.detail),
    }));
    let body = BumpJson {
        conclusion: rendered.conclusion,
        title: &rendered.title,
        markdown: &rendered.summary,
        changes,
        findings,
        not_compared_files: Some(skipped.total()).filter(|n| *n > 0),
        warnings: warnings.to_vec(),
    };
    let mut text = serde_json::to_string_pretty(&body)?;
    text.push('\n');
    Ok(text)
}

fn text(
    results: &[(VersionChange, Checked)],
    conformance: &[ApiConformanceFinding],
    rendered: &report::Rendered,
    unpinned: &[UnpinnedClient],
) -> String {
    let mut out = format!("{}\n", clean(&rendered.title));
    for (change, checked) in results {
        if change.moves() {
            let _ = writeln!(
                out,
                "\n{} API version {} -> {}",
                change.vendor.display(),
                clean(&api_text(&change.from)),
                clean(&api_text(&change.to))
            );
        } else {
            let _ = writeln!(
                out,
                "\n{} API version {} (unchanged)",
                change.vendor.display(),
                clean(&api_text(&change.to))
            );
        }
        for sdk in &change.sdk_changes {
            let _ = writeln!(
                out,
                "  {} {} -> {} in {}",
                clean(&sdk.package),
                clean(sdk.from.as_deref().unwrap_or("none")),
                clean(sdk.to.as_deref().unwrap_or("none")),
                clean(&sdk.path)
            );
        }
        for pin in &change.pin_changes {
            let _ = writeln!(
                out,
                "  pinned {} -> {} in {}",
                if pin.from.is_empty() {
                    "none".to_owned()
                } else {
                    clean(&pin.from.join(", ")).into_owned()
                },
                if pin.to.is_empty() {
                    "none".to_owned()
                } else {
                    clean(&pin.to.join(", ")).into_owned()
                },
                clean(&pin.path)
            );
        }
        if let (Some((a, b)), Checked::Compared { .. }) = (&change.sdk_built_for, checked) {
            let back = b < a;
            let (a, b) = (clean(a), clean(b));
            if back {
                let _ = writeln!(
                    out,
                    "  requests keep their API version; the SDK moves back from {a} to {b}, so \
                     methods for endpoints added in between are gone"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  requests keep their API version; the SDK moves from {a} to {b}, so methods \
                     for endpoints removed in between are gone"
                );
            }
            if let Some(reason) = change.built_for_unknown_reason() {
                let _ = writeln!(out, "  not compared: {}", clean(&reason));
            }
        }
        for line in unpinned_lines(change, unpinned, str::to_owned) {
            let _ = writeln!(out, "  {}", clean(&line));
        }
        match checked {
            Checked::Unchanged => out.push_str("  requests keep their API version\n"),
            Checked::NotCompared(reason) => {
                let _ = writeln!(out, "  not compared: {}", clean(reason));
                if let Some(unknown) = unknown_besides(change, reason) {
                    let _ = writeln!(out, "  not compared: {}", clean(&unknown));
                }
            }
            Checked::Compared { impacts, .. } if impacts.is_empty() => {
                out.push_str("  nothing in this tree uses what changed\n");
            }
            Checked::Compared { impacts, .. } => {
                for impact in impacts {
                    let focus = impact.focus();
                    let _ = writeln!(
                        out,
                        "  {}:{}:{} {} {}",
                        clean(&focus.file),
                        u64::from(focus.start.line) + 1,
                        u64::from(focus.start.column) + 1,
                        impact.change.severity.as_str().to_ascii_uppercase(),
                        clean(&impact_message(impact))
                    );
                }
            }
        }
    }
    write_conformance_text(&mut out, conformance);
    out
}

fn write_conformance_text(out: &mut String, conformance: &[ApiConformanceFinding]) {
    if conformance.is_empty() {
        return;
    }
    out.push_str("\nAPI conformance (changed files)\n");
    for finding in conformance {
        let severity = if finding.blocking {
            "BREAKING"
        } else {
            "RISKY"
        };
        let _ = writeln!(
            out,
            "  {}:{}:1 {} {} — {}",
            clean(&finding.path),
            finding.line,
            severity,
            clean(&finding.title),
            clean(&finding.detail)
        );
    }
}

/// The pinned versions in the head tree: they decide when a pull request
/// changes an SDK but no pin. Also the Stripe clients it creates without a
/// version, which a pin elsewhere does not hold.
fn head_pins(args: &BumpArgs) -> Result<(Vec<CodePin>, Vec<UnpinnedClient>), CliError> {
    let report = scan(
        &args.path,
        &ScanOptions {
            scan_id: "bump-pins".into(),
            include_tests: args.include_tests,
            ..ScanOptions::default()
        },
    )?;
    // Name-only matches are guesses; they would hold an SDK change back.
    let pins = report
        .usages
        .iter()
        .filter_map(CodePin::from_usage)
        .collect();
    let unpinned = report
        .usages
        .iter()
        .filter_map(|usage| UnpinnedClient::from_usage(&args.path, usage))
        .collect();
    Ok((pins, unpinned))
}

/// A stripe-node client the head tree creates without `apiVersion`, such
/// as `new Stripe(key)`. stripe-node sends its own release's version, so a
/// version pinned for another client (a one-off script, say) does not hold
/// this one: its requests move with the SDK release. boxyhq/saas-starter-kit
/// pins 2022-11-15 in `sync-stripe.js` only, and its app's client in
/// `lib/stripe.ts` moves from 2025-02-24.acacia to 2025-03-31.basil when
/// stripe goes from 17.7.0 to 18.0.0.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnpinnedClient {
    path: String,
    /// One-based.
    line: u32,
}

impl UnpinnedClient {
    /// Only clients known to set no version: one argument, or a second one
    /// that is an object literal without `apiVersion` or a spread. A
    /// config held in a variable may set it, so it does not count.
    fn from_usage(root: &Path, usage: &ApiUsage) -> Option<Self> {
        if usage.kind != UsageKind::ClientInit
            || Vendor::parse(&usage.vendor) != Some(Vendor::Stripe)
            || Ecosystem::of_code(&usage.span.file) != Ecosystem::Npm
        {
            return None;
        }
        let names_version = usage.arguments.iter().any(|a| {
            a.path.segments().first() == Some(&FieldSegment::Property("apiVersion".into()))
        });
        if names_version {
            return None;
        }
        let raw = std::fs::read(root.join(&usage.span.file)).ok()?;
        let source = gitgo_core::encoding::decode_text_lossy(&raw).text;
        let call = source.get(usage.span.bytes.start..usage.span.bytes.end)?;
        let args = call_arguments(call)?;
        match args.as_slice() {
            [_] => {}
            [_, config]
                if config.starts_with('{')
                    && !config.contains("apiVersion")
                    && !config.contains("...") => {}
            _ => return None,
        }
        Some(Self {
            path: usage.span.file.clone(),
            line: usage.span.start.line + 1,
        })
    }
}

/// The top-level arguments of the last argument list in `call` (the
/// constructor's in `require('stripe')(key)`), trimmed. `None` when the
/// text does not end in a balanced argument list.
fn call_arguments(call: &str) -> Option<Vec<&str>> {
    let call = call.trim_end().strip_suffix(')')?;
    // Walk back to the `(` that opens the last list.
    let mut depth = 0usize;
    let mut open = None;
    for (i, c) in call.char_indices().rev() {
        match c {
            ')' | ']' | '}' => depth += 1,
            '(' | '[' | '{' if depth > 0 => depth -= 1,
            '(' => {
                open = Some(i);
                break;
            }
            _ => {}
        }
    }
    let inner = &call[open? + 1..];
    let mut args = Vec::new();
    let (mut depth, mut start, mut quote, mut escaped) = (0usize, 0, None, false);
    for (i, c) in inner.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    args.push(inner[start..].trim());
    args.retain(|a| !a.is_empty());
    Some(args)
}

/// The releases GitGo has no version for, when `reason` (why `change` was
/// not compared) is another one: without descriptions the known releases
/// are not compared either, and the unknown ones would go unnamed.
fn unknown_besides(change: &VersionChange, reason: &str) -> Option<String> {
    change
        .built_for_unknown_reason()
        .filter(|unknown| unknown != reason)
}

/// What to say about clients without a version under `change`, a new
/// stripe-node release under pinned code: their requests move to the
/// release's own version, and this check compared only the pinned one.
/// `location` writes each client's `path:line`.
fn unpinned_lines(
    change: &VersionChange,
    unpinned: &[UnpinnedClient],
    location: fn(&str) -> String,
) -> Vec<String> {
    if change.vendor != Vendor::Stripe || change.why != Why::PinnedInCode {
        return Vec::new();
    }
    let moved = |client: &UnpinnedClient| {
        change.sdk_changes.iter().any(|sdk| {
            sdk.sdk.ecosystem() == Ecosystem::Npm && sdk.is_upgrade_or_downgrade() && {
                let dir = sdk.path.rsplit_once('/').map_or("", |(d, _)| d);
                dir.is_empty()
                    || client
                        .path
                        .strip_prefix(dir)
                        .is_some_and(|rest| rest.starts_with('/'))
            }
        })
    };
    let to = match (
        &change.sdk_built_for,
        change.sdk_built_for_unknown.is_empty(),
    ) {
        (Some((a, b)), true) => format!("from {a} to {b}"),
        // A release GitGo has no version for may be the one this client
        // gets, so the span of the others does not say where it moves.
        (_, false) => "to the new release's version".to_owned(),
        // Both releases send the same version: nothing moves.
        (None, true) => return Vec::new(),
    };
    unpinned
        .iter()
        .filter(|c| moved(c))
        .map(|c| {
            format!(
                "{} creates a client without apiVersion: its requests move {to}, which this \
                 check did not compare",
                location(&format!("{}:{}", c.path, c.line))
            )
        })
        .collect()
}

/// `text` as a Markdown code span: a path from the repository renders as
/// itself, not as a link, mention or HTML.
fn markdown_code(text: &str) -> String {
    let text: String = text
        .chars()
        .filter(|c| *c != '`' && !c.is_control())
        .collect();
    format!("`{text}`")
}

/// `vendor version url file` for every description the check needs.
fn list_specs(resolved: &[VersionChange]) -> String {
    let mut needed = BTreeSet::new();
    for change in resolved {
        if let (true, Some((from, to))) = (change.moves(), change.versions()) {
            needed.insert((change.vendor, from.to_owned()));
            needed.insert((change.vendor, to.to_owned()));
        }
        if let (false, Some((from, to))) = (change.moves(), &change.sdk_built_for) {
            needed.insert((change.vendor, from.clone()));
            needed.insert((change.vendor, to.clone()));
        }
    }
    let mut out = String::new();
    for (vendor, api) in needed {
        let url = match vendor {
            Vendor::Stripe => stripe_spec_url(&api),
            Vendor::Shopify => None,
        };
        let _ = writeln!(
            out,
            "{} {api} {} {}",
            vendor.as_str(),
            url.as_deref().unwrap_or("-"),
            spec_file(vendor, &api)
        );
    }
    out
}

/// The head commit, and the commit to compare it with: where the branch left
/// `--base`, as a pull request does, so changes the base branch took since
/// are not this branch's. A shallow checkout may not know the merge base;
/// then `--base` itself.
fn commits(args: &BumpArgs) -> Result<(String, String), CliError> {
    let repo = args.path.as_path();
    let head_sha = commit_of(repo, "--head", &args.head)?;
    // Pins and calls are read from the files on disk, so another commit
    // would mix two trees into one report.
    let checked_out = commit_of(repo, "HEAD", "HEAD")?;
    if head_sha != checked_out {
        let short = |sha: &str| sha.get(..12).unwrap_or(sha).to_owned();
        return Err(CliError::Git(format!(
            "--head {} is {}, but {} has {} checked out. The check reads the \
             checked-out files: check out {} first, or leave out --head.",
            args.head,
            short(&head_sha),
            repo.display(),
            short(&checked_out),
            args.head
        )));
    }
    let base_sha = commit_of(repo, "--base", &args.base)?;
    // The commit, not the name again: the name could mean something else to
    // a later git call (a file of that name, an option).
    let base = git(
        repo,
        &["merge-base", "--end-of-options", &base_sha, &head_sha],
    )
    .map_or_else(
        |_| base_sha.clone(),
        |out| String::from_utf8_lossy(&out).trim().to_owned(),
    );
    Ok((head_sha, base))
}

/// The commit `rev` names. When the checkout does not have it, the error
/// says so, and in a shallow clone (the CI default) how to get it, instead
/// of git's "Needed a single revision".
fn commit_of(repo: &Path, flag: &str, rev: &str) -> Result<String, CliError> {
    // git would read it as an option.
    if rev.starts_with('-') {
        return Err(CliError::Git(format!(
            "{flag} {rev} is not a commit: a revision cannot start with `-`"
        )));
    }
    let verify = format!("{rev}^{{commit}}");
    let err = match git(
        repo,
        &["rev-parse", "--verify", "--end-of-options", &verify],
    ) {
        Ok(out) => return Ok(String::from_utf8_lossy(&out).trim().to_owned()),
        Err(err) => err,
    };
    // Not a checkout at all: git's own message says that best.
    let Ok(shallow) = git(repo, &["rev-parse", "--is-shallow-repository"]) else {
        return Err(err);
    };
    let mut msg = format!("{flag} {rev} is not a commit in this checkout.");
    if shallow.trim_ascii() == b"true" {
        msg.push_str(
            " The checkout is shallow, so it may lack that history: check out with fetch-depth: 0",
        );
        let name = rev.strip_prefix("origin/").unwrap_or(rev);
        let plain = !name.is_empty()
            && name != "HEAD"
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b));
        if plain {
            let _ = write!(msg, ", or run `git fetch --depth=1 origin {name}` first");
        }
        msg.push('.');
    }
    Err(CliError::Git(msg))
}

/// A call the pin change already reports (the endpoint was removed by the
/// version the code now pins) is not listed again as a method the new SDK
/// release lacks, nor is a call another pinned version's check lists.
fn drop_reported(results: &mut [(VersionChange, Checked)]) {
    let key = |i: &Impact| (i.focus().to_string(), i.change.location.surface.to_string());
    let mut reported: BTreeSet<(String, String)> = results
        .iter()
        .filter(|(change, _)| change.moves())
        .filter_map(|(_, checked)| match checked {
            Checked::Compared { impacts, .. } => Some(impacts.iter().map(key)),
            _ => None,
        })
        .flatten()
        .collect();
    for (change, checked) in results {
        if let (false, Checked::Compared { impacts, .. }) = (change.moves(), checked) {
            impacts.retain(|i| reported.insert(key(i)));
        }
    }
}

/// `args` with PATH at the top of its repository. `git diff` names files
/// from the top, the scans from PATH: run from a subdirectory, the two did
/// not match and the SDK changes found were dropped without a word.
fn at_top_level(args: &BumpArgs) -> BumpArgs {
    let mut args = args.clone();
    let prefix = git(&args.path, &["rev-parse", "--show-prefix"]).unwrap_or_default();
    if prefix.trim_ascii().is_empty() {
        return args;
    }
    if let Ok(top) = git(&args.path, &["rev-parse", "--show-toplevel"]) {
        let top = PathBuf::from(String::from_utf8_lossy(top.trim_ascii()).into_owned());
        eprintln!(
            "gitgo: note: {} is inside the repository at {}; checking the whole repository",
            clean(&args.path.display().to_string()),
            clean(&top.display().to_string())
        );
        args.path = top;
    }
    args
}

/// What the check did not cover, one sentence each: clients created
/// without a version, which also become notes on their change for the
/// Markdown, and files over the limits. For the JSON, and on stderr unless
/// the text output prints them itself.
fn not_covered(
    results: &mut [(VersionChange, Checked)],
    unpinned: &[UnpinnedClient],
    skipped: Skipped,
    format: BumpFormat,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (change, _) in results {
        warnings.extend(unpinned_lines(change, unpinned, str::to_owned));
        for text in unpinned_lines(change, unpinned, markdown_code) {
            change.notes.push(Note { text, source: None });
        }
    }
    warnings.extend(skipped.lines().iter().map(|l| format!("not compared: {l}")));
    if format != BumpFormat::Text {
        for line in &warnings {
            eprintln!("gitgo: warning: {}", clean(line));
        }
    }
    warnings
}

/// A removed operation or response field detected against the repository's
/// active vendor API version, even when the SDK version itself did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiConformanceFinding {
    pub(crate) path: String,
    pub(crate) line: usize,
    pub(crate) vendor: String,
    pub(crate) rule_code: String,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) blocking: bool,
}

/// Check source files in `repo_dir` against the repository's active Stripe API
/// version (from explicit code pins or installed SDK manifests/lockfiles).
///
/// Restricts findings to `only_files` when provided, else to files changed
/// since `base_ref` when provided, else checks the full repository.
pub(crate) fn check_api_conformance(
    repo_dir: &Path,
    base_ref: Option<&str>,
    specs_dir: Option<&Path>,
    only_files: Option<&HashSet<String>>,
) -> Result<Vec<ApiConformanceFinding>, CliError> {
    check_api_conformance_with_options(repo_dir, base_ref, specs_dir, only_files, false)
}

fn check_api_conformance_with_options(
    repo_dir: &Path,
    base_ref: Option<&str>,
    specs_dir: Option<&Path>,
    only_files: Option<&HashSet<String>>,
    include_tests: bool,
) -> Result<Vec<ApiConformanceFinding>, CliError> {
    let owned_filter = match (only_files, base_ref) {
        (Some(_), _) | (None, None) => None,
        (None, Some(base)) => Some(conformance_changed_files(repo_dir, base)?),
    };
    let target_files = only_files.or(owned_filter.as_ref());
    if target_files.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }

    let (sdks, roots) = read_head_sdk_manifests(repo_dir);
    let report = scan(
        repo_dir,
        &ScanOptions {
            scan_id: "bump-conformance".into(),
            include_tests,
            ..ScanOptions::default()
        },
    )?;
    let pins: Vec<CodePin> = report
        .usages
        .iter()
        .filter_map(CodePin::from_usage)
        .filter(|p| p.vendor == Vendor::Stripe)
        .collect();
    if pins.is_empty() && sdks.is_empty() {
        return Ok(Vec::new());
    }
    let unpinned: Vec<UnpinnedClient> = report
        .usages
        .iter()
        .filter_map(|usage| UnpinnedClient::from_usage(repo_dir, usage))
        .collect();
    let state = ConformanceContext {
        pins: &pins,
        unpinned: &unpinned,
        sdks: &sdks,
        roots: &roots,
        target_files,
        specs_dir,
    };

    let mut spec_cache: HashMap<String, Option<OperationIndex>> = HashMap::new();
    let mut findings = Vec::new();
    for usage in &report.usages {
        if !state.targets(usage) {
            continue;
        }
        let Some((wire_ver, sdk_ver)) = state.versions_for(&usage.span.file) else {
            continue;
        };
        let is_raw = usage.sdk_path == "rawRequest" || usage.sdk_path.starts_with("fetch ");
        let op_ver = if is_raw {
            wire_ver.as_str()
        } else {
            sdk_ver.as_str()
        };
        let active_index = spec_cache
            .entry(op_ver.to_owned())
            .or_insert_with(|| load_active_stripe_index(op_ver, specs_dir));
        check_stripe_usage_conformance(
            usage,
            &wire_ver,
            op_ver,
            active_index.as_ref(),
            &mut findings,
        );
    }
    check_typed_conformance(
        repo_dir,
        &state,
        &mut spec_cache,
        include_tests,
        &mut findings,
    )?;

    findings.sort_by(|a, b| {
        (&a.path, a.line, &a.rule_code, &a.title).cmp(&(&b.path, b.line, &b.rule_code, &b.title))
    });
    findings.dedup_by(|a, b| {
        a.path == b.path && a.line == b.line && a.rule_code == b.rule_code && a.title == b.title
    });
    Ok(findings)
}

struct ConformanceContext<'a> {
    pins: &'a [CodePin],
    unpinned: &'a [UnpinnedClient],
    sdks: &'a [SdkChange],
    roots: &'a [String],
    target_files: Option<&'a HashSet<String>>,
    specs_dir: Option<&'a Path>,
}

impl ConformanceContext<'_> {
    fn targets(&self, usage: &ApiUsage) -> bool {
        usage.vendor == "stripe"
            && self
                .target_files
                .is_none_or(|set| set.contains(&usage.span.file))
    }

    fn versions_for(&self, file: &str) -> Option<(String, String)> {
        active_stripe_versions_for_file(file, self.pins, self.unpinned, self.sdks, self.roots)
    }
}

fn check_typed_conformance(
    repo_dir: &Path,
    state: &ConformanceContext<'_>,
    spec_cache: &mut HashMap<String, Option<OperationIndex>>,
    include_tests: bool,
    findings: &mut Vec<ApiConformanceFinding>,
) -> Result<(), CliError> {
    if let Some(files) = state.target_files {
        for file in files {
            if let Some((wire_ver, _)) = state.versions_for(file) {
                spec_cache
                    .entry(wire_ver.clone())
                    .or_insert_with(|| load_active_stripe_index(&wire_ver, state.specs_dir));
            }
        }
    }
    let mut combined = OperationIndex::new();
    let mut have_spec = false;
    for index in spec_cache.values().flatten() {
        combined.merge(index.clone());
        have_spec = true;
    }
    if !have_spec {
        return Ok(());
    }
    let typed_report = scan(
        repo_dir,
        &ScanOptions {
            scan_id: "bump-conformance-typed".into(),
            index: combined,
            include_tests,
            ..ScanOptions::default()
        },
    )?;
    for usage in &typed_report.usages {
        if !state.targets(usage)
            || !matches!(
                usage.kind,
                UsageKind::TypedValue | UsageKind::WebhookHandler
            )
        {
            continue;
        }
        if let Some((wire_ver, _)) = state.versions_for(&usage.span.file) {
            check_stripe_field_conformance(usage, &wire_ver, findings);
        }
    }
    Ok(())
}

fn check_stripe_usage_conformance(
    usage: &ApiUsage,
    wire_ver: &str,
    op_ver: &str,
    active_index: Option<&OperationIndex>,
    findings: &mut Vec<ApiConformanceFinding>,
) {
    if usage.kind == UsageKind::Call {
        let is_raw = usage.sdk_path == "rawRequest" || usage.sdk_path.starts_with("fetch ");
        let mut candidates: Vec<OperationRef> = Vec::new();
        if let Some(op) = &usage.operation {
            candidates.push(op.clone());
        }
        if !is_raw {
            for candidate in OperationIndex::stripe_convention_candidates(&usage.sdk_path) {
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
        let line = usize::try_from(usage.span.start.line)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut matched_catalog = false;
        for op in &candidates {
            if let Some(rem) = known_operation_removal(op.method.as_str(), &op.path, op_ver) {
                findings.push(ApiConformanceFinding {
                    path: usage.span.file.clone(),
                    line,
                    vendor: "stripe".to_owned(),
                    rule_code: "api:removed_operation".to_owned(),
                    title: format!(
                        "{} {} was removed in Stripe API {}",
                        op.method, op.path, rem.removed_in
                    ),
                    detail: format!(
                        "Active Stripe API version is {op_ver}. Replace with {}.",
                        rem.replacement
                    ),
                    blocking: true,
                });
                matched_catalog = true;
                break;
            }
        }
        if !matched_catalog && let Some(index) = active_index {
            if is_raw {
                if let Some(op) = &usage.operation
                    && index.template(op.method, &op.path).is_none()
                {
                    findings.push(ApiConformanceFinding {
                        path: usage.span.file.clone(),
                        line,
                        vendor: "stripe".to_owned(),
                        rule_code: "api:removed_operation".to_owned(),
                        title: format!("{} {} is not in Stripe API {op_ver}", op.method, op.path),
                        detail: format!(
                            "Active Stripe API version is {op_ver}. Operation is not defined in \
                             this Stripe API version."
                        ),
                        blocking: true,
                    });
                }
            } else if index.resolve_stripe(&usage.sdk_path).is_none()
                && let Some(op) = OperationIndex::stripe_convention(&usage.sdk_path)
            {
                findings.push(ApiConformanceFinding {
                    path: usage.span.file.clone(),
                    line,
                    vendor: "stripe".to_owned(),
                    rule_code: "api:removed_operation".to_owned(),
                    title: format!("{} {} is not in Stripe API {op_ver}", op.method, op.path),
                    detail: format!(
                        "Active Stripe API version is {op_ver}. Call `{}` is not defined in \
                         this Stripe API version.",
                        usage.sdk_path
                    ),
                    blocking: true,
                });
            }
        }
    }
    check_stripe_field_conformance(usage, wire_ver, findings);
}

fn check_stripe_field_conformance(
    usage: &ApiUsage,
    wire_ver: &str,
    findings: &mut Vec<ApiConformanceFinding>,
) {
    if usage.response_fields.is_empty() {
        return;
    }
    let object_or_path = match usage.kind {
        UsageKind::TypedValue => Some(usage.sdk_path.as_str()),
        UsageKind::Call | UsageKind::WebhookHandler => {
            usage.operation.as_ref().map(|op| op.path.as_str())
        }
        UsageKind::ClientInit | UsageKind::VersionPin => None,
    };
    let Some(object_or_path) = object_or_path else {
        return;
    };
    for field in &usage.response_fields {
        let field_path = field.path.to_string();
        if let Some(rem) = known_field_removal(object_or_path, &field_path, wire_ver) {
            findings.push(ApiConformanceFinding {
                path: field.span.file.clone(),
                line: usize::try_from(field.span.start.line)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1),
                vendor: "stripe".to_owned(),
                rule_code: "api:removed_field".to_owned(),
                title: format!(
                    "{} was removed in Stripe API {}",
                    rem.path_or_field, rem.removed_in
                ),
                detail: format!(
                    "Active Stripe API version is {wire_ver}. Replace with {}.",
                    rem.replacement
                ),
                blocking: true,
            });
        }
    }
}

fn conformance_changed_files(repo_dir: &Path, base_ref: &str) -> Result<HashSet<String>, CliError> {
    let base_sha = commit_of(repo_dir, "--base", base_ref)?;
    let compare_base = git(
        repo_dir,
        &["merge-base", "--end-of-options", &base_sha, "HEAD"],
    )
    .map_or(base_sha, |out| {
        String::from_utf8_lossy(&out).trim().to_owned()
    });
    let diff = git(
        repo_dir,
        &[
            "diff",
            "--relative",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--end-of-options",
            &compare_base,
        ],
    )?;
    let mut files: HashSet<String> = nul_separated(&diff).into_iter().collect();
    if let Ok(untracked) = git(
        repo_dir,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ) {
        files.extend(nul_separated(&untracked));
    }
    Ok(files)
}

fn relative_repo_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let mut out = String::new();
    for component in relative.components() {
        if let Component::Normal(part) = component {
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(&part.to_string_lossy());
        }
    }
    out
}

fn is_manifest_name(name: &str) -> bool {
    matches!(
        name,
        "Cargo.toml" | "package.json" | "pyproject.toml" | "setup.py" | "setup.cfg" | "Pipfile"
    ) || (name.starts_with("requirements")
        && Path::new(name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("txt")))
}

fn read_capped_text(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    if size > MAX_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    Some(gitgo_core::encoding::decode_text_lossy(&bytes).text)
}

fn read_head_sdk_manifests(repo_dir: &Path) -> (Vec<SdkChange>, Vec<String>) {
    let mut roots: BTreeSet<String> = BTreeSet::new();
    roots.insert(String::new());
    let mut manifest_changes = Vec::new();
    let walker = WalkBuilder::new(repo_dir)
        .require_git(false)
        .parents(false)
        .git_global(false)
        .follow_links(false)
        .hidden(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|t| t.is_dir()) {
                return true;
            }
            entry.file_name().to_str().is_none_or(|name| {
                name != ".git" && !EXCLUDED_DIRS.contains(&name) && !name.starts_with('.')
            })
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let rel = relative_repo_path(repo_dir, entry.path());
        if rel.is_empty() {
            continue;
        }
        let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
        if is_manifest_name(name) {
            roots.insert(dir.to_owned());
        }
        if manifest_changes.len() < MAX_VERSION_FILES
            && is_candidate(&rel)
            && !is_code(&rel)
            && let Some(text) = read_capped_text(entry.path())
        {
            manifest_changes.push(FileChange {
                path: rel,
                base: None,
                head: Some(text),
            });
        }
    }
    let detected = detect(&manifest_changes);
    let sdks = detected
        .sdk_changes
        .into_iter()
        .filter(|s| s.vendor == Vendor::Stripe)
        .collect();
    (sdks, roots.into_iter().collect())
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn covers_dir(parent: &str, child: &str) -> bool {
    parent.is_empty()
        || child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn package_of_path<'r>(file: &str, roots: &'r [String]) -> &'r str {
    let dir = dir_of(file);
    roots
        .iter()
        .filter(|root| covers_dir(root, dir))
        .max_by_key(|root| root.len())
        .map_or("", String::as_str)
}

fn stripe_sdk_for_file(
    sdks: &[SdkChange],
    file: &str,
) -> (Option<&'static str>, Option<&'static str>) {
    let ecosystem = Ecosystem::of_code(file);
    let file_dir = dir_of(file);
    let chosen = sdks
        .iter()
        .filter(|s| {
            s.vendor == Vendor::Stripe
                && s.sdk.ecosystem() == ecosystem
                && s.to_version.is_some()
                && (ecosystem != Ecosystem::Npm || covers_dir(dir_of(&s.path), file_dir))
        })
        .max_by_key(|s| (dir_of(&s.path).len(), s.source == SourceKind::Lockfile));
    let Some(sdk) = chosen else {
        return (None, None);
    };
    let Some(version) = sdk.to_version else {
        return (None, None);
    };
    let default_ver = match stripe_default_api(sdk.sdk, version) {
        DefaultApi::Pinned { api, .. } => Some(api),
        DefaultApi::AccountDefault { .. } | DefaultApi::Unknown => None,
    };
    (default_ver, built_for(sdk.sdk, version))
}

fn active_stripe_versions_for_file(
    file: &str,
    pins: &[CodePin],
    unpinned: &[UnpinnedClient],
    sdks: &[SdkChange],
    roots: &[String],
) -> Option<(String, String)> {
    let ecosystem = Ecosystem::of_code(file);
    let pkg = package_of_path(file, roots);
    let (sdk_default, sdk_built_for) = stripe_sdk_for_file(sdks, file);

    let file_pin = pins
        .iter()
        .filter(|p| p.path == file)
        .map(|p| p.value.as_str())
        .max();
    let pkg_pin = pins
        .iter()
        .filter(|p| {
            Ecosystem::of_code(&p.path) == ecosystem && package_of_path(&p.path, roots) == pkg
        })
        .map(|p| p.value.as_str())
        .max();
    let pkg_has_unpinned = unpinned.iter().any(|u| {
        Ecosystem::of_code(&u.path) == ecosystem && package_of_path(&u.path, roots) == pkg
    });
    let file_is_unpinned = unpinned.iter().any(|u| u.path == file);

    let wire_ver = if let Some(pin) = file_pin {
        pin
    } else if file_is_unpinned {
        sdk_default?
    } else if let Some(pin) = pkg_pin.filter(|_| !pkg_has_unpinned) {
        pin
    } else {
        sdk_default.or(pkg_pin)?
    };
    let sdk_ver = match sdk_built_for {
        Some(built) if api_version_gte(built, wire_ver) => built,
        _ => wire_ver,
    };
    Some((wire_ver.to_owned(), sdk_ver.to_owned()))
}

fn default_specs_cache_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("gitgo/specs"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".cache/gitgo/specs"))
}

fn load_active_stripe_index(version: &str, specs_dir: Option<&Path>) -> Option<OperationIndex> {
    let rel = spec_file(Vendor::Stripe, version);
    let candidates = [
        specs_dir.map(|dir| dir.join(&rel)),
        default_specs_cache_dir().map(|dir| dir.join(&rel)),
    ];
    for path in candidates.into_iter().flatten() {
        if path.is_file()
            && let Ok(doc) = read_spec(&path)
        {
            return Some(OperationIndex::from_document(&doc));
        }
    }
    None
}

fn markdown_cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn apply_conformance(
    conformance: &[ApiConformanceFinding],
    fail_on: FailOn,
    rendered: &mut report::Rendered,
) {
    if conformance.is_empty() {
        return;
    }
    let blocking = conformance.iter().filter(|f| f.blocking).count();
    if blocking > 0 && fail_on != FailOn::Never {
        rendered.conclusion = Conclusion::Failure;
    }
    if rendered.title == "API versions unchanged"
        || rendered.title == "No breaking API changes reach this branch"
    {
        rendered.title = format!(
            "{} in changed files",
            plural(
                conformance.len(),
                "breaking API conformance issue",
                "breaking API conformance issues"
            )
        );
    }
    let mut section = String::from("### API conformance\n\n");
    let _ = writeln!(
        section,
        "**{}** found in changed files against the active API version:\n",
        plural(conformance.len(), "issue", "issues")
    );
    section.push_str("| Severity | Where | Issue |\n|---|---|---|\n");
    for finding in conformance {
        let severity = if finding.blocking {
            "Breaking"
        } else {
            "Risky"
        };
        let loc = markdown_code(&format!("{}:{}", finding.path, finding.line));
        let msg = markdown_cell(&format!("{} — {}", finding.title, finding.detail));
        let _ = writeln!(section, "| {severity} | {loc} | {msg} |");
    }
    section.push('\n');
    if let Some(pos) = rendered.summary.rfind("<sub>Checked at") {
        rendered.summary.insert_str(pos, &section);
    } else {
        rendered.summary.push_str(&section);
    }
}

fn conformance_for_bump(
    args: &BumpArgs,
    changed: &[ChangedPath],
    results: &[(VersionChange, Checked)],
) -> Result<Vec<ApiConformanceFinding>, CliError> {
    let changed_code: HashSet<String> = changed
        .iter()
        .filter_map(|(_, new)| new.as_ref())
        .filter(|path| is_code(path))
        .cloned()
        .collect();
    if changed_code.is_empty() {
        return Ok(Vec::new());
    }
    let mut conformance = if args.include_tests {
        check_api_conformance_with_options(
            &args.path,
            None,
            args.specs.as_deref(),
            Some(&changed_code),
            true,
        )?
    } else {
        check_api_conformance(&args.path, None, args.specs.as_deref(), Some(&changed_code))?
    };
    let reported_sites: HashSet<(String, usize)> = results
        .iter()
        .filter_map(|(_, checked)| match checked {
            Checked::Compared { impacts, .. } => Some(impacts.iter().map(|i| {
                let focus = i.focus();
                (
                    focus.file.clone(),
                    usize::try_from(focus.start.line)
                        .unwrap_or(usize::MAX)
                        .saturating_add(1),
                )
            })),
            _ => None,
        })
        .flatten()
        .collect();
    conformance.retain(|f| !reported_sites.contains(&(f.path.clone(), f.line)));
    Ok(conformance)
}

fn markdown(
    results: &[(VersionChange, Checked)],
    conformance: &[ApiConformanceFinding],
    rendered: &report::Rendered,
) -> String {
    let (mut breaking, mut risky) = (0usize, 0usize);
    for (_, checked) in results {
        if let Checked::Compared { impacts, .. } = checked {
            for impact in impacts {
                match impact.change.severity {
                    Severity::Breaking => breaking += 1,
                    Severity::Risky => risky += 1,
                    Severity::Info => {}
                }
            }
        }
    }
    for finding in conformance {
        if finding.blocking {
            breaking += 1;
        } else {
            risky += 1;
        }
    }
    let mut md = format!("### GitGo: {}\n\n{}", rendered.title, rendered.summary);
    if let Some(line) = crate::badge::bump_markdown_line(breaking, risky, rendered.conclusion) {
        if !md.ends_with('\n') {
            md.push('\n');
        }
        let _ = writeln!(md, "\n{line}");
    }
    md.split('\n').map(clean).collect::<Vec<_>>().join("\n")
}

pub(crate) fn bump(args: &BumpArgs) -> Result<ExitCode, CliError> {
    let (output, conclusion) = bump_run(args)?;
    write_stdout(&output)?;
    Ok(if conclusion == Conclusion::Failure {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[allow(clippy::similar_names)] // `changed` paths and their `changes`.
fn bump_run(args: &BumpArgs) -> Result<(String, Conclusion), CliError> {
    let args = &at_top_level(args);
    let repo = args.path.as_path();
    let (head_sha, base) = commits(args)?;
    let changed = changed_files(repo, &base, &head_sha)?;
    let (changes, skipped) = file_changes(repo, &base, &head_sha, &changed)?;
    let detection = detect(&changes);
    for (path, why) in &detection.unreadable {
        eprintln!("gitgo: warning: {}: {}", clean(path), one_line(why));
    }
    // A new SDK release reaches every package, also those whose pin the
    // pull request leaves alone: their pins decide what they are checked for.
    let sdk_moves = detection
        .sdk_changes
        .iter()
        .any(gitgo_bump::SdkChange::is_upgrade_or_downgrade);
    let (pins, unpinned) = if sdk_moves {
        head_pins(args)?
    } else {
        (Vec::new(), Vec::new())
    };
    let resolved = if detection.is_empty() {
        Vec::new()
    } else {
        resolve(&detection, &pins)
    };
    if args.list_specs {
        let listed = list_specs(&resolved);
        if listed.is_empty() {
            // Stdout stays one line per description for scripts.
            eprintln!("gitgo: no API version changes since the base: nothing to download");
        }
        return Ok((listed, Conclusion::Success));
    }

    let mut results = compare_all(args, repo, resolved)?;
    drop_reported(&mut results);
    let conformance = conformance_for_bump(args, &changed, &results)?;
    let warnings = not_covered(&mut results, &unpinned, skipped, args.format);
    let findings: Vec<Finding<'_>> = results
        .iter()
        .map(|(change, checked)| Finding {
            change,
            outcome: match checked {
                Checked::Unchanged => Outcome::Unchanged,
                Checked::Compared { diff, impacts } => Outcome::Compared { diff, impacts },
                Checked::NotCompared(reason) => Outcome::NotCompared { reason },
            },
        })
        .collect();
    let ctx = Context {
        head_sha: &head_sha,
        blob_base: args.link_base.as_deref(),
        fail_on: match args.fail_on {
            FailOn::Breaking => report::FailOn::Breaking,
            FailOn::Risky => report::FailOn::Risky,
            FailOn::Never => report::FailOn::Never,
        },
        fix: FixAction::None,
    };
    let mut rendered = report::render(&findings, &ctx);
    apply_conformance(&conformance, args.fail_on, &mut rendered);
    skipped.mark(&mut rendered);
    let output = match args.format {
        BumpFormat::Text => text(&results, &conformance, &rendered, &unpinned) + &skipped.text(),
        // Markdown keeps its lines; what is on them is escaped.
        BumpFormat::Markdown => markdown(&results, &conformance, &rendered),
        BumpFormat::Json => json(&results, &conformance, &rendered, skipped, &warnings)?,
    };
    Ok((output, rendered.conclusion))
}

fn compare_all(
    args: &BumpArgs,
    repo: &Path,
    resolved: Vec<VersionChange>,
) -> Result<Vec<(VersionChange, Checked)>, CliError> {
    let roots = if resolved.is_empty() {
        Vec::new()
    } else {
        package_roots(repo)?
    };
    let mut results = Vec::new();
    for change in resolved {
        let checked = if !change.moves() {
            match &change.sdk_built_for {
                Some((from, to)) => {
                    let versions = (from.as_str(), to.as_str());
                    compare(args, &roots, &change, versions, Look::SdkMethods)?
                }
                None => match change.built_for_unknown_reason() {
                    Some(reason) => Checked::NotCompared(reason),
                    None => Checked::Unchanged,
                },
            }
        } else if let Some(versions) = change.versions() {
            compare(args, &roots, &change, versions, Look::Everything)?
        } else {
            Checked::NotCompared(change.not_compared_reason())
        };
        results.push((change, checked));
    }
    Ok(results)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A git repository in a new temporary directory, removed on drop.
    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "gitgo-bump-unit-{}-{nanos:x}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).unwrap();
            let repo = Self(dir);
            repo.run(&["init", "--quiet", "-b", "main"]);
            repo
        }

        /// `git args` here, as the test's own setup: none of this machine's
        /// config, a fixed identity.
        fn run(&self, args: &[&str]) -> String {
            let out = Process::new("git")
                .arg("-C")
                .arg(&self.0)
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        fn commit_file(&self, name: &str, content: &str) -> String {
            self.commit_bytes(name, content.as_bytes())
        }

        fn commit_bytes(&self, name: &str, content: &[u8]) -> String {
            let full = self.0.join(name);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&full, content).unwrap();
            self.run(&["add", "--", name]);
            self.run(&["commit", "--quiet", "-m", name]);
            self.run(&["rev-parse", "HEAD"])
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _removed = std::fs::remove_dir_all(&self.0);
        }
    }

    fn args(repo: &Repo, base: &str) -> BumpArgs {
        BumpArgs {
            path: repo.0.clone(),
            base: base.to_owned(),
            head: "HEAD".to_owned(),
            specs: None,
            list_specs: false,
            format: BumpFormat::Text,
            fail_on: FailOn::Breaking,
            link_base: None,
            include_heuristic: false,
            include_tests: false,
        }
    }

    /// With no merge base (unrelated histories, or a shallow clone), the
    /// base commit `--base` named is compared, not the name: here `x` is
    /// also a file, which git would read as a path.
    #[test]
    fn the_base_is_compared_by_its_commit_not_its_name() {
        let repo = Repo::new();
        let base = repo.commit_file("other", "unrelated history\n");
        repo.run(&["branch", "x"]);
        repo.run(&["checkout", "--quiet", "--orphan", "main-line"]);
        repo.run(&["rm", "--quiet", "-r", "--cached", "--", "other"]);
        std::fs::remove_file(repo.0.join("other")).unwrap();
        let head = repo.commit_file("x", "a file named like the base branch\n");
        let (head_sha, base_sha) = commits(&args(&repo, "x")).unwrap();
        assert_eq!(
            (head_sha.as_str(), base_sha.as_str()),
            (head.as_str(), base.as_str())
        );
        assert!(changed_files(&repo.0, &base_sha, &head_sha).is_ok());
    }

    #[test]
    fn a_revision_that_looks_like_an_option_is_refused() {
        let repo = Repo::new();
        repo.commit_file("a", "a\n");
        let err = commit_of(&repo.0, "--base", "--output=/dev/null").unwrap_err();
        assert!(err.to_string().contains("cannot start with `-`"), "{err}");
    }

    /// A transport the checkout's config allows is still refused: the same
    /// rule a partial clone's lazy fetch goes through.
    #[test]
    fn git_on_a_checkout_uses_no_transport_its_config_allows() {
        let repo = Repo::new();
        repo.commit_file("a", "a\n");
        let marker = repo.0.join("transport-ran");
        repo.run(&["config", "protocol.ext.allow", "always"]);
        let url = format!("ext::sh -c touch% {}", marker.display());
        repo.run(&["config", "remote.origin.url", &url]);
        let fetched = git(&repo.0, &["fetch", "origin"]);
        assert!(
            !marker.exists(),
            "the checkout's transport ran: {fetched:?}"
        );
        assert!(fetched.is_err());
    }

    /// A directory laid out as a bare repository is not taken as one.
    #[test]
    fn git_takes_no_bare_repository_for_the_checkout() {
        let repo = Repo::new();
        let bare = repo.0.join("bare");
        for dir in ["objects", "refs"] {
            std::fs::create_dir_all(bare.join(dir)).unwrap();
        }
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(bare.join("config"), "[core]\n\tbare = true\n").unwrap();
        let found = git(&bare, &["rev-parse", "--git-dir"]);
        assert!(found.is_err(), "{found:?}");
    }

    /// Replace refs in the checkout do not change the files that are read.
    #[test]
    fn replace_refs_do_not_change_what_is_read() {
        let repo = Repo::new();
        let head = repo.commit_file("a", "real\n");
        let real = repo.run(&["rev-parse", "HEAD:a"]);
        std::fs::write(repo.0.join("fake"), "fake\n").unwrap();
        let fake = repo.run(&["hash-object", "-w", "fake"]);
        repo.run(&["replace", &real, &fake]);
        assert_eq!(show(&repo.0, &head, "a").as_deref(), Some("real\n"));
        assert_eq!(
            show_batch(&repo.0, &[(&head, "a"), (&head, "missing")]),
            vec![Some("real\n".to_owned()), None]
        );
    }

    #[test]
    fn show_batch_handles_spaces_trees_and_missing_objects() {
        let repo = Repo::new();
        std::fs::create_dir_all(repo.0.join("sub dir")).unwrap();
        let head = repo.commit_file("sub dir/my file.txt", "line1\nline2\n");
        let got = show_batch(
            &repo.0,
            &[
                (&head, "sub dir/my file.txt"),
                (&head, "sub dir"),
                (&head, "sub dir/does not exist.txt"),
            ],
        );
        assert_eq!(got, vec![Some("line1\nline2\n".to_owned()), None, None]);
    }

    #[test]
    fn code_files_touching_versions_matches_version_and_session() {
        let repo = Repo::new();
        let base = repo.commit_file("a.ts", "export const x = 1;\n");
        repo.commit_file(
            "b.ts",
            "const s = new Stripe(k, { apiVersion: '2024-06-20' });\n",
        );
        repo.commit_file("c.py", "s = shopify.Session(shop, '2024-07', token)\n");
        let head = repo.commit_file("d.ts", "export const y = 2;\n");
        let found = code_files_touching_versions(&repo.0, &base, &head).unwrap();
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            vec!["b.ts".to_owned(), "c.py".to_owned()]
        );
    }

    #[test]
    fn call_arguments_handles_escaped_quotes() {
        let args = call_arguments(r#"new Stripe("key\",still_key", { apiVersion: '2024-06-20' })"#)
            .expect("balanced");
        assert_eq!(
            args,
            vec![r#""key\",still_key""#, "{ apiVersion: '2024-06-20' }"]
        );
    }

    #[test]
    fn branch_on_stripe_v23_adding_removed_endpoint_fails_conformance_and_bump() {
        let repo = Repo::new();
        repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        let base = repo.commit_file(
            "utils/stripe/config.ts",
            "import Stripe from 'stripe';\n\
             export const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: null as any });\n",
        );
        repo.commit_file(
            "app/api/usage/route.ts",
            "import { stripe } from '../../../utils/stripe/config';\n\
             export async function GET(id: string) {\n\
               return stripe.subscriptionItems.listUsageRecordSummaries(id);\n\
             }\n",
        );

        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "app/api/usage/route.ts");
        assert_eq!(found[0].line, 3);
        assert_eq!(found[0].vendor, "stripe");
        assert_eq!(found[0].rule_code, "api:removed_operation");
        assert!(found[0].blocking);
        assert!(
            found[0].title.contains("2025-03-31.basil"),
            "{}",
            found[0].title
        );
        assert!(
            found[0].detail.contains("2026-11-18.endive")
                && found[0].detail.contains("event_summaries"),
            "{}",
            found[0].detail
        );

        // `gitgo bump` itself must report this as BREAKING in text, JSON and Markdown!
        let (text_out, conclusion) = bump_run(&args(&repo, &base)).unwrap();
        assert_eq!(conclusion, Conclusion::Failure, "{text_out}");
        assert!(text_out.contains("BREAKING"), "{text_out}");
        assert!(
            text_out.contains("app/api/usage/route.ts:3:1")
                && text_out.contains("2025-03-31.basil"),
            "{text_out}"
        );

        let mut json_args = args(&repo, &base);
        json_args.format = BumpFormat::Json;
        let (json_out, json_conclusion) = bump_run(&json_args).unwrap();
        assert_eq!(json_conclusion, Conclusion::Failure);
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["conclusion"], "failure");
        assert_eq!(parsed["findings"][0]["rule_id"], "api:removed_operation");
        assert_eq!(parsed["findings"][0]["file"], "app/api/usage/route.ts");

        let mut md_args = args(&repo, &base);
        md_args.format = BumpFormat::Markdown;
        let (md_out, md_conclusion) = bump_run(&md_args).unwrap();
        assert_eq!(md_conclusion, Conclusion::Failure);
        assert!(md_out.contains("### API conformance"), "{md_out}");
        assert!(md_out.contains("app/api/usage/route.ts:3"), "{md_out}");
    }

    #[test]
    fn conformance_flags_removed_fields_and_ignores_replacement_paths() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        repo.commit_file(
            "src/billing.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.KEY!, { apiVersion: null as any });\n\
             export async function periods(id: string) {\n\
               const sub = await stripe.subscriptions.retrieve(id);\n\
               return [sub.current_period_start, sub.items.data[0].current_period_end];\n\
             }\n",
        );

        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule_code, "api:removed_field");
        assert_eq!(found[0].line, 5);
        assert!(
            found[0].title.contains(
                "Subscription.current_period_start was removed in Stripe API 2025-03-31.basil"
            ),
            "{}",
            found[0].title
        );
    }

    #[test]
    fn conformance_checks_provided_openapi_spec_for_uncataloged_operations() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        repo.commit_file(
            "src/widgets.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.KEY!);\n\
             export async function run(id: string) {\n\
               await stripe.customers.retrieve(id);\n\
               await stripe.legacyWidgets.list();\n\
             }\n",
        );

        let specs_dir = repo.0.join(".specs");
        std::fs::create_dir_all(specs_dir.join("stripe")).unwrap();
        std::fs::write(
            specs_dir.join("stripe/2026-11-18.endive.json"),
            serde_json::json!({
                "openapi": "3.0.0",
                "info": { "title": "Stripe API", "version": "2026-11-18.endive" },
                "paths": {
                    "/v1/customers/{customer}": {
                        "get": { "responses": { "200": { "description": "ok" } } }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let found = check_api_conformance(&repo.0, Some(&base), Some(&specs_dir), None).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "src/widgets.ts");
        assert_eq!(found[0].line, 5);
        assert_eq!(found[0].rule_code, "api:removed_operation");
        assert_eq!(
            found[0].title,
            "GET /v1/legacy_widgets is not in Stripe API 2026-11-18.endive"
        );
    }

    #[test]
    fn show_and_show_batch_decode_utf16le_git_blobs() {
        let repo = Repo::new();
        let sample = "export type Database = { public: { Tables: {} } };\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in sample.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let head = repo.commit_bytes("types_db.ts", &bytes);
        assert_eq!(show(&repo.0, &head, "types_db.ts").as_deref(), Some(sample));
        assert_eq!(
            show_batch(&repo.0, &[(&head, "types_db.ts")]),
            vec![Some(sample.to_owned())]
        );
    }
}
