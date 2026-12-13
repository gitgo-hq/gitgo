//! `gitgo bump`: the vendor SDK and API version changes between two
//! commits, and the code each one breaks. The GitHub Action runs it on pull
//! requests; GitGo's GitHub App runs the same check on its side.
//!
//! The command never goes online. `--list-specs` prints the API
//! descriptions a check needs and where to download them; the check reads
//! them from `--specs DIR`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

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

use crate::cli_common::{
    GitEnvPolicy, exit_gate, gitgo_cache_dir, hardened_git, one_line, write_stdout,
};
use crate::render::{clean, plural};
use crate::{CliError, FailOn, read_spec};

/// Files larger than this are not read for versions.
const MAX_FILE_BYTES: u64 = 8 << 20;
/// Changed code files read in full to compare pinned versions.
const MAX_CODE_FILES: usize = 50;
/// Changed manifests and lockfiles read, each at both commits and up to
/// [`MAX_FILE_BYTES`]: a pull request from anyone may change thousands.
const MAX_VERSION_FILES: usize = 100;

#[derive(Debug, Clone, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent CLI flags for bump output and scanning modes"
)]
pub(crate) struct BumpArgs {
    /// The repository, checked out at `--head`.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// The commit to compare with: the pull request's base. Optional when
    /// `--list-specs` is passed (lists all specs used by the current tree).
    #[arg(long, value_name = "REF", required_unless_present = "list_specs")]
    base: Option<String>,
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
    /// Exit 3 when an API description a moved or used vendor version needs
    /// is missing, so its API impact was not checked. The first output line
    /// says which. Without it, a missing description is not an exit code.
    #[arg(long)]
    require_checked: bool,
    #[arg(long, value_enum, default_value_t = BumpFormat::Text)]
    format: BumpFormat,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,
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

/// Runs git read-only in a checkout that may come from anyone, so its
/// `.git/config` must not get to run a program (no fsmonitor, hooks, external
/// diff, transport protocols, lazy fetch, or replace refs). Every `diff` also
/// passes `--no-ext-diff --no-textconv`, and every revision or object comes
/// after `--end-of-options`. The global and system config stay: they are this
/// machine's, not the checkout's, and CI sets `safe.directory` there for a
/// checkout another user owns.
fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let out = hardened_git(repo, GitEnvPolicy::PreserveMachineConfig)
        .args(args)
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
    let mut child = hardened_git(repo, GitEnvPolicy::PreserveMachineConfig)
        .args(args)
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

/// Strictly validates a vendor/version path component so spec cache lookups
/// can never traverse outside `--specs` or the cache directory (rejecting
/// empty strings, `..`, `/`, `\`, NUL, leading/trailing dots, and any other
/// unsafe characters).
fn is_safe_spec_component(component: &str) -> bool {
    !component.is_empty()
        && !component.starts_with('.')
        && !component.ends_with('.')
        && !component.contains("..")
        && !component.contains('/')
        && !component.contains('\\')
        && !component.contains('\0')
        && component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The description of `api` the check reads: under `specs`, else in the
/// default cache, the places conformance reads too. Refuses unsafe version
/// components and symlinked vendor directories or spec files.
fn spec_file_for(specs: Option<&Path>, vendor: Vendor, api: &str) -> Option<PathBuf> {
    if !is_safe_spec_component(vendor.as_str()) || !is_safe_spec_component(api) {
        return None;
    }
    let rel = spec_file(vendor, api);
    [specs.map(Path::to_path_buf), default_specs_cache_dir()]
        .into_iter()
        .flatten()
        .find_map(|dir| {
            let vendor_dir = dir.join(vendor.as_str());
            let dir_meta = std::fs::symlink_metadata(&vendor_dir).ok()?;
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return None;
            }
            let path = dir.join(&rel);
            let file_meta = std::fs::symlink_metadata(&path).ok()?;
            (!file_meta.file_type().is_symlink() && file_meta.file_type().is_file()).then_some(path)
        })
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
    let mut docs = Vec::new();
    // Why a pass would not be one: a description stands in for another version.
    let mut stand_in = None;
    for api in [from, to] {
        if !is_safe_spec_component(api) {
            return Ok(Checked::NotCompared(format!(
                "invalid {vendor} API version `{api}`: refusing unsafe spec path."
            )));
        }
        let Some(file) = spec_file_for(args.specs.as_deref(), vendor, api) else {
            let Some(dir) = &args.specs else {
                if vendor == Vendor::Stripe
                    && let Some(missing) = [from, to]
                        .into_iter()
                        .find(|ver| stripe_spec_url(ver).is_none())
                {
                    return Ok(Checked::NotCompared(format!(
                        "GitGo has no bundled description of Stripe API version `{missing}` (nothing in code was checked; provide an OpenAPI spec at `--specs DIR/{}` to compare).",
                        spec_file(vendor, missing)
                    )));
                }
                return Ok(Checked::NotCompared(
                    "run with `--specs DIR` to compare; `--list-specs` prints what to download."
                        .into(),
                ));
            };
            let source = match vendor {
                Vendor::Stripe => stripe_spec_url(api),
                Vendor::Shopify => None,
            };
            let expected = dir.join(spec_file(vendor, api));
            return Ok(Checked::NotCompared(match source {
                Some(url) => format!(
                    "no description of {vendor} API version `{api}` at `{}` (download it from {url}); nothing in code was checked.",
                    expected.display()
                ),
                None => match vendor {
                    Vendor::Shopify => "GitGo cannot compare Shopify API versions yet.".to_owned(),
                    Vendor::Stripe => {
                        format!(
                            "GitGo has no bundled description of Stripe API version `{api}` (nothing in code was checked; provide an OpenAPI spec at `{}` via `--specs`).",
                            expected.display()
                        )
                    }
                },
            }));
        };
        let doc = read_spec(&file)?;
        // Stripe's descriptions state their version; one saved under another
        // version's name diffs the wrong pair. What that pair finds is
        // reported, but finding nothing is not a pass: it used to be one.
        let described = doc.api_version();
        if vendor == Vendor::Stripe && !described.is_empty() && described != api {
            eprintln!(
                "gitgo: warning: {} describes Stripe API version {}, not {}",
                clean(&file.display().to_string()),
                clean(described),
                clean(api)
            );
            let fetch = stripe_spec_url(api).map_or_else(
                || format!(" GitGo has no description of `{api}`."),
                |url| format!(" Download `{api}` from {url}."),
            );
            stand_in.get_or_insert(format!(
                "`{}` describes Stripe API version `{described}`, not `{api}`.{fetch}",
                file.display()
            ));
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
    // Code reads past an expanded id (`sub.discounts[].coupon` after
    // `expand: ['discounts']`), so changes inside expandable fields are
    // compared too. Some older pairs of descriptions are then past the
    // diff's work limit; those are compared without them.
    let expanded = DiffOptions {
        follow_expansions: look != Look::SdkMethods,
        ..options
    };
    let mut diff = diff_documents(old, new, &expanded)
        .or_else(|_| diff_documents(old, new, &options))
        .map_err(|source| CliError::Spec {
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
    if let (true, Some(reason)) = (impacts.is_empty(), stand_in) {
        return Ok(Checked::NotCompared(reason));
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
    findings.extend(
        conformance
            .iter()
            .filter(|finding| !is_not_checked(finding))
            .map(|finding| FindingJson {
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
            }),
    );
    // Calls not compared are not findings; they say what the check did not cover.
    let mut warnings = warnings.to_vec();
    warnings.extend(
        conformance
            .iter()
            .filter(|finding| is_not_checked(finding))
            .map(|finding| format!("{} — {}", finding.title, finding.detail)),
    );
    let body = BumpJson {
        conclusion: rendered.conclusion,
        title: &rendered.title,
        markdown: &rendered.summary,
        changes,
        findings,
        not_compared_files: Some(skipped.total()).filter(|n| *n > 0),
        warnings,
    };
    let mut text = serde_json::to_string_pretty(&body)?;
    text.push('\n');
    Ok(text)
}

#[allow(
    clippy::too_many_lines,
    reason = "linear text formatter for bump title, neutral banner, evidence, notes, and impacts"
)]
fn text(
    results: &[(VersionChange, Checked)],
    conformance: &[ApiConformanceFinding],
    rendered: &report::Rendered,
    unpinned: &[UnpinnedClient],
) -> String {
    let mut out = format!("{}\n", clean(&rendered.title));
    if rendered.conclusion == Conclusion::Neutral {
        out.push_str(
            "warning: not checked — one or more API/SDK checks could not be completed (exit 0 does not mean code was verified)\n",
        );
    }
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
            let also = if pin.also_in.is_empty() {
                String::new()
            } else {
                const SHOWN: usize = 3;
                let mut names: Vec<String> = pin
                    .also_in
                    .iter()
                    .take(SHOWN)
                    .map(|p| clean(p).into_owned())
                    .collect();
                if pin.also_in.len() > SHOWN {
                    names.push("…".to_owned());
                }
                format!(" (+{} more: {})", pin.also_in.len(), names.join(", "))
            };
            let _ = writeln!(
                out,
                "  pinned {} -> {} in {}{also}",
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
        for note in &change.notes {
            if !note.text.contains("creates a client without apiVersion:") {
                let _ = writeln!(out, "  note: {}", clean(&note.text));
            }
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
        let severity = if is_not_checked(finding) {
            "NOT CHECKED"
        } else if finding.blocking {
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
/// itself, not as a link, mention or HTML. Backticks and control characters
/// are dropped, pipes escaped for tables, and text containing backslashes
/// falls back to [`markdown_cell`] so `\|` cannot break out of a table cell.
fn markdown_code(text: &str) -> String {
    let clean: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| *c != '`' && !c.is_control())
        .collect();
    if clean.is_empty() {
        return "` `".to_owned();
    }
    if clean.contains('\\') {
        return markdown_cell(&clean);
    }
    format!("`{}`", clean.replace('|', "\\|"))
}

/// `vendor version url file` for every description the check needs: the
/// versions the moves name, pinned/SDK versions, and the Stripe versions
/// changed call sites use.
fn list_specs(
    resolved: &[VersionChange],
    pinned: &[CodePin],
    head_sdks: &[SdkChange],
    call_site_versions: &BTreeSet<String>,
) -> String {
    let mut needed = BTreeSet::new();
    for api in call_site_versions {
        needed.insert((Vendor::Stripe, api.clone()));
    }
    // The version each code pin names is checked even when no SDK moved.
    for pin in pinned.iter().filter(|p| p.vendor == Vendor::Stripe) {
        needed.insert((pin.vendor, pin.value.clone()));
    }
    // Installed Stripe SDK manifests/lockfiles decide active versions for
    // conformance checks even when the SDK did not change in this diff.
    for sdk in head_sdks.iter().filter(|s| s.vendor == Vendor::Stripe) {
        if let Some(version) = sdk.to_version {
            if let DefaultApi::Pinned { api, .. } = stripe_default_api(sdk.sdk, version) {
                needed.insert((Vendor::Stripe, api.to_owned()));
            }
            if let Some(api) = built_for(sdk.sdk, version) {
                needed.insert((Vendor::Stripe, api.to_owned()));
            }
        }
    }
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
    let base_ref = args.base.as_deref().ok_or_else(|| {
        CliError::Git("--base <REF> is required unless --list-specs is passed".into())
    })?;
    let base_sha = commit_of(repo, "--base", base_ref)?;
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

/// Metadata attached to a grouped `api:not_checked` finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotCheckedMeta {
    pub(crate) calls: usize,
    pub(crate) unknown_version: bool,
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
    pub(crate) not_checked: Option<NotCheckedMeta>,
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
    Ok(conformance_run(repo_dir, base_ref, specs_dir, only_files, false)?.findings)
}

/// What the conformance pass found, and what it could not check.
#[derive(Debug, Default)]
struct ConformanceRun {
    findings: Vec<ApiConformanceFinding>,
    /// Changed Stripe call sites checked against the catalog or a loaded
    /// description.
    checked_sites: usize,
    /// Stripe API versions the changed call sites use (request and SDK).
    versions: BTreeSet<String>,
    /// Versions with no description loaded, and the call sites waiting on them.
    unloaded_versions: BTreeSet<String>,
    unloaded_sites: usize,
    /// Changed Stripe call sites with no resolvable API version.
    unknown_version_sites: usize,
    /// Changed Stripe call sites that map to no API operation: not compared.
    unmapped_sites: usize,
}

impl ConformanceRun {
    /// The check run title for a check whose versions did not move, when
    /// this pass checked or could not check something: says which.
    fn unchanged_title(&self, blocking: usize) -> Option<String> {
        let issues = || {
            format!(
                "{} in changed files",
                plural(
                    self.findings.len(),
                    "breaking API conformance issue",
                    "breaking API conformance issues"
                )
            )
        };
        let joined = |set: &BTreeSet<String>| {
            set.iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        if blocking > 0 {
            return Some(issues());
        }
        if !self.unloaded_versions.is_empty() {
            return Some(format!(
                "{} not checked: description for Stripe API {} not loaded",
                plural(
                    self.unloaded_sites,
                    "changed call site",
                    "changed call sites"
                ),
                joined(&self.unloaded_versions)
            ));
        }
        if self.unmapped_sites > 0 {
            let checked = if self.checked_sites > 0 {
                format!(
                    "{} checked against Stripe API {}; ",
                    plural(
                        self.checked_sites,
                        "changed call site",
                        "changed call sites"
                    ),
                    joined(&self.versions)
                )
            } else {
                String::new()
            };
            return Some(format!(
                "No API version change; {checked}{} not checked: no API operation found for them",
                plural(
                    self.unmapped_sites,
                    "changed call site",
                    "changed call sites"
                )
            ));
        }
        if self.checked_sites > 0 {
            return Some(format!(
                "No API version change; {} checked against Stripe API {}",
                plural(
                    self.checked_sites,
                    "changed call site",
                    "changed call sites"
                ),
                joined(&self.versions)
            ));
        }
        (!self.findings.is_empty()).then(issues)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates active-version resolution, call/typed conformance, and stale lockfile checks"
)]
fn conformance_run(
    repo_dir: &Path,
    base_ref: Option<&str>,
    specs_dir: Option<&Path>,
    only_files: Option<&HashSet<String>>,
    include_tests: bool,
) -> Result<ConformanceRun, CliError> {
    let owned_filter = match (only_files, base_ref) {
        (Some(_), _) | (None, None) => None,
        (None, Some(base)) => Some(conformance_changed_files(repo_dir, base)?),
    };
    let target_files = only_files.or(owned_filter.as_ref());
    if target_files.is_some_and(HashSet::is_empty) {
        return Ok(ConformanceRun::default());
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
    let has_targeted_stripe = report.usages.iter().any(|usage| state.targets(usage));
    if !has_targeted_stripe && pins.is_empty() && sdks.is_empty() {
        return Ok(ConformanceRun::default());
    }

    let mut spec_cache: HashMap<String, Option<OperationIndex>> = HashMap::new();
    let mut run = ConformanceRun::default();
    let mut unchecked: UncheckedCalls = BTreeMap::new();
    for usage in &report.usages {
        if !state.targets(usage) {
            continue;
        }
        let Some((wire_ver, sdk_ver)) = state.versions_for(&usage.span.file) else {
            if usage.kind == UsageKind::Call {
                run.unknown_version_sites += 1;
                unchecked
                    .entry(None)
                    .or_default()
                    .push(UncheckedCall::of(usage));
            }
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
        if usage.kind == UsageKind::Call {
            run.versions.insert(wire_ver.clone());
            run.versions.insert(op_ver.to_owned());
        }
        let outcome = check_stripe_usage_conformance(
            usage,
            &wire_ver,
            op_ver,
            active_index.as_ref(),
            &mut run.findings,
            &mut unchecked,
        );
        if usage.kind != UsageKind::Call {
            continue;
        }
        match outcome {
            CallCheck::Checked => run.checked_sites += 1,
            CallCheck::Unmapped => run.unmapped_sites += 1,
            CallCheck::NotLoaded => {
                run.unloaded_sites += 1;
                run.unloaded_versions.insert(op_ver.to_owned());
            }
        }
    }
    if !pins.is_empty() || !sdks.is_empty() {
        check_typed_conformance(
            repo_dir,
            &state,
            &mut spec_cache,
            include_tests,
            &mut run.findings,
        )?;
    }
    run.findings.extend(stale_lockfile_findings(&sdks));
    push_unchecked_findings(unchecked, &mut run.findings);

    run.findings.sort_by(|a, b| {
        (&a.path, a.line, &a.rule_code, &a.title).cmp(&(&b.path, b.line, &b.rule_code, &b.title))
    });
    run.findings.dedup_by(|a, b| {
        a.path == b.path && a.line == b.line && a.rule_code == b.rule_code && a.title == b.title
    });
    Ok(run)
}

/// The manifest entry that names the same package as `lock`, in the same
/// directory, with a version.
fn manifest_pin_for<'a>(sdks: &'a [SdkChange], lock: &SdkChange) -> Option<&'a SdkChange> {
    sdks.iter().find(|m| {
        m.vendor == Vendor::Stripe
            && m.source == SourceKind::Manifest
            && m.sdk.ecosystem() == lock.sdk.ecosystem()
            && m.package == lock.package
            && dir_of(&m.path) == dir_of(&lock.path)
            && m.to_version.is_some()
    })
}

/// A lockfile that installs another version than its manifest requires: a
/// warning, since the install would fix it. Removal checks use the manifest.
fn stale_lockfile_findings(sdks: &[SdkChange]) -> Vec<ApiConformanceFinding> {
    sdks.iter()
        .filter(|lock| lock.vendor == Vendor::Stripe && lock.source == SourceKind::Lockfile)
        .filter_map(|lock| {
            let manifest = manifest_pin_for(sdks, lock)?;
            let (wanted, installed) = (manifest.to_version?, lock.to_version?);
            (wanted != installed).then(|| ApiConformanceFinding {
                path: lock.path.clone(),
                line: lock
                    .line
                    .map_or(1, |line| usize::try_from(line).unwrap_or(1)),
                vendor: "stripe".to_owned(),
                rule_code: "api:stale_lockfile".to_owned(),
                title: format!(
                    "{} says stripe {wanted} and the lockfile says {installed}",
                    manifest.path
                ),
                detail: format!(
                    "Run the install to bring the lockfile in line with the manifest. Removal \
                     checks use {wanted}."
                ),
                blocking: false,
                not_checked: None,
            })
        })
        .collect()
}

/// Emit one grouped `api:not_checked` finding per active Stripe API version
/// (or `None` when no version could be resolved).
fn push_unchecked_findings(unchecked: UncheckedCalls, findings: &mut Vec<ApiConformanceFinding>) {
    for (version, mut calls) in unchecked {
        calls.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
        let names: Vec<String> = calls.iter().map(|c| c.name.clone()).collect();
        let (title, detail) = wording::calls_not_checked(version.as_deref(), &names);
        let first = &calls[0];
        findings.push(ApiConformanceFinding {
            path: first.path.clone(),
            line: first.line,
            vendor: "stripe".to_owned(),
            rule_code: NOT_CHECKED_RULE.to_owned(),
            title,
            detail,
            blocking: false,
            not_checked: Some(NotCheckedMeta {
                calls: calls.len(),
                unknown_version: version.is_none(),
            }),
        });
    }
}

/// The rule code of a call GitGo could not compare with the API.
pub(crate) const NOT_CHECKED_RULE: &str = "api:not_checked";

/// A call that could not be compared, with the call's location and the
/// name a reader knows it by.
#[derive(Debug, Clone)]
struct UncheckedCall {
    path: String,
    line: usize,
    name: String,
}

impl UncheckedCall {
    fn of(usage: &ApiUsage) -> Self {
        let name = match &usage.operation {
            Some(op) => format!("{} {}", op.method, op.path),
            None => usage.sdk_path.clone(),
        };
        Self {
            path: usage.span.file.clone(),
            line: conformance_line(usage),
            name,
        }
    }
}

/// Unchecked calls per Stripe API version; `None` when no version was read.
type UncheckedCalls = BTreeMap<Option<String>, Vec<UncheckedCall>>;

fn conformance_line(usage: &ApiUsage) -> usize {
    usize::try_from(usage.span.start.line)
        .unwrap_or(usize::MAX)
        .saturating_add(1)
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

fn synthetic_stripe_field_index() -> OperationIndex {
    let doc = gitgo_spec::Document::from_value(serde_json::json!({
        "openapi": "3.0.0",
        "info": { "title": "Stripe API", "version": "synthetic" },
        "paths": {
            "/v1/subscriptions/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            },
            "/v1/invoices/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            },
            "/v1/customers/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            },
            "/v1/payment_intents/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            },
            "/v1/discounts/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            },
            "/v1/promotion_codes/{id}": {
                "get": { "responses": { "200": { "description": "ok" } } }
            }
        }
    }));
    match doc {
        Ok(doc) => OperationIndex::from_document(&doc),
        Err(_) => OperationIndex::new(),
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
        combined = synthetic_stripe_field_index();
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
            check_stripe_field_conformance(usage, &wire_ver, None, findings);
        }
    }
    Ok(())
}

/// How one changed Stripe call site was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallCheck {
    /// Compared with the catalog or a loaded description, or not a call.
    Checked,
    /// No description of the active version is loaded.
    NotLoaded,
    /// The call maps to no API operation, so nothing was compared.
    Unmapped,
}

fn check_stripe_usage_conformance(
    usage: &ApiUsage,
    wire_ver: &str,
    op_ver: &str,
    active_index: Option<&OperationIndex>,
    findings: &mut Vec<ApiConformanceFinding>,
    unchecked: &mut UncheckedCalls,
) -> CallCheck {
    let mut outcome = CallCheck::Checked;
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
        let line = conformance_line(usage);
        let mut matched_catalog = false;
        for op in &candidates {
            if let Some(rem) = known_operation_removal(op.method.as_str(), &op.path, op_ver) {
                let name = format!("{} {}", op.method, op.path);
                let (title, detail) =
                    wording::call_removed(&name, rem.removed_in, rem.replacement, op_ver, wire_ver);
                findings.push(ApiConformanceFinding {
                    path: usage.span.file.clone(),
                    line,
                    vendor: "stripe".to_owned(),
                    rule_code: "api:removed_operation".to_owned(),
                    title,
                    detail,
                    blocking: true,
                    not_checked: None,
                });
                matched_catalog = true;
                break;
            }
        }
        if !matched_catalog {
            outcome = match active_index {
                Some(index) if is_raw => match &usage.operation {
                    Some(op) if index.template(op.method, &op.path).is_none() => {
                        let name = format!("{} {}", op.method, op.path);
                        let (title, detail) =
                            wording::call_not_in_api(&name, None, op_ver, wire_ver);
                        findings.push(ApiConformanceFinding {
                            path: usage.span.file.clone(),
                            line,
                            vendor: "stripe".to_owned(),
                            rule_code: "api:removed_operation".to_owned(),
                            title,
                            detail,
                            blocking: true,
                            not_checked: None,
                        });
                        CallCheck::Checked
                    }
                    Some(_) => CallCheck::Checked,
                    None => CallCheck::Unmapped,
                },
                Some(index) => match OperationIndex::stripe_convention(&usage.sdk_path) {
                    _ if index.resolve_stripe(&usage.sdk_path).is_some() => CallCheck::Checked,
                    Some(op) => {
                        let name = format!("{} {}", op.method, op.path);
                        let (title, detail) = wording::call_not_in_api(
                            &name,
                            Some(&usage.sdk_path),
                            op_ver,
                            wire_ver,
                        );
                        findings.push(ApiConformanceFinding {
                            path: usage.span.file.clone(),
                            line,
                            vendor: "stripe".to_owned(),
                            rule_code: "api:removed_operation".to_owned(),
                            title,
                            detail,
                            blocking: true,
                            not_checked: None,
                        });
                        CallCheck::Checked
                    }
                    None => CallCheck::Unmapped,
                },
                // No spec for this version: the call is not compared, and
                // that must show as not checked, never as a pass.
                None => {
                    unchecked
                        .entry(Some(op_ver.to_owned()))
                        .or_default()
                        .push(UncheckedCall::of(usage));
                    CallCheck::NotLoaded
                }
            };
        }
    }
    check_stripe_field_conformance(usage, wire_ver, active_index, findings);
    outcome
}

fn check_stripe_field_conformance(
    usage: &ApiUsage,
    wire_ver: &str,
    active_index: Option<&OperationIndex>,
    findings: &mut Vec<ApiConformanceFinding>,
) {
    if usage.response_fields.is_empty() {
        return;
    }
    let mut targets: Vec<String> = Vec::new();
    let mut push_unique = |target: String| {
        if !targets.contains(&target) {
            targets.push(target);
        }
    };
    match usage.kind {
        UsageKind::TypedValue => push_unique(usage.sdk_path.clone()),
        UsageKind::WebhookHandler => {
            if let Some(op) = &usage.operation {
                push_unique(op.path.clone());
            }
        }
        UsageKind::Call => {
            if let Some(op) = &usage.operation {
                push_unique(op.path.clone());
            }
            let is_raw = usage.sdk_path == "rawRequest" || usage.sdk_path.starts_with("fetch ");
            if !is_raw {
                if let Some(op) = active_index.and_then(|idx| idx.resolve_stripe(&usage.sdk_path)) {
                    push_unique(op.path);
                }
                for op in OperationIndex::stripe_convention_candidates(&usage.sdk_path) {
                    push_unique(op.path);
                }
            }
        }
        UsageKind::ClientInit | UsageKind::VersionPin => {}
    }
    if targets.is_empty() {
        return;
    }
    for field in &usage.response_fields {
        let field_path = field.path.to_string();
        if let Some(rem) = targets
            .iter()
            .find_map(|target| known_field_removal(target, &field_path, wire_ver))
        {
            let (title, detail) = wording::field_removed(
                rem.path_or_field,
                rem.removed_in,
                rem.replacement,
                wire_ver,
            );
            findings.push(ApiConformanceFinding {
                path: field.span.file.clone(),
                line: usize::try_from(field.span.start.line)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1),
                vendor: "stripe".to_owned(),
                rule_code: "api:removed_field".to_owned(),
                title,
                detail,
                blocking: true,
                not_checked: None,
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
            "--diff-filter=ACMRTUXB",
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

fn dir_depth(dir: &str) -> usize {
    if dir.is_empty() {
        0
    } else {
        dir.bytes().filter(|&b| b == b'/').count() + 1
    }
}

fn is_test_manifest_path(path: &str) -> bool {
    path.to_ascii_lowercase().split('/').any(|seg| {
        matches!(
            seg,
            "test" | "tests" | "__tests__" | "fixture" | "fixtures" | "testdata" | "examples"
        )
    })
}

fn stripe_sdk_for_file(
    sdks: &[SdkChange],
    file: &str,
) -> (Option<&'static str>, Option<&'static str>) {
    let ecosystem = Ecosystem::of_code(file);
    let file_dir = dir_of(file);
    let matching = |s: &&SdkChange| {
        s.vendor == Vendor::Stripe && s.sdk.ecosystem() == ecosystem && s.to_version.is_some()
    };
    let chosen = sdks
        .iter()
        .filter(&matching)
        .filter(|s| covers_dir(dir_of(&s.path), file_dir))
        .max_by_key(|s| (dir_of(&s.path).len(), s.source == SourceKind::Lockfile))
        .or_else(|| {
            sdks.iter()
                .filter(&matching)
                .filter(|s| !is_test_manifest_path(&s.path))
                .min_by(|a, b| {
                    let a_dir = dir_of(&a.path);
                    let b_dir = dir_of(&b.path);
                    (
                        dir_depth(a_dir),
                        a_dir.len(),
                        a.source != SourceKind::Lockfile,
                        a.path.as_str(),
                    )
                        .cmp(&(
                            dir_depth(b_dir),
                            b_dir.len(),
                            b.source != SourceKind::Lockfile,
                            b.path.as_str(),
                        ))
                })
        });
    let Some(sdk) = chosen else {
        return (None, None);
    };
    // The manifest's version decides when the lockfile installs another one
    // (a stale lockfile): removal checks use what the manifest requires.
    let sdk = if sdk.source == SourceKind::Lockfile {
        manifest_pin_for(sdks, sdk).unwrap_or(sdk)
    } else {
        sdk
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
    gitgo_cache_dir("specs")
}

fn load_active_stripe_index(version: &str, specs_dir: Option<&Path>) -> Option<OperationIndex> {
    let path = spec_file_for(specs_dir, Vendor::Stripe, version)?;
    let doc = read_spec(&path).ok()?;
    Some(OperationIndex::from_document(&doc))
}

/// Conformance rows rendered in the Markdown table before "And N more."
const MAX_CONFORMANCE_ROWS: usize = 50;
/// Maximum Markdown summary size (GitHub caps check run bodies at 65,536 chars).
const MAX_MARKDOWN_SUMMARY_BYTES: usize = 60_000;

fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn markdown_location(link_base: Option<&str>, path: &str, line: usize) -> String {
    let label = markdown_code(&format!("{path}:{line}"));
    match link_base {
        Some(base) => {
            let sep = if base.ends_with('/') { "" } else { "/" };
            format!("[{label}]({base}{sep}{}#L{line})", encode_path(path))
        }
        None => label,
    }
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
        .replace('@', "@\u{200b}")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn clip_summary(summary: &mut String) {
    const NOTICE: &str = "\n\n(Cut to fit GitHub's limit. The check run lists every finding.)\n";
    if summary.len() <= MAX_MARKDOWN_SUMMARY_BYTES {
        return;
    }
    let mut cut = MAX_MARKDOWN_SUMMARY_BYTES.saturating_sub(NOTICE.len());
    while cut > 0 && !summary.is_char_boundary(cut) {
        cut -= 1;
    }
    summary.truncate(cut);
    summary.push_str(NOTICE);
}

fn is_not_checked(finding: &ApiConformanceFinding) -> bool {
    finding.rule_code == NOT_CHECKED_RULE
}

fn not_checked_meta(finding: &ApiConformanceFinding) -> NotCheckedMeta {
    if let Some(meta) = finding.not_checked {
        return meta;
    }
    let calls = finding
        .title
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<usize>().ok())
        .unwrap_or(1);
    NotCheckedMeta {
        calls,
        unknown_version: finding.title.contains("version unknown"),
    }
}

fn write_unchecked_summary(section: &mut String, unchecked: &[&ApiConformanceFinding]) {
    if unchecked.is_empty() {
        return;
    }
    let mut total_calls = 0usize;
    let mut has_missing_spec = false;
    let mut has_unknown_version = false;
    for finding in unchecked {
        let meta = not_checked_meta(finding);
        total_calls = total_calls.saturating_add(meta.calls);
        if meta.unknown_version {
            has_unknown_version = true;
        } else {
            has_missing_spec = true;
        }
    }
    let reason = match (has_unknown_version, has_missing_spec) {
        (true, false) => "the active API version is unknown",
        (false, true) => "the API version's spec is missing",
        _ => "the active API version is unknown or its spec is missing",
    };
    let _ = writeln!(
        section,
        "**{}** not checked: {reason}, so these calls were not compared.\n",
        plural(total_calls, "call", "calls")
    );
}

fn apply_conformance(
    run: &ConformanceRun,
    fail_on: FailOn,
    link_base: Option<&str>,
    rendered: &mut report::Rendered,
) {
    let conformance = &run.findings;
    if conformance.is_empty() {
        if run.unmapped_sites > 0 {
            if rendered.conclusion == Conclusion::Success {
                rendered.conclusion = Conclusion::Neutral;
            }
            if rendered.title == "API versions unchanged"
                && let Some(title) = run.unchanged_title(0)
            {
                rendered.title = title;
            }
        }
        return;
    }
    let prev_conclusion = rendered.conclusion;
    let (unchecked, issues): (Vec<&ApiConformanceFinding>, Vec<&ApiConformanceFinding>) =
        conformance.iter().partition(|f| is_not_checked(f));
    let blocking = issues.iter().filter(|f| f.blocking).count();
    let risky = issues.len() - blocking;
    let conformance_fails = match fail_on {
        FailOn::Breaking => blocking > 0,
        FailOn::Risky => !issues.is_empty(),
        FailOn::Never => false,
    };
    if conformance_fails {
        rendered.conclusion = Conclusion::Failure;
    } else if !unchecked.is_empty() && prev_conclusion == Conclusion::Success {
        // Not compared is not a pass.
        rendered.conclusion = Conclusion::Neutral;
    }
    let is_neutral_unchecked = prev_conclusion == Conclusion::Neutral
        && (rendered.title.ends_with("not checked") || rendered.title.ends_with("partly checked"));
    let passing_title = rendered.title == "API versions unchanged"
        || rendered.title == "No breaking API changes reach this branch";
    if !issues.is_empty() && (passing_title || (conformance_fails && is_neutral_unchecked)) {
        rendered.title = if blocking > 0 {
            format!(
                "{} in changed files",
                plural(
                    blocking,
                    "breaking API conformance issue",
                    "breaking API conformance issues"
                )
            )
        } else {
            format!(
                "{} in changed files",
                plural(
                    risky,
                    "risky API conformance issue",
                    "risky API conformance issues"
                )
            )
        };
    } else if issues.is_empty() && passing_title {
        // Nothing was compared, so the title must not say the API is unchanged.
        "API version not checked for new calls".clone_into(&mut rendered.title);
    }
    let mut section = String::from("### API conformance\n\n");
    if !issues.is_empty() {
        let _ = writeln!(
            section,
            "**{}** found in changed files against the active API version:\n",
            plural(issues.len(), "issue", "issues")
        );
    }
    write_unchecked_summary(&mut section, &unchecked);
    section.push_str("| Severity | Where | Issue |\n|---|---|---|\n");
    for finding in conformance.iter().take(MAX_CONFORMANCE_ROWS) {
        let severity = if is_not_checked(finding) {
            "Not checked"
        } else if finding.blocking {
            "Breaking"
        } else {
            "Risky"
        };
        let loc = markdown_location(link_base, &finding.path, finding.line);
        let msg = markdown_cell(&format!("{} — {}", finding.title, finding.detail));
        let _ = writeln!(section, "| {severity} | {loc} | {msg} |");
    }
    if conformance.len() > MAX_CONFORMANCE_ROWS {
        let _ = writeln!(
            section,
            "\nAnd {} more.",
            conformance.len() - MAX_CONFORMANCE_ROWS
        );
    }
    section.push('\n');
    if let Some(pos) = rendered.summary.rfind("<sub>Checked at") {
        rendered.summary.insert_str(pos, &section);
    } else {
        rendered.summary.push_str(&section);
    }
    clip_summary(&mut rendered.summary);
}

fn dedup_conformance_against_results(
    conformance: &mut Vec<ApiConformanceFinding>,
    results: &[(VersionChange, Checked)],
) {
    let reported_sites: HashSet<(String, usize, Severity)> = results
        .iter()
        .filter_map(|(_, checked)| match checked {
            Checked::Compared { impacts, .. } => Some(
                impacts
                    .iter()
                    .filter(|i| i.change.severity >= Severity::Risky)
                    .map(|i| {
                        let focus = i.focus();
                        (
                            focus.file.clone(),
                            usize::try_from(focus.start.line)
                                .unwrap_or(usize::MAX)
                                .saturating_add(1),
                            i.change.severity,
                        )
                    }),
            ),
            _ => None,
        })
        .flatten()
        .collect();
    conformance.retain(|f| {
        if is_not_checked(f) {
            return true;
        }
        let sev = if f.blocking {
            Severity::Breaking
        } else {
            Severity::Risky
        };
        !reported_sites.contains(&(f.path.clone(), f.line, sev))
    });
}

fn conformance_for_bump(
    args: &BumpArgs,
    changed: &[ChangedPath],
    results: &[(VersionChange, Checked)],
) -> Result<ConformanceRun, CliError> {
    let changed_code: HashSet<String> = changed
        .iter()
        .filter_map(|(_, new)| new.as_ref())
        .filter(|path| is_code(path))
        .cloned()
        .collect();
    if changed_code.is_empty() {
        return Ok(ConformanceRun::default());
    }
    let mut run = conformance_run(
        &args.path,
        None,
        args.specs.as_deref(),
        Some(&changed_code),
        args.include_tests,
    )?;
    dedup_conformance_against_results(&mut run.findings, results);
    Ok(run)
}

/// The API descriptions a check could not compare: the moved or used
/// versions with none found, and the call sites with none loaded, as
/// `vendor version` names. Empty when every version was checked.
fn not_checked_versions(
    results: &[(VersionChange, Checked)],
    conformance: &ConformanceRun,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (change, checked) in results {
        if !matches!(checked, Checked::NotCompared(_))
            || !(change.moves() || change.sdk_methods_change())
        {
            continue;
        }
        let versions: Vec<String> = [change.from.version(), change.to.version()]
            .into_iter()
            .flatten()
            .map(str::to_owned)
            .chain(
                change
                    .sdk_built_for
                    .iter()
                    .flat_map(|(from, to)| [from.clone(), to.clone()]),
            )
            .chain(change.sdk_built_for_unknown.iter().cloned())
            .collect();
        if versions.is_empty() {
            names.insert(format!(
                "{} SDK (API version unknown)",
                change.vendor.as_str()
            ));
        }
        for version in versions {
            names.insert(format!("{} {version}", change.vendor.as_str()));
        }
    }
    for version in &conformance.unloaded_versions {
        names.insert(format!("stripe {version}"));
    }
    if conformance.unknown_version_sites > 0 {
        names.insert("stripe (API version unknown)".to_owned());
    }
    names
}

/// The first line of a check that could not check some API impact: which
/// descriptions it needs and how to get them.
fn not_checked_line(not_checked: &BTreeSet<String>) -> Option<String> {
    if not_checked.is_empty() {
        return None;
    }
    let names: Vec<&str> = not_checked.iter().map(String::as_str).collect();
    Some(format!(
        "API impact not checked: no description for {}. Run `--list-specs` to see what to \
         download, then pass the directory with `--specs DIR`.",
        names.join(", ")
    ))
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
    for finding in conformance.iter().filter(|f| !is_not_checked(f)) {
        if finding.blocking {
            breaking += 1;
        } else {
            risky += 1;
        }
    }
    let mut md = if rendered.conclusion == Conclusion::Neutral {
        format!(
            "### GitGo: {}\n\n> **Not checked:** one or more API/SDK checks could not be completed; this is not a pass.\n\n{}",
            rendered.title, rendered.summary
        )
    } else {
        format!("### GitGo: {}\n\n{}", rendered.title, rendered.summary)
    };
    if let Some(line) = crate::badge::bump_markdown_line(breaking, risky, rendered.conclusion) {
        if !md.ends_with('\n') {
            md.push('\n');
        }
        let _ = writeln!(md, "\n{line}");
    }
    md.split('\n').map(clean).collect::<Vec<_>>().join("\n")
}

pub(crate) fn bump(args: &BumpArgs) -> Result<ExitCode, CliError> {
    let (output, conclusion, unchecked) = bump_run(args)?;
    write_stdout(&output)?;
    Ok(if conclusion == Conclusion::Failure {
        exit_gate(true)
    } else if unchecked {
        // Exit 3: `--require-checked` and an API impact was not checked.
        ExitCode::from(3)
    } else {
        exit_gate(false)
    })
}

#[allow(clippy::similar_names)] // `changed` paths and their `changes`.
#[allow(
    clippy::too_many_lines,
    reason = "top-level bump orchestration across spec listing, diffing, conformance, and --require-checked"
)]
fn bump_run(args: &BumpArgs) -> Result<(String, Conclusion, bool), CliError> {
    let args = &at_top_level(args);
    let repo = args.path.as_path();
    if args.list_specs && args.base.is_none() {
        if args.head != "HEAD" {
            let head_sha = commit_of(repo, "--head", &args.head)?;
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
        }
        let (pins, _) = head_pins(args)?;
        let head_sdks: Vec<SdkChange> = read_head_sdk_manifests(repo)
            .0
            .into_iter()
            .filter(|s| args.include_tests || !is_test_manifest_path(&s.path))
            .collect();
        let call_sites = conformance_run(repo, None, None, None, args.include_tests)?;
        let listed = list_specs(&[], &pins, &head_sdks, &call_sites.versions);
        if listed.is_empty() {
            eprintln!("gitgo: no vendor API specs needed for this repository: nothing to download");
        }
        return Ok((listed, Conclusion::Success, false));
    }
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
    let (pins, unpinned) = if sdk_moves || args.list_specs {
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
        let has_changed_code = changed
            .iter()
            .filter_map(|(_, new)| new.as_ref())
            .any(|path| is_code(path));
        let head_sdks: Vec<SdkChange> = if has_changed_code {
            read_head_sdk_manifests(repo)
                .0
                .into_iter()
                .filter(|s| args.include_tests || !is_test_manifest_path(&s.path))
                .collect()
        } else {
            Vec::new()
        };
        let call_sites = conformance_for_bump(args, &changed, &[])?;
        let listed = list_specs(&resolved, &pins, &head_sdks, &call_sites.versions);
        if listed.is_empty() {
            // Stdout stays one line per description for scripts.
            eprintln!("gitgo: no API version changes since the base: nothing to download");
        }
        return Ok((listed, Conclusion::Success, false));
    }

    let mut results = compare_all(args, repo, resolved)?;
    drop_reported(&mut results);
    let format = if args.json {
        BumpFormat::Json
    } else {
        args.format
    };
    let conformance = conformance_for_bump(args, &changed, &results)?;
    let not_checked = not_checked_versions(&results, &conformance);
    let warnings = not_covered(&mut results, &unpinned, skipped, format);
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
    apply_conformance(
        &conformance,
        args.fail_on,
        args.link_base.as_deref(),
        &mut rendered,
    );
    skipped.mark(&mut rendered);
    clip_summary(&mut rendered.summary);
    let conf_findings = &conformance.findings;
    let mut output = match format {
        BumpFormat::Text => text(&results, conf_findings, &rendered, &unpinned) + &skipped.text(),
        // Markdown keeps its lines; what is on them is escaped.
        BumpFormat::Markdown => markdown(&results, conf_findings, &rendered),
        BumpFormat::Json => json(&results, conf_findings, &rendered, skipped, &warnings)?,
    };
    let unchecked_line = not_checked_line(&not_checked).or_else(|| {
        (rendered.conclusion == Conclusion::Neutral)
            .then(|| format!("API impact not checked: {}.", rendered.title))
    });
    if args.require_checked
        && let Some(line) = &unchecked_line
    {
        // JSON stays one document on stdout: the line goes to stderr.
        if format == BumpFormat::Json {
            eprintln!("gitgo: {line}");
        } else {
            output = format!("{line}\n{output}");
        }
    }
    let unchecked = args.require_checked && unchecked_line.is_some();
    Ok((output, rendered.conclusion, unchecked))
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
            let out = std::process::Command::new("git")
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
            base: Some(base.to_owned()),
            head: "HEAD".to_owned(),
            specs: None,
            list_specs: false,
            require_checked: false,
            format: BumpFormat::Text,
            json: false,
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
        let (text_out, conclusion, _) = bump_run(&args(&repo, &base)).unwrap();
        assert_eq!(conclusion, Conclusion::Failure, "{text_out}");
        assert!(text_out.contains("BREAKING"), "{text_out}");
        assert!(
            text_out.contains("app/api/usage/route.ts:3:1")
                && text_out.contains("2025-03-31.basil"),
            "{text_out}"
        );

        let mut json_args = args(&repo, &base);
        json_args.format = BumpFormat::Json;
        let (json_out, json_conclusion, _) = bump_run(&json_args).unwrap();
        assert_eq!(json_conclusion, Conclusion::Failure);
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["conclusion"], "failure");
        assert_eq!(parsed["findings"][0]["rule_id"], "api:removed_operation");
        assert_eq!(parsed["findings"][0]["file"], "app/api/usage/route.ts");

        let mut md_args = args(&repo, &base);
        md_args.format = BumpFormat::Markdown;
        let (md_out, md_conclusion, _) = bump_run(&md_args).unwrap();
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
        let blocking: Vec<_> = found.iter().filter(|f| f.blocking).collect();
        assert_eq!(blocking.len(), 1, "{found:?}");
        assert_eq!(blocking[0].rule_code, "api:removed_field");
        assert_eq!(blocking[0].line, 5);
        assert!(
            blocking[0].title.contains(
                "Subscription.current_period_start was removed in Stripe API 2025-03-31.basil"
            ),
            "{}",
            blocking[0].title
        );
        assert!(
            found.iter().any(|f| f.rule_code == "api:not_checked"),
            "unchecked retrieve call without --specs should still emit api:not_checked: {found:?}"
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

    #[test]
    fn offline_typed_value_webhook_and_convention_candidates_are_caught_without_specs() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        repo.commit_file(
            "src/handlers.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.KEY!);\n\
             export function period(sub: Stripe.Subscription) {\n\
               return sub.current_period_start;\n\
             }\n\
             export function webhook(body: string, sig: string) {\n\
               const event = stripe.webhooks.constructEvent(body, sig, 'whsec_test');\n\
               if (event.type === 'customer.subscription.updated') {\n\
                 return event.data.object.current_period_end;\n\
               }\n\
               return null;\n\
             }\n\
             export async function preview(customer: string) {\n\
               const inv = await stripe.invoices.retrieveUpcoming({ customer });\n\
               return inv.subscription;\n\
             }\n",
        );

        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        assert!(
            found.iter().any(|f| f.rule_code == "api:removed_field"
                && f.title.contains("Subscription.current_period_start")),
            "missed offline TypedValue read: {found:?}"
        );
        assert!(
            found.iter().any(|f| f.rule_code == "api:removed_field"
                && f.title.contains("Subscription.current_period_end")),
            "missed offline WebhookHandler read: {found:?}"
        );
        assert!(
            found
                .iter()
                .any(|f| f.rule_code == "api:removed_field"
                    && f.title.contains("Invoice.subscription")),
            "missed convention-candidate field read: {found:?}"
        );
    }

    #[test]
    fn markdown_escaping_link_base_neutral_title_and_caps_are_enforced() {
        assert_eq!(
            markdown_cell("@team [click](x) a|b \\c <tag>"),
            "@\u{200b}team \\[click\\](x) a\\|b \\\\c &lt;tag&gt;"
        );
        assert_eq!(markdown_code("a|b.ts:1"), "`a\\|b.ts:1`");
        assert_eq!(markdown_code("a\\|b.ts:1"), "a\\\\\\|b.ts:1");

        let mut rendered = report::Rendered {
            conclusion: Conclusion::Neutral,
            title: "API version change not checked".to_owned(),
            summary: "Not checked.\n\n<sub>Checked at `abcdef1`.</sub>\n".to_owned(),
            comment: None,
        };
        let findings: Vec<ApiConformanceFinding> = (1..=60)
            .map(|i| ApiConformanceFinding {
                path: "src/pay file.ts".to_owned(),
                line: i,
                vendor: "stripe".to_owned(),
                rule_code: "api:removed_field".to_owned(),
                title: format!("@ping [item {i}]"),
                detail: "short detail".to_owned(),
                blocking: true,
                not_checked: None,
            })
            .collect();
        let run = ConformanceRun {
            findings,
            ..ConformanceRun::default()
        };
        apply_conformance(
            &run,
            FailOn::Breaking,
            Some("https://github.com/org/repo/blob/abc123/"),
            &mut rendered,
        );
        assert_eq!(rendered.conclusion, Conclusion::Failure);
        assert_eq!(
            rendered.title,
            "60 breaking API conformance issues in changed files"
        );
        assert!(
            rendered.summary.contains(
                "[`src/pay file.ts:1`](https://github.com/org/repo/blob/abc123/src/pay%20file.ts#L1)"
            ),
            "{}",
            &rendered.summary[..rendered.summary.len().min(600)]
        );
        assert!(rendered.summary.contains("@\u{200b}ping \\[item 1\\]"));
        assert!(rendered.summary.contains("src/pay file.ts:50"));
        assert!(!rendered.summary.contains("src/pay file.ts:51"));
        assert!(rendered.summary.contains("And 10 more."));

        // Oversized conformance summary is clipped to 60,000 bytes.
        let mut big = report::Rendered {
            conclusion: Conclusion::Success,
            title: "API versions unchanged".to_owned(),
            summary: String::new(),
            comment: None,
        };
        let huge_findings: Vec<ApiConformanceFinding> = (1..=50)
            .map(|i| ApiConformanceFinding {
                path: "src/big.ts".to_owned(),
                line: i,
                vendor: "stripe".to_owned(),
                rule_code: "api:removed_field".to_owned(),
                title: format!("item {i}"),
                detail: "x".repeat(2000),
                blocking: true,
                not_checked: None,
            })
            .collect();
        let huge_run = ConformanceRun {
            findings: huge_findings,
            ..ConformanceRun::default()
        };
        apply_conformance(&huge_run, FailOn::Breaking, None, &mut big);
        assert!(
            big.summary.len() <= MAX_MARKDOWN_SUMMARY_BYTES,
            "summary exceeded cap: {}",
            big.summary.len()
        );
    }

    #[test]
    fn stripe_sdk_for_file_covers_all_ecosystems_and_ignores_test_fallback() {
        let make_sdk = |path: &str, major: u32, source: SourceKind| SdkChange {
            sdk: gitgo_bump::Sdk::StripePython,
            vendor: Vendor::Stripe,
            package: "stripe".to_owned(),
            path: path.to_owned(),
            source,
            line: Some(1),
            from: None,
            to: Some(format!("{major}.0.0")),
            from_version: None,
            to_version: Some(gitgo_bump::SdkVersion::new(major, 0, 0)),
        };

        let sdks = vec![
            make_sdk("services/legacy/pyproject.toml", 6, SourceKind::Manifest),
            make_sdk("services/modern/pyproject.toml", 15, SourceKind::Manifest),
            make_sdk(
                "tests/fixtures/deep/sub/requirements.txt",
                17,
                SourceKind::Manifest,
            ),
        ];
        // Deepest covering dir wins per service (not longest unrelated test path).
        let (legacy_ver, _) = stripe_sdk_for_file(&sdks, "services/legacy/billing.py");
        assert_eq!(legacy_ver, Some("2023-08-16"));
        let (modern_ver, _) = stripe_sdk_for_file(&sdks, "services/modern/billing.py");
        assert_eq!(modern_ver, Some("2026-03-25.dahlia"));

        // When no manifest covers the file, fall back to shallowest non-test manifest.
        let fallback_sdks = vec![
            make_sdk("deploy/requirements.txt", 12, SourceKind::Manifest),
            make_sdk("tests/requirements.txt", 17, SourceKind::Manifest),
            make_sdk("deep/sub/requirements.txt", 15, SourceKind::Manifest),
        ];
        let (fb_ver, _) = stripe_sdk_for_file(&fallback_sdks, "src/billing.py");
        assert_eq!(fb_ver, Some("2025-03-31.basil"));

        // Test-only manifests never poison production files.
        let only_test = vec![make_sdk(
            "tests/fixtures/requirements.txt",
            17,
            SourceKind::Manifest,
        )];
        assert_eq!(
            stripe_sdk_for_file(&only_test, "src/billing.py"),
            (None, None)
        );
    }

    #[test]
    fn conformance_changed_files_excludes_deletions() {
        let repo = Repo::new();
        let base = repo.commit_file("src/old.ts", "export const old = 1;\n");
        repo.run(&["rm", "--quiet", "--", "src/old.ts"]);
        repo.run(&["commit", "--quiet", "-m", "delete old"]);
        let changed = conformance_changed_files(&repo.0, &base).unwrap();
        assert!(
            changed.is_empty(),
            "deleted file must be excluded: {changed:?}"
        );
    }

    #[test]
    fn dedup_conformance_preserves_breaking_over_risky() {
        let span = gitgo_core::Span {
            file: "src/pay.ts".to_owned(),
            bytes: gitgo_core::ByteRange { start: 0, end: 10 },
            start: gitgo_core::Point { line: 4, column: 0 },
            end: gitgo_core::Point {
                line: 4,
                column: 10,
            },
        };
        let make_impact = |severity: Severity| Impact {
            change: gitgo_core::SemanticChange {
                severity,
                direction: Some(gitgo_core::Direction::Inbound),
                kind: ChangeKind::PropertyRemoved,
                location: gitgo_core::ApiLocation {
                    surface: gitgo_core::Surface::Operation {
                        method: gitgo_core::HttpMethod::Get,
                        path: "/v1/subscriptions/{id}".to_owned(),
                        operation_id: None,
                    },
                    part: gitgo_core::ContractPart::Response {
                        status: "200".to_owned(),
                        media_type: Some("application/json".to_owned()),
                    },
                    field_path: gitgo_core::FieldPath::root(),
                    schema: None,
                },
                message: "msg".to_owned(),
            },
            usage: ApiUsage {
                vendor: "stripe".to_owned(),
                kind: UsageKind::Call,
                language: gitgo_core::Language::TypeScript,
                span: span.clone(),
                sdk_path: "subscriptions.retrieve".to_owned(),
                operation: None,
                method: None,
                arguments: Vec::new(),
                response_fields: Vec::new(),
            },
            field: None,
            confidence: MatchConfidence::Exact,
        };
        let dummy_change = VersionChange {
            vendor: Vendor::Stripe,
            from: ApiRef::Version("2024-06-20".to_owned()),
            to: ApiRef::Version("2025-03-31.basil".to_owned()),
            why: Why::SdkDefault,
            sdk_changes: Vec::new(),
            pin_changes: Vec::new(),
            notes: Vec::new(),
            sources: Vec::new(),
            sdk_built_for: None,
            sdk_built_for_unknown: Vec::new(),
        };
        let make_conf = || ApiConformanceFinding {
            path: "src/pay.ts".to_owned(),
            line: 5,
            vendor: "stripe".to_owned(),
            rule_code: "api:removed_field".to_owned(),
            title: "Subscription.current_period_start".to_owned(),
            detail: "detail".to_owned(),
            blocking: true,
            not_checked: None,
        };
        let empty_diff = || SpecDiff {
            title: None,
            from_version: String::new(),
            to_version: String::new(),
            changes: Vec::new(),
        };

        // Risky impact on line 5 must NOT drop a Breaking conformance finding on line 5.
        let risky_results = vec![(
            dummy_change.clone(),
            Checked::Compared {
                diff: empty_diff(),
                impacts: vec![make_impact(Severity::Risky)],
            },
        )];
        let mut conf = vec![make_conf()];
        dedup_conformance_against_results(&mut conf, &risky_results);
        assert_eq!(
            conf.len(),
            1,
            "Risky impact must not suppress Breaking finding"
        );

        // Breaking impact on line 5 DOES deduplicate a Breaking conformance finding on line 5.
        let breaking_results = vec![(
            dummy_change,
            Checked::Compared {
                diff: empty_diff(),
                impacts: vec![make_impact(Severity::Breaking)],
            },
        )];
        dedup_conformance_against_results(&mut conf, &breaking_results);
        assert!(
            conf.is_empty(),
            "Breaking impact should deduplicate Breaking finding"
        );
    }

    #[test]
    fn new_uncatalogued_call_without_spec_is_not_checked_never_a_pass() {
        let repo = Repo::new();
        repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        let base = repo.commit_file(
            "utils/stripe/config.ts",
            "import Stripe from 'stripe';\n\
             export const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2026-11-18.endive' });\n",
        );
        repo.commit_file(
            "app/api/report/route.ts",
            "import { stripe } from '../../../utils/stripe/config';\n\
             export async function POST(id: string) {\n\
               return stripe.subscriptionItems.reportUsage(id, { quantity: 1 });\n\
             }\n",
        );
        // No spec for the active version: the call must show as not checked.
        let empty = repo.0.join("no-specs");
        std::fs::create_dir_all(&empty).unwrap();
        let found = check_api_conformance(&repo.0, Some(&base), Some(&empty), None).unwrap();
        let not_checked: Vec<_> = found
            .iter()
            .filter(|f| f.rule_code == NOT_CHECKED_RULE)
            .collect();
        assert_eq!(not_checked.len(), 1, "{found:?}");
        assert!(!not_checked[0].blocking);
        assert_eq!(not_checked[0].path, "app/api/report/route.ts");
        assert!(
            not_checked[0].title.contains("not checked")
                && not_checked[0].title.contains("2026-11-18.endive"),
            "{}",
            not_checked[0].title
        );
        assert!(
            not_checked[0].detail.contains("--list-specs")
                && not_checked[0].detail.contains("--specs DIR"),
            "{}",
            not_checked[0].detail
        );

        // The bump report says so and never prints the pass line.
        let mut spec_args = args(&repo, &base);
        spec_args.specs = Some(empty.clone());
        let (text_out, conclusion, _) = bump_run(&spec_args).unwrap();
        assert_eq!(conclusion, Conclusion::Neutral, "{text_out}");
        assert!(
            text_out.starts_with("API version not checked for new calls"),
            "{text_out}"
        );
        assert!(!text_out.contains("API versions unchanged"), "{text_out}");
        assert!(text_out.contains("NOT CHECKED"), "{text_out}");

        let mut json_args = spec_args;
        json_args.format = BumpFormat::Json;
        let (json_out, _, _) = bump_run(&json_args).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["title"], "API version not checked for new calls");
        assert!(
            parsed["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["rule_id"] != NOT_CHECKED_RULE),
            "{json_out}"
        );
        assert!(
            parsed["warnings"][0]
                .as_str()
                .is_some_and(|w| w.contains("not checked")),
            "{json_out}"
        );
    }

    #[test]
    fn catalogued_call_the_pinned_api_still_serves_says_the_sdk_lacks_it() {
        let repo = Repo::new();
        repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        let base = repo.commit_file(
            "legacy/stripe.ts",
            "import Stripe from 'stripe';\n\
             export const legacy = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2023-10-16' });\n",
        );
        repo.commit_file(
            "legacy/usage.ts",
            "import { legacy } from './stripe';\n\
             export async function record(id: string) {\n\
               return legacy.subscriptionItems.createUsageRecord(id, { quantity: 1 });\n\
             }\n",
        );
        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        let removed: Vec<_> = found
            .iter()
            .filter(|f| f.rule_code == "api:removed_operation")
            .collect();
        assert_eq!(removed.len(), 1, "{found:?}");
        assert!(
            removed[0].title.contains("not in the installed Stripe SDK"),
            "{}",
            removed[0].title
        );
        assert!(
            !removed[0].title.contains("was removed"),
            "{}",
            removed[0].title
        );
        assert!(
            removed[0].detail.contains("still serves it"),
            "{}",
            removed[0].detail
        );
    }

    #[test]
    fn list_specs_includes_installed_head_sdks_for_changed_code() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        repo.commit_file(
            "src/pay.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.KEY!);\n\
             export async function run(id: string) { return stripe.customers.retrieve(id); }\n",
        );
        let mut list_args = args(&repo, &base);
        list_args.list_specs = true;
        let (listed, conclusion, _) = bump_run(&list_args).unwrap();
        assert_eq!(conclusion, Conclusion::Success);
        assert!(
            listed.contains("stripe 2026-11-18.endive "),
            "expected head SDK version in --list-specs: {listed}"
        );
    }

    #[test]
    fn list_specs_works_without_base_ref() {
        let repo = Repo::new();
        repo.commit_file("package.json", r#"{"dependencies":{"stripe":"14.0.0"}}"#);
        repo.commit_file(
            "pay.ts",
            "import Stripe from 'stripe';\nconst s = new Stripe(key, { apiVersion: '2023-10-16' });\ns.charges.create({});\n",
        );
        let mut list_args = args(&repo, "HEAD");
        list_args.base = None;
        list_args.list_specs = true;
        let (listed, conclusion, unchecked) =
            bump_run(&list_args).expect("list-specs without --base");
        assert_eq!(conclusion, Conclusion::Success);
        assert!(!unchecked);
        assert!(
            listed.contains("stripe 2023-10-16 "),
            "expected repo Stripe spec in standalone --list-specs output: {listed}"
        );
    }

    #[test]
    fn raw_stripe_fetch_without_manifest_emits_unknown_version_and_accurate_markdown() {
        let repo = Repo::new();
        let base = repo.commit_file("README.md", "# app\n");
        repo.commit_file(
            "src/raw.ts",
            "export async function run(id: string) {\n\
               await fetch('https://api.stripe.com/v1/customers');\n\
               await fetch('https://api.stripe.com/v1/charges');\n\
             }\n",
        );

        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule_code, NOT_CHECKED_RULE);
        assert_eq!(
            found[0].not_checked,
            Some(NotCheckedMeta {
                calls: 2,
                unknown_version: true,
            })
        );
        assert!(
            found[0]
                .title
                .contains("2 Stripe calls not checked: Stripe API version unknown"),
            "{}",
            found[0].title
        );

        let mut md_args = args(&repo, &base);
        md_args.format = BumpFormat::Markdown;
        let (md_out, conclusion, _) = bump_run(&md_args).unwrap();
        assert_eq!(conclusion, Conclusion::Neutral, "{md_out}");
        assert!(!md_out.contains("**0 issues**"), "{md_out}");
        assert!(
            md_out.contains("**2 calls** not checked: the active API version is unknown"),
            "{md_out}"
        );
        assert!(!md_out.contains("spec is missing"), "{md_out}");
    }

    #[test]
    fn dedup_conformance_never_drops_not_checked_on_risky_impact() {
        let span = gitgo_core::Span {
            file: "src/pay.ts".to_owned(),
            bytes: gitgo_core::ByteRange { start: 0, end: 10 },
            start: gitgo_core::Point { line: 4, column: 0 },
            end: gitgo_core::Point {
                line: 4,
                column: 10,
            },
        };
        let risky_impact = Impact {
            change: gitgo_core::SemanticChange {
                severity: Severity::Risky,
                direction: Some(gitgo_core::Direction::Inbound),
                kind: ChangeKind::PropertyBecameOptional,
                location: gitgo_core::ApiLocation {
                    surface: gitgo_core::Surface::Operation {
                        method: gitgo_core::HttpMethod::Get,
                        path: "/v1/customers/{id}".to_owned(),
                        operation_id: None,
                    },
                    part: gitgo_core::ContractPart::Response {
                        status: "200".to_owned(),
                        media_type: Some("application/json".to_owned()),
                    },
                    field_path: gitgo_core::FieldPath::root(),
                    schema: None,
                },
                message: "risky".to_owned(),
            },
            usage: ApiUsage {
                vendor: "stripe".to_owned(),
                kind: UsageKind::Call,
                language: gitgo_core::Language::TypeScript,
                span,
                sdk_path: "customers.retrieve".to_owned(),
                operation: None,
                method: None,
                arguments: Vec::new(),
                response_fields: Vec::new(),
            },
            field: None,
            confidence: MatchConfidence::Exact,
        };
        let dummy_change = VersionChange {
            vendor: Vendor::Stripe,
            from: ApiRef::Version("2024-06-20".to_owned()),
            to: ApiRef::Version("2025-03-31.basil".to_owned()),
            why: Why::SdkDefault,
            sdk_changes: Vec::new(),
            pin_changes: Vec::new(),
            notes: Vec::new(),
            sources: Vec::new(),
            sdk_built_for: None,
            sdk_built_for_unknown: Vec::new(),
        };
        let results = vec![(
            dummy_change,
            Checked::Compared {
                diff: SpecDiff {
                    title: None,
                    from_version: String::new(),
                    to_version: String::new(),
                    changes: Vec::new(),
                },
                impacts: vec![risky_impact],
            },
        )];
        let mut conf = vec![ApiConformanceFinding {
            path: "src/pay.ts".to_owned(),
            line: 5,
            vendor: "stripe".to_owned(),
            rule_code: NOT_CHECKED_RULE.to_owned(),
            title: "3 Stripe calls not checked: Stripe API 2026-11-18.endive spec not found"
                .to_owned(),
            detail: "detail".to_owned(),
            blocking: false,
            not_checked: Some(NotCheckedMeta {
                calls: 3,
                unknown_version: false,
            }),
        }];
        dedup_conformance_against_results(&mut conf, &results);
        assert_eq!(conf.len(), 1, "api:not_checked must never be dropped");
    }

    #[test]
    fn old_base_spec_warns_nothing_checked_names_specs_path_and_shows_neutral_banner() {
        let repo = Repo::new();
        repo.commit_file(
            "src/a.ts",
            "import Stripe from 'stripe';\nexport const s = new Stripe(k, { apiVersion: '2018-02-28' });\n",
        );
        let base = repo.commit_file(
            "src/b.ts",
            "import Stripe from 'stripe';\nexport const s2 = new Stripe(k, { apiVersion: '2018-02-28' });\n",
        );
        // Move both files from old 2018-02-28 (no bundled spec URL) to 2024-06-20.
        std::fs::write(
            repo.0.join("src/a.ts"),
            "import Stripe from 'stripe';\nexport const s = new Stripe(k, { apiVersion: '2024-06-20' });\n",
        )
        .unwrap();
        std::fs::write(
            repo.0.join("src/b.ts"),
            "import Stripe from 'stripe';\nexport const s2 = new Stripe(k, { apiVersion: '2024-06-20' });\n",
        )
        .unwrap();
        repo.run(&["add", "src/a.ts", "src/b.ts"]);
        repo.run(&["commit", "--quiet", "-m", "bump both stripe pins"]);

        let specs_dir = repo.0.join("my-specs");
        std::fs::create_dir_all(&specs_dir).unwrap();
        let mut a = args(&repo, &base);
        a.specs = Some(specs_dir.clone());
        let (txt, conclusion, _) = bump_run(&a).unwrap();
        assert_eq!(conclusion, Conclusion::Neutral, "{txt}");
        assert!(
            txt.contains("warning: not checked"),
            "expected neutral banner in text output:\n{txt}"
        );
        assert!(
            txt.contains("nothing in code was checked"),
            "expected explicit warning that nothing in code was checked:\n{txt}"
        );
        let expected_spec = specs_dir.join("stripe/2018-02-28.json");
        assert!(
            txt.contains(&expected_spec.display().to_string()) && txt.contains("--specs"),
            "expected exact --specs path {}:\n{txt}",
            expected_spec.display()
        );
        assert!(
            txt.contains("(+1 more: src/b.ts)"),
            "expected multi-file pin summary in text:\n{txt}"
        );

        let mut md_args = a.clone();
        md_args.format = BumpFormat::Markdown;
        let (md, md_conclusion, _) = bump_run(&md_args).unwrap();
        assert_eq!(md_conclusion, Conclusion::Neutral, "{md}");
        assert!(md.contains("> **Not checked:**"), "{md}");
        assert!(md.contains("(+1 more: `src/b.ts`)"), "{md}");

        let mut json_args = a;
        json_args.format = BumpFormat::Json;
        let (js, _, _) = bump_run(&json_args).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&js).unwrap();
        assert_eq!(
            parsed["changes"][0]["pin_changes"][0]["also_in"],
            serde_json::json!(["src/b.ts"])
        );
    }

    #[test]
    fn null_api_version_override_surfaces_advisory_note_in_bump_output() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "src/stripe.ts",
            "import Stripe from 'stripe';\nexport const s = new Stripe(k, { apiVersion: '2024-06-20' });\n",
        );
        repo.commit_file(
            "src/stripe.ts",
            "import Stripe from 'stripe';\nexport const s = new Stripe(k, { apiVersion: null as any });\n",
        );

        let (txt, conclusion, _) = bump_run(&args(&repo, &base)).unwrap();
        assert_eq!(conclusion, Conclusion::Neutral, "{txt}");
        assert!(
            txt.contains("apiVersion: null")
                && txt.contains("Stripe account default")
                && txt.contains("installed SDK"),
            "{txt}"
        );
    }

    #[test]
    fn unmapped_raw_call_is_not_counted_as_checked() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        repo.commit_file(
            "src/raw.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.KEY!);\n\
             export async function run(path: string) {\n\
               await stripe.rawRequest('POST', path);\n\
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

        let run = conformance_run(&repo.0, Some(&base), Some(&specs_dir), None, false).unwrap();
        assert_eq!((run.checked_sites, run.unmapped_sites), (0, 1), "{run:?}");
        assert!(run.findings.is_empty(), "{:?}", run.findings);
        let title = run.unchanged_title(0).unwrap();
        assert!(title.contains("1 changed call site not checked"), "{title}");
        assert!(!title.contains("checked against"), "{title}");
    }

    #[test]
    fn stale_lockfile_checks_removals_against_the_manifest_and_warns() {
        let repo = Repo::new();
        repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );
        let base = repo.commit_file(
            "package-lock.json",
            r#"{"name": "app", "lockfileVersion": 3, "packages": {"": {}, "node_modules/stripe": {"version": "14.25.0"}}}"#,
        );
        repo.commit_file(
            "app/api/usage/route.ts",
            "import Stripe from 'stripe';\n\
             const stripe = new Stripe(process.env.STRIPE_KEY!);\n\
             export async function GET(id: string) {\n\
               return stripe.subscriptionItems.listUsageRecordSummaries(id);\n\
             }\n",
        );

        let found = check_api_conformance(&repo.0, Some(&base), None, None).unwrap();
        let removal: Vec<_> = found
            .iter()
            .filter(|f| f.rule_code == "api:removed_operation")
            .collect();
        assert_eq!(removal.len(), 1, "{found:?}");
        assert_eq!(removal[0].path, "app/api/usage/route.ts");
        assert_eq!(removal[0].line, 4);
        assert!(removal[0].blocking);
        let stale: Vec<_> = found
            .iter()
            .filter(|f| f.rule_code == "api:stale_lockfile")
            .collect();
        assert_eq!(stale.len(), 1, "{found:?}");
        assert_eq!(stale[0].path, "package-lock.json");
        assert!(!stale[0].blocking);
        assert!(
            stale[0].title.contains("package.json says stripe 23.2.0")
                && stale[0].title.contains("14.25.0"),
            "{}",
            stale[0].title
        );
    }

    #[test]
    fn require_checked_exits_3_only_when_a_moved_version_has_no_description() {
        let repo = Repo::new();
        let base = repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^22.0.0"}}"#,
        );
        repo.commit_file(
            "package.json",
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        );

        let mut required = args(&repo, &base);
        required.require_checked = true;
        let (out, _, unchecked) = bump_run(&required).unwrap();
        assert!(unchecked, "{out}");
        let first = out.lines().next().unwrap_or_default();
        assert!(
            first.starts_with("API impact not checked: no description for stripe "),
            "{out}"
        );
        assert!(first.contains("--specs DIR"), "{first}");

        // Without the flag the same check reports the same and does not set unchecked exit.
        let (plain, _, unchecked) = bump_run(&args(&repo, &base)).unwrap();
        assert!(!unchecked);
        assert!(!plain.starts_with("API impact not checked"), "{plain}");
    }

    #[test]
    fn spec_file_for_validates_components_and_rejects_traversal_and_symlinks() {
        let repo = Repo::new();
        let specs = repo.0.join("specs");
        std::fs::create_dir_all(specs.join("stripe")).unwrap();
        std::fs::write(specs.join("stripe/2026-11-18.endive.json"), "{}").unwrap();
        std::fs::write(repo.0.join("secret.json"), "{}").unwrap();
        assert_eq!(
            spec_file_for(Some(&specs), Vendor::Stripe, "2026-11-18.endive"),
            Some(specs.join("stripe/2026-11-18.endive.json"))
        );
        assert_eq!(
            spec_file_for(Some(&specs), Vendor::Stripe, "1999-01-01.none"),
            None
        );

        // Traversal, separators, NUL, empty, and dot components are rejected.
        for bad in [
            "",
            ".",
            "..",
            "../../secret",
            "../secret",
            "stripe/2026-11-18.endive",
            "a\\b",
            "2026-11-18\0.json",
            ".hidden",
            "bad..ver",
        ] {
            assert_eq!(
                spec_file_for(Some(&specs), Vendor::Stripe, bad),
                None,
                "unsafe spec version `{bad}` must be rejected"
            );
        }

        // Symlinked spec files must not be followed outside the specs dir.
        std::os::unix::fs::symlink(
            repo.0.join("secret.json"),
            specs.join("stripe/2099-01-01.json"),
        )
        .unwrap();
        assert_eq!(
            spec_file_for(Some(&specs), Vendor::Stripe, "2099-01-01"),
            None
        );
    }

    #[test]
    fn the_title_says_what_was_checked_or_not_checked() {
        let mut run = ConformanceRun {
            checked_sites: 2,
            versions: BTreeSet::from(["2026-11-18.endive".to_owned()]),
            ..ConformanceRun::default()
        };
        assert_eq!(
            run.unchanged_title(0).as_deref(),
            Some(
                "No API version change; 2 changed call sites checked against Stripe API 2026-11-18.endive"
            )
        );
        run.unloaded_versions.insert("2025-03-31.basil".to_owned());
        run.unloaded_sites = 3;
        assert_eq!(
            run.unchanged_title(0).as_deref(),
            Some(
                "3 changed call sites not checked: description for Stripe API 2025-03-31.basil not loaded"
            )
        );
        assert_eq!(ConformanceRun::default().unchanged_title(0), None);
    }
}
