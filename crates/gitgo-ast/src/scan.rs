//! Repository walk: find, prefilter, parse and match every source file.
//!
//! A scan runs in three passes so that its result never depends on thread
//! scheduling:
//!
//! 1. **Read.** Walk the tree, list what is skipped and why, read every
//!    source file inside the scan root, note which vendors it mentions and
//!    which repository modules it may import.
//! 2. **Exports.** Starting from the files that mention a vendor, compute in
//!    rounds which modules export an SDK object. Each round reads only the
//!    previous round's table; a module whose exports change pulls its
//!    importers into the next round, even when they never name a vendor
//!    (`import { billing } from './clients'`). This also handles import
//!    cycles and long re-export chains.
//! 3. **Detect.** Analyse every file that mentions a vendor or imports an
//!    exporting module, against the finished table.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use gitgo_core::{ApiUsage, Event, EventSink, Impact, Language, SpecDiff};
use ignore::{DirEntry, WalkBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::detect::{
    MAX_FOLLOW_STEPS, MAX_TREE_DEPTH, MAX_TREE_WIDTH, Modules, TreeLimit, detect_parsed,
    local_imports, module_exports, wakes_inactive_importers,
};
use crate::index::OperationIndex;
use crate::matcher::{ImpactMatcher, Impacts, MAX_FILE_IMPACTS, MatchOptions, sort_impacts};
use crate::prefilter::{
    EXCLUDED_DIRS, SOURCE_DOT_DIRS, Vendors, is_test_path, looks_generated, looks_minified,
    prefilter,
};

/// Files larger than this are skipped by default.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Rounds of export propagation: a client re-exported through this many
/// modules in a row still resolves.
const MAX_EXPORT_ROUNDS: usize = 32;

/// Local JS/TS import hops pulled backwards from vendor-active files so
/// vendor-free type utility modules (`type Nullable<T> = T | null`) and their
/// barrels compute exports without waking unrelated importers.
const MAX_HELPER_PULL_HOPS: usize = 2;
const MAX_HELPER_PULL_FILES: usize = 2_000;

/// Imports of the repository's own modules one scan keeps between pass 1
/// and pass 2, each a 4-byte file number: 16 MB at most. A repository of
/// 50,000 files that import ten local modules each keeps 500,000. Past the
/// limit a file's imports are dropped and it is listed as analysed in part.
const MAX_SCAN_IMPORTS: usize = 4_000_000;

/// Impacts one scan keeps over all its files, after each file's are merged.
/// Five files at [`MAX_FILE_IMPACTS`]; real scans keep hundreds. Past it a
/// file's further impacts are dropped and it is listed as analysed in part;
/// which files those are then depends on the order threads finish them.
const MAX_SCAN_IMPACTS: usize = 5 * MAX_FILE_IMPACTS;

/// Extensions of files that embed code in another format (single-file
/// components). They are not parsed; when one mentions a vendor it is
/// reported as skipped.
const EMBEDDED_CODE_EXTENSIONS: [&str; 4] = [".vue", ".svelte", ".astro", ".mdx"];

/// The error a scan stopped by [`ScanCancel::cancel`] reports.
pub const SCAN_CANCELLED: &str = "scan cancelled before it finished";

/// Asks a running [`scan_repo`] to stop. Clones share one flag. The scan
/// checks it before each file it reads or parses and before each export
/// round, so it returns within about one file's work; the report then holds
/// what was found so far and a [`SCAN_CANCELLED`] error.
#[derive(Debug, Clone, Default)]
pub struct ScanCancel(Arc<AtomicBool>);

impl ScanCancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// What to scan for and how.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Carried on every event.
    pub scan_id: String,
    /// When set, usages are matched against it and impacts reported.
    pub diff: Option<SpecDiff>,
    /// Resolves SDK calls to operations; the default resolves by convention.
    pub index: OperationIndex,
    /// Report heuristic impacts as well (see [`crate::MatchOptions`]).
    pub include_heuristic: bool,
    /// Scan test files (`*.test.ts`, `test_*.py`, `__tests__/`, ...) too.
    pub include_tests: bool,
    /// Files larger than this are skipped.
    pub max_file_bytes: u64,
    /// Stops the scan early when cancelled; the default is never cancelled.
    pub cancel: ScanCancel,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            scan_id: "scan".to_owned(),
            diff: None,
            index: OperationIndex::default(),
            include_heuristic: false,
            include_tests: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            cancel: ScanCancel::default(),
        }
    }
}

/// A file or directory the walk could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileError {
    /// Repository-relative path, or the walker's own description when no
    /// single path applies.
    pub path: String,
    pub message: String,
}

/// Why a file or directory was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    /// A dependency, vendored, build-output or virtual-environment directory
    /// ([`crate::EXCLUDED_DIRS`]). Its contents are not listed one by one.
    ExcludedDirectory,
    /// A directory whose name starts with `.` (`.git`, `.github`), except the
    /// code directories in [`crate::SOURCE_DOT_DIRS`].
    HiddenDirectory,
    /// A source file whose name starts with `.` (`.eslintrc.js`).
    HiddenFile,
    /// Test code, skipped unless [`ScanOptions::include_tests`] is set.
    Test,
    /// Larger than [`ScanOptions::max_file_bytes`].
    TooLarge { bytes: u64, limit: u64 },
    /// Minified or bundled output.
    Minified,
    /// Marked as generated in its first five lines.
    Generated,
    /// Its syntax tree nests deeper than the detectors analyse.
    TooDeep { depth: u64, limit: u64 },
    /// One syntax node has more named children (statements, elements) than
    /// the detectors analyse.
    TooWide { children: u64, limit: u64 },
    /// Analysed only in part: following values through spreads, splats and
    /// aliases took more than `limit` steps, or recorded more field uses or
    /// built more bytes of field paths than one file may; or the file lists
    /// more local imports, or produces more impacts, than are followed. What
    /// was found before that is reported; the file may hold more.
    Partial { limit: u64 },
    /// Mentions a vendor, but embeds its code in a format this scanner does
    /// not parse (`.vue`, `.svelte`, `.astro`, `.mdx`).
    Unsupported,
    /// A symbolic link to a place inside the scan root. Links are not
    /// followed; the target is scanned under its own path.
    Symlink,
    /// A symbolic link that resolves outside the scan root. Nothing behind
    /// it is read.
    OutsideRoot,
}

impl SkipReason {
    /// True for skips that are the scan's policy rather than a file it could
    /// not analyse: dependency and hidden directories, hidden files, test
    /// files and links whose target is scanned anyway. `gitgo scan --strict`
    /// fails on every other reason.
    pub const fn is_policy(self) -> bool {
        matches!(
            self,
            Self::ExcludedDirectory
                | Self::HiddenDirectory
                | Self::HiddenFile
                | Self::Test
                | Self::Symlink
        )
    }

    /// True for reasons that name a directory rather than a file.
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::ExcludedDirectory | Self::HiddenDirectory)
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExcludedDirectory => f.write_str("dependency or build directory"),
            Self::HiddenDirectory => f.write_str("hidden directory"),
            Self::HiddenFile => f.write_str("hidden file"),
            Self::Test => f.write_str("test file (scan with tests included to read it)"),
            Self::TooLarge { bytes, limit } => {
                write!(f, "too large ({bytes} bytes, limit {limit})")
            }
            Self::Minified => f.write_str("minified or bundled"),
            Self::Generated => f.write_str("marked as generated"),
            Self::TooDeep { depth, limit } => {
                write!(f, "syntax nests {depth} levels deep (limit {limit})")
            }
            Self::TooWide { children, limit } => {
                write!(f, "one syntax node has {children} children (limit {limit})")
            }
            Self::Partial { limit } => write!(
                f,
                "analysed in part: it reached a per-file limit on following values \
                 ({limit} steps), field paths, imports or impacts"
            ),
            Self::Unsupported => f.write_str("mentions a vendor in a format that is not parsed"),
            Self::Symlink => f.write_str("symbolic link (target scanned under its own path)"),
            Self::OutsideRoot => f.write_str("symbolic link outside the scan root (not read)"),
        }
    }
}

/// A file or directory the scan did not analyse, and why.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SkippedFile {
    /// Repository-relative path.
    pub path: String,
    #[serde(flatten)]
    pub reason: SkipReason,
}

/// The result of [`scan_repo`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    /// The scanned root as given.
    pub root: String,
    /// Source files (TypeScript, JavaScript, Python) read from disk.
    pub files_scanned: u64,
    /// Files analysed for usages: those that mention a vendor or import a
    /// module exporting an SDK object.
    pub files_parsed: u64,
    /// Entries of [`Self::skipped`] that are files.
    pub files_skipped: u64,
    /// Usages whose receiver traces back to the SDK.
    pub usages: Vec<ApiUsage>,
    /// Calls whose receiver is known by name only. They carry no operation
    /// and can only produce heuristic impacts.
    #[serde(default)]
    pub name_only: Vec<ApiUsage>,
    pub impacts: Vec<Impact>,
    /// Everything the scan did not analyse, with the reason, sorted by
    /// path. Paths that a `.gitignore` or `.ignore` inside the root excludes
    /// are not listed.
    #[serde(default)]
    pub skipped: Vec<SkippedFile>,
    /// Files that were not valid UTF-8 and were decoded with replacement
    /// characters. Spans in them refer to the decoded text.
    #[serde(default)]
    pub lossy: Vec<String>,
    pub errors: Vec<FileError>,
    pub elapsed_ms: u64,
}

/// A source file found by the walk, not yet read.
struct Found {
    path: PathBuf,
    file: String,
    language: Language,
}

/// A source file read in pass 1.
struct Loaded {
    path: PathBuf,
    file: String,
    language: Language,
    bytes: u64,
    vendors: Vendors,
    /// Kept for files that mention a vendor; others are read again only if
    /// they turn out to import an exporting module.
    text: Option<String>,
    /// The scan's files this one imports, as positions in the sorted list
    /// of every file the walk found.
    imports: Vec<u32>,
    /// Some imports were not resolved: the file passed a limit of
    /// [`crate::detect::local_imports`] or the scan passed
    /// [`MAX_SCAN_IMPORTS`].
    imports_capped: bool,
}

enum Read {
    Loaded(Loaded),
    Skipped(SkippedFile),
    Lossy(Loaded),
    Error(FileError),
}

/// What one analysed file produced.
struct Analysed {
    usages: Vec<ApiUsage>,
    name_only: Vec<ApiUsage>,
    impacts: Vec<Impact>,
    /// Following values ran out of [`MAX_FOLLOW_STEPS`].
    partial: bool,
}

/// Scan every TypeScript, JavaScript and Python file under `root`.
///
/// `.gitignore` and `.ignore` rules inside `root` are respected (also
/// outside a git checkout); ignore files above `root` and the host's global
/// git ignore are not, so a tree scans the same on every machine. Dependency, vendored and build directories, hidden
/// directories (except `.server` and `.client`), test files (unless
/// included), and files that are too large, minified, generated or too
/// deeply nested are skipped and listed in [`ScanReport::skipped`] with the
/// reason. Symbolic links are never followed, and no file outside the scan
/// root is read. Files that are not valid UTF-8 are decoded lossily. A file
/// whose values take too many steps to follow is analysed in part: its
/// usages found so far are kept, and it is listed with
/// [`SkipReason::Partial`].
///
/// Imports of the repository's own modules are followed across files (see
/// the module docs for the three passes). The report is the same for the
/// same tree whatever the number of threads. Events: `ScanStarted`, then
/// per file `FileScanned`, `UsageFound` and (with a diff) `ImpactFound`, and
/// finally `ScanFinished`.
pub fn scan_repo(root: &Path, options: &ScanOptions, sink: &dyn EventSink) -> ScanReport {
    let started = Instant::now();
    sink.emit(Event::ScanStarted {
        scan_id: options.scan_id.clone(),
        repo: root.display().to_string(),
    });
    let mut report = ScanReport {
        scan_id: options.scan_id.clone(),
        root: root.display().to_string(),
        files_scanned: 0,
        files_parsed: 0,
        files_skipped: 0,
        usages: Vec::new(),
        name_only: Vec::new(),
        impacts: Vec::new(),
        skipped: Vec::new(),
        lossy: Vec::new(),
        errors: Vec::new(),
        elapsed_ms: 0,
    };
    match std::fs::canonicalize(root) {
        Ok(canonical_root) => scan_tree(root, &canonical_root, options, sink, &mut report),
        Err(err) => report.errors.push(FileError {
            path: String::new(),
            message: format!("cannot open {}: {err}", root.display()),
        }),
    }
    finish(&mut report, started);
    sink.emit(Event::ScanFinished {
        scan_id: options.scan_id.clone(),
        files: report.files_scanned,
        usages: report.usages.len() as u64,
        impacts: report.impacts.len() as u64,
        elapsed_ms: report.elapsed_ms,
    });
    report
}

fn finish(report: &mut ScanReport, started: Instant) {
    for usages in [&mut report.usages, &mut report.name_only] {
        usages.sort_by(|a, b| {
            (&a.span.file, a.span.bytes, a.kind, &a.sdk_path).cmp(&(
                &b.span.file,
                b.span.bytes,
                b.kind,
                &b.sdk_path,
            ))
        });
    }
    sort_impacts(&mut report.impacts);
    report.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    report.skipped.dedup();
    report.files_skipped = report
        .skipped
        .iter()
        .filter(|s| !s.reason.is_directory())
        .count() as u64;
    report.lossy.sort();
    report
        .errors
        .sort_by(|a, b| (&a.path, &a.message).cmp(&(&b.path, &b.message)));
    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
}

#[allow(
    clippy::too_many_lines,
    reason = "the three passes read best in sequence"
)]
fn scan_tree(
    root: &Path,
    canonical_root: &Path,
    options: &ScanOptions,
    sink: &dyn EventSink,
    report: &mut ScanReport,
) {
    // ---- pass 1: walk and read --------------------------------------------
    let (found, embedded) = walk(root, canonical_root, options, report);
    if stopped(options, report) {
        return;
    }
    let cancel = &options.cancel;
    let mut names: Vec<String> = found
        .iter()
        .chain(&embedded)
        .map(|f| f.file.clone())
        .collect();
    names.sort();
    names.dedup();
    let numbers: HashMap<&str, u32> = names
        .iter()
        .enumerate()
        .filter_map(|(i, name)| Some((name.as_str(), u32::try_from(i).ok()?)))
        .collect();
    let kept_imports = AtomicUsize::new(0);
    let reads: Vec<Read> = found
        .into_par_iter()
        .filter(|_| !cancel.is_cancelled())
        .map(|f| read_source(canonical_root, f, options, &numbers, &kept_imports))
        .collect();
    drop(numbers);
    let embedded_skips: Vec<Result<Option<SkippedFile>, FileError>> = embedded
        .into_par_iter()
        .filter(|_| !cancel.is_cancelled())
        .map(|f| embedded_code(canonical_root, &f, options))
        .collect();
    if stopped(options, report) {
        return;
    }
    for skip in embedded_skips {
        match skip {
            Ok(Some(skipped)) => report.skipped.push(skipped),
            Ok(None) => {}
            Err(error) => report.errors.push(error),
        }
    }
    let mut loaded: Vec<Loaded> = Vec::new();
    for read in reads {
        match read {
            Read::Loaded(file) => loaded.push(file),
            Read::Lossy(file) => {
                report.lossy.push(file.file.clone());
                loaded.push(file);
            }
            Read::Skipped(skipped) => report.skipped.push(skipped),
            Read::Error(error) => report.errors.push(error),
        }
    }
    loaded.sort_by(|a, b| a.file.cmp(&b.file));
    report.files_scanned = loaded.len() as u64;
    // Only files that were read can export anything; resolution still sees
    // every source file the walk found, so an import of a skipped file
    // resolves to that file (and to no exports).
    let mut modules = Modules::new(names.iter().cloned().collect());

    // ---- pass 2: exports, in rounds -------------------------------------
    let position: HashMap<&str, usize> = loaded
        .iter()
        .enumerate()
        .map(|(i, f)| (f.file.as_str(), i))
        .collect();
    let mut importers: Vec<Vec<usize>> = vec![Vec::new(); loaded.len()];
    let mut imports_of: Vec<Vec<usize>> = vec![Vec::new(); loaded.len()];
    for (i, file) in loaded.iter().enumerate() {
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        for &number in &file.imports {
            if let Some(&target) = names
                .get(number as usize)
                .and_then(|path| position.get(path.as_str()))
                && target != i
            {
                targets.insert(target);
            }
        }
        for target in targets {
            importers[target].push(i);
            imports_of[i].push(target);
        }
    }
    drop(position);
    let mut active: BTreeSet<usize> = loaded
        .iter()
        .enumerate()
        .filter(|(_, f)| f.vendors.any())
        .map(|(i, _)| i)
        .collect();
    // Pull up to 2 hops of local JS/TS modules imported by active files so
    // vendor-free type utility files (e.g. `type Nullable<T> = T | null` or
    // barrels re-exporting them) have their exports computed without waking
    // unrelated files across the repository.
    let mut helper_only: BTreeSet<usize> = BTreeSet::new();
    let mut frontier: Vec<usize> = active.iter().copied().collect();
    for _ in 0..MAX_HELPER_PULL_HOPS {
        let mut next = Vec::new();
        for i in frontier {
            for &target in &imports_of[i] {
                if helper_only.len() >= MAX_HELPER_PULL_FILES {
                    break;
                }
                if matches!(
                    loaded[target].language,
                    Language::TypeScript | Language::Tsx | Language::JavaScript
                ) && !active.contains(&target)
                    && helper_only.insert(target)
                {
                    next.push(target);
                }
            }
            if helper_only.len() >= MAX_HELPER_PULL_FILES {
                break;
            }
        }
        if next.is_empty() || helper_only.len() >= MAX_HELPER_PULL_FILES {
            break;
        }
        frontier = next;
    }
    drop(imports_of);
    if !helper_only.is_empty() {
        let to_read: Vec<usize> = helper_only.iter().copied().collect();
        let texts: Vec<(usize, Result<String, FileError>)> = to_read
            .par_iter()
            .filter(|_| !cancel.is_cancelled())
            .map(|&i| (i, reread(canonical_root, &loaded[i], options)))
            .collect();
        for (i, text) in texts {
            match text {
                Ok(text) => loaded[i].text = Some(text),
                Err(error) => {
                    report.errors.push(error);
                    helper_only.remove(&i);
                }
            }
        }
    }
    let mut limited: HashMap<usize, TreeLimit> = HashMap::new();
    let mut dirty: BTreeSet<usize> = active.union(&helper_only).copied().collect();
    for _ in 0..MAX_EXPORT_ROUNDS {
        if dirty.is_empty() {
            break;
        }
        if stopped(options, report) {
            return;
        }
        let jobs: Vec<usize> = dirty
            .iter()
            .copied()
            .filter(|i| !limited.contains_key(i))
            .collect();
        let results: Vec<(usize, Result<crate::detect::Exports, TreeLimit>)> = jobs
            .par_iter()
            .filter(|_| !cancel.is_cancelled())
            .map(|&i| {
                let file = &loaded[i];
                let text = file.text.as_deref().unwrap_or_default();
                let exports = module_exports(
                    file.language,
                    &file.file,
                    text,
                    file.vendors,
                    &options.index,
                    &modules,
                );
                (i, exports)
            })
            .collect();
        let mut changed: Vec<(usize, bool)> = Vec::new();
        for (i, result) in results {
            match result {
                Ok(exports) => {
                    let wakes_all = wakes_inactive_importers(&exports);
                    if modules.set_exports(&loaded[i].file, exports) {
                        changed.push((i, wakes_all));
                    }
                }
                Err(limit) => {
                    limited.insert(i, limit);
                }
            }
        }
        dirty.clear();
        let mut newly: Vec<usize> = Vec::new();
        for (i, wakes_all) in changed {
            for &importer in &importers[i] {
                if wakes_all {
                    if active.insert(importer)
                        && !helper_only.remove(&importer)
                        && loaded[importer].text.is_none()
                    {
                        newly.push(importer);
                    }
                    dirty.insert(importer);
                } else if active.contains(&importer) || helper_only.contains(&importer) {
                    dirty.insert(importer);
                }
            }
        }
        // Files that never name a vendor were not kept in memory.
        let texts: Vec<(usize, Result<String, FileError>)> = newly
            .par_iter()
            .filter(|_| !cancel.is_cancelled())
            .map(|&i| (i, reread(canonical_root, &loaded[i], options)))
            .collect();
        for (i, text) in texts {
            match text {
                Ok(text) => loaded[i].text = Some(text),
                Err(error) => {
                    report.errors.push(error);
                    active.remove(&i);
                    dirty.remove(&i);
                }
            }
        }
    }

    // ---- pass 3: detection ----------------------------------------------
    if stopped(options, report) {
        return;
    }
    let matcher = options.diff.as_ref().map(|diff| {
        ImpactMatcher::new(
            diff,
            MatchOptions {
                include_heuristic: options.include_heuristic,
            },
        )
    });
    let kept_impacts = AtomicUsize::new(0);
    let outcomes: Vec<(usize, Result<Analysed, TreeLimit>)> = loaded
        .par_iter()
        .enumerate()
        .filter(|_| !cancel.is_cancelled())
        .map(|(i, file)| {
            if let Some(limit) = limited.get(&i) {
                return (i, Err(*limit));
            }
            if !active.contains(&i) {
                emit_scanned(sink, options, file, 0);
                return (
                    i,
                    Ok(Analysed {
                        usages: Vec::new(),
                        name_only: Vec::new(),
                        impacts: Vec::new(),
                        partial: false,
                    }),
                );
            }
            let text = file.text.as_deref().unwrap_or_default();
            let analysed = detect_parsed(
                file.language,
                &file.file,
                text,
                file.vendors,
                &options.index,
                &modules,
            )
            .map(|found| {
                let partial = found.partial();
                let detection = found.finish();
                emit_scanned(sink, options, file, detection.usages.len());
                let mut analysed = analyse(
                    detection,
                    file,
                    text,
                    options,
                    matcher.as_ref(),
                    &kept_impacts,
                    sink,
                );
                analysed.partial |= partial;
                analysed
            });
            (i, analysed)
        })
        .collect();
    if stopped(options, report) {
        return;
    }
    for (i, outcome) in outcomes {
        match outcome {
            Ok(analysed) => {
                report.files_parsed += u64::from(active.contains(&i));
                if analysed.partial || loaded[i].imports_capped {
                    report.skipped.push(SkippedFile {
                        path: loaded[i].file.clone(),
                        reason: SkipReason::Partial {
                            limit: u64::from(MAX_FOLLOW_STEPS),
                        },
                    });
                }
                report.usages.extend(analysed.usages);
                report.name_only.extend(analysed.name_only);
                report.impacts.extend(analysed.impacts);
            }
            Err(limit) => report.skipped.push(SkippedFile {
                path: loaded[i].file.clone(),
                reason: match limit {
                    TreeLimit::Deep(depth) => SkipReason::TooDeep {
                        depth: depth as u64,
                        limit: MAX_TREE_DEPTH as u64,
                    },
                    TreeLimit::Wide(children) => SkipReason::TooWide {
                        children: children as u64,
                        limit: MAX_TREE_WIDTH as u64,
                    },
                },
            }),
        }
    }
}

/// True when the scan was cancelled; the [`SCAN_CANCELLED`] error is then
/// recorded, so the caller returns right away.
fn stopped(options: &ScanOptions, report: &mut ScanReport) -> bool {
    let cancelled = options.cancel.is_cancelled();
    if cancelled {
        report.errors.push(FileError {
            path: String::new(),
            message: SCAN_CANCELLED.to_owned(),
        });
    }
    cancelled
}

fn emit_scanned(sink: &dyn EventSink, options: &ScanOptions, file: &Loaded, usages: usize) {
    sink.emit(Event::FileScanned {
        scan_id: options.scan_id.clone(),
        file: file.file.clone(),
        language: file.language,
        bytes: file.bytes,
        usages: u32::try_from(usages).unwrap_or(u32::MAX),
    });
}

/// Usages found in one file, and their impacts: at most
/// [`MAX_FILE_IMPACTS`] before merging, and what is left of
/// [`MAX_SCAN_IMPACTS`] (counted in `kept_impacts`) after. `partial` when
/// either limit cut the impacts short.
fn analyse(
    detection: crate::Detection,
    file: &Loaded,
    text: &str,
    options: &ScanOptions,
    matcher: Option<&ImpactMatcher<'_>>,
    kept_impacts: &AtomicUsize,
    sink: &dyn EventSink,
) -> Analysed {
    for usage in &detection.usages {
        sink.emit(Event::UsageFound {
            scan_id: options.scan_id.clone(),
            usage: usage.clone(),
        });
    }
    let mut impacts = Vec::new();
    let mut partial = false;
    if let Some(matcher) = matcher {
        let mut found = Impacts::new(MAX_FILE_IMPACTS);
        for usage in detection.usages.iter().chain(&detection.name_only) {
            matcher.match_usage_into(usage, &mut found);
            if found.full {
                break;
            }
        }
        partial = found.full;
        impacts = found.list;
        sort_impacts(&mut impacts);
        // After sorting: enum values added to one field are merged by then.
        crate::context::drop_harmless(&mut impacts, file.language, &file.file, text);
        let before = kept_impacts.fetch_add(impacts.len(), Ordering::Relaxed);
        let room = MAX_SCAN_IMPACTS.saturating_sub(before);
        if impacts.len() > room {
            impacts.truncate(room);
            partial = true;
        }
        for impact in &impacts {
            sink.emit(Event::ImpactFound {
                scan_id: options.scan_id.clone(),
                impact: Box::new(impact.clone()),
            });
        }
    }
    Analysed {
        usages: detection.usages,
        name_only: detection.name_only,
        impacts,
        partial,
    }
}

/// Why a directory is pruned from the walk, if it is.
fn excluded_dir(entry: &DirEntry) -> Option<SkipReason> {
    if entry.depth() == 0 || !entry.file_type().is_some_and(|t| t.is_dir()) {
        return None;
    }
    let name = entry.file_name().to_str()?;
    if EXCLUDED_DIRS.contains(&name) {
        return Some(SkipReason::ExcludedDirectory);
    }
    (name.starts_with('.') && !SOURCE_DOT_DIRS.contains(&name))
        .then_some(SkipReason::HiddenDirectory)
}

fn has_embedded_code(file: &str) -> bool {
    let bytes = file.as_bytes();
    EMBEDDED_CODE_EXTENSIONS.iter().any(|ext| {
        bytes.len() >= ext.len()
            && bytes[bytes.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
    })
}

/// Walk `root`, returning the source files to read and the files with
/// embedded code to check; skips and walk errors go into `report`.
fn walk(
    root: &Path,
    canonical_root: &Path,
    options: &ScanOptions,
    report: &mut ScanReport,
) -> (Vec<Found>, Vec<Found>) {
    let pruned: Arc<Mutex<Vec<SkippedFile>>> = Arc::default();
    let walker = {
        let pruned = Arc::clone(&pruned);
        let base = root.to_path_buf();
        WalkBuilder::new(root)
            .require_git(false)
            // Only ignore files inside the root count: a parent folder's
            // `.gitignore` or the host's global git ignore would make the
            // same tree scan differently on another machine.
            .parents(false)
            .git_global(false)
            .follow_links(false)
            .hidden(false)
            .filter_entry(move |entry| match excluded_dir(entry) {
                Some(reason) => {
                    pruned
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(SkippedFile {
                            path: relative_path(&base, entry.path()),
                            reason,
                        });
                    false
                }
                None => true,
            })
            .build()
    };
    let mut sources = Vec::new();
    let mut embedded = Vec::new();
    for entry in walker {
        if options.cancel.is_cancelled() {
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                report.errors.push(FileError {
                    path: String::new(),
                    message: err.to_string(),
                });
                continue;
            }
        };
        let file = relative_path(root, entry.path());
        if entry.depth() > 0 && entry.path_is_symlink() {
            if let Some(skipped) = symlink(canonical_root, &entry, &file) {
                report.skipped.push(skipped);
            }
            continue;
        }
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Some(language) = Language::from_path(&file) else {
            if has_embedded_code(&file) {
                embedded.push(Found {
                    path: entry.into_path(),
                    file,
                    language: Language::TypeScript,
                });
            }
            continue;
        };
        let name = file.rsplit('/').next().unwrap_or(&file);
        let reason = if entry.depth() > 0 && name.starts_with('.') {
            Some(SkipReason::HiddenFile)
        } else if !options.include_tests && is_test_path(&file) {
            Some(SkipReason::Test)
        } else {
            None
        };
        match reason {
            Some(reason) => report.skipped.push(SkippedFile { path: file, reason }),
            None => sources.push(Found {
                path: entry.into_path(),
                file,
                language,
            }),
        }
    }
    report.skipped.extend(std::mem::take(
        &mut *pruned.lock().unwrap_or_else(PoisonError::into_inner),
    ));
    sources.sort_by(|a, b| a.file.cmp(&b.file));
    embedded.sort_by(|a, b| a.file.cmp(&b.file));
    (sources, embedded)
}

/// How a symbolic link is reported: links to code (a source file or a
/// directory) are listed, as outside the root when they resolve there.
fn symlink(canonical_root: &Path, entry: &DirEntry, file: &str) -> Option<SkippedFile> {
    let target = std::fs::canonicalize(entry.path()).ok();
    let inside = target
        .as_ref()
        .is_some_and(|t| t.starts_with(canonical_root));
    let names_code = Language::from_path(file).is_some()
        || has_embedded_code(file)
        || target.as_ref().is_some_and(|t| t.is_dir());
    if !names_code {
        return None;
    }
    Some(SkippedFile {
        path: file.to_owned(),
        reason: if inside {
            SkipReason::Symlink
        } else {
            SkipReason::OutsideRoot
        },
    })
}

/// What [`read_inside`] found.
enum Contents {
    Bytes(Vec<u8>),
    /// Longer than the limit: holds the size the file reports, or the
    /// limit plus one when it grew while being read.
    TooLarge(u64),
    OutsideRoot,
}

/// Read `path` only if it resolves inside `canonical_root`, and only up to
/// `limit` bytes: the limit is checked on the opened file and enforced
/// while reading, so a file that grows after it was opened is still cut.
fn read_inside(canonical_root: &Path, path: &Path, limit: u64) -> std::io::Result<Contents> {
    use std::io::Read as _;
    let canonical = std::fs::canonicalize(path)?;
    if !canonical.starts_with(canonical_root) {
        return Ok(Contents::OutsideRoot);
    }
    let file = std::fs::File::open(canonical)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Ok(Contents::TooLarge(size));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Ok(Contents::TooLarge(bytes.len() as u64));
    }
    Ok(Contents::Bytes(bytes))
}

fn read_source(
    canonical_root: &Path,
    found: Found,
    options: &ScanOptions,
    numbers: &HashMap<&str, u32>,
    kept_imports: &AtomicUsize,
) -> Read {
    let Found {
        path,
        file,
        language,
    } = found;
    let error = |message: String| {
        Read::Error(FileError {
            path: file.clone(),
            message,
        })
    };
    let skip = |reason: SkipReason| {
        Read::Skipped(SkippedFile {
            path: file.clone(),
            reason,
        })
    };
    let too_large = |bytes: u64| SkipReason::TooLarge {
        bytes,
        limit: options.max_file_bytes,
    };
    let bytes = match read_inside(canonical_root, &path, options.max_file_bytes) {
        Ok(Contents::Bytes(bytes)) => bytes,
        Ok(Contents::TooLarge(bytes)) => return skip(too_large(bytes)),
        Ok(Contents::OutsideRoot) => return skip(SkipReason::OutsideRoot),
        Err(err) => return error(err.to_string()),
    };
    let size = bytes.len() as u64;
    let decoded = gitgo_core::encoding::decode_text_lossy(&bytes);
    let utf8 = decoded.text.as_bytes();
    if looks_minified(&file, utf8) {
        return skip(SkipReason::Minified);
    }
    if looks_generated(&file, utf8) {
        return skip(SkipReason::Generated);
    }
    let mut vendors = prefilter(utf8);
    vendors.http &= options.index.matches_http();
    let text = decoded.text;
    let lossy = decoded.lossy;
    let mut imports = local_imports(language, &file, &text, |path| numbers.get(path).copied());
    let before = kept_imports.fetch_add(imports.targets.len(), Ordering::Relaxed);
    let room = MAX_SCAN_IMPORTS.saturating_sub(before);
    if imports.targets.len() > room {
        imports.targets.truncate(room);
        imports.capped = true;
    }
    let loaded = Loaded {
        path,
        file,
        language,
        bytes: size,
        vendors,
        text: vendors.any().then_some(text),
        imports: imports.targets,
        imports_capped: imports.capped,
    };
    if lossy {
        Read::Lossy(loaded)
    } else {
        Read::Loaded(loaded)
    }
}

/// Read a file again for analysis, the way [`read_source`] decoded it.
fn reread(
    canonical_root: &Path,
    file: &Loaded,
    options: &ScanOptions,
) -> Result<String, FileError> {
    let error = |message: String| FileError {
        path: file.file.clone(),
        message,
    };
    match read_inside(canonical_root, &file.path, options.max_file_bytes) {
        Ok(Contents::Bytes(bytes)) => Ok(gitgo_core::encoding::decode_text_lossy(&bytes).text),
        Ok(Contents::TooLarge(bytes)) => Err(error(format!(
            "grew to {bytes} bytes since it was first read (limit {})",
            options.max_file_bytes
        ))),
        Ok(Contents::OutsideRoot) => Err(error("resolves outside the scan root".to_owned())),
        Err(err) => Err(error(err.to_string())),
    }
}

/// A `.vue`, `.svelte`, `.astro` or `.mdx` file is reported when it
/// mentions a vendor: its code is not analysed. Like any source file it is
/// read only up to [`ScanOptions::max_file_bytes`].
fn embedded_code(
    canonical_root: &Path,
    found: &Found,
    options: &ScanOptions,
) -> Result<Option<SkippedFile>, FileError> {
    let error = |message: String| FileError {
        path: found.file.clone(),
        message,
    };
    let skipped = |reason: SkipReason| {
        Ok(Some(SkippedFile {
            path: found.file.clone(),
            reason,
        }))
    };
    let bytes = match read_inside(canonical_root, &found.path, options.max_file_bytes) {
        Ok(Contents::Bytes(bytes)) => bytes,
        Ok(Contents::TooLarge(bytes)) => {
            return skipped(SkipReason::TooLarge {
                bytes,
                limit: options.max_file_bytes,
            });
        }
        Ok(Contents::OutsideRoot) => return skipped(SkipReason::OutsideRoot),
        Err(err) => return Err(error(err.to_string())),
    };
    let decoded = gitgo_core::encoding::decode_text_lossy(&bytes);
    Ok(prefilter(decoded.text.as_bytes())
        .sdk()
        .then(|| SkippedFile {
            path: found.file.clone(),
            reason: SkipReason::Unsupported,
        }))
}

/// `root`-relative path with `/` separators; the file name when `root` is the file.
fn relative_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let mut out = String::with_capacity(relative.as_os_str().len());
    for component in relative.components() {
        if let Component::Normal(part) = component {
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(&part.to_string_lossy());
        }
    }
    if out.is_empty() {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_use_forward_slashes() {
        let root = Path::new("/repo");
        assert_eq!(
            relative_path(root, &root.join("src").join("pay.ts")),
            "src/pay.ts"
        );
        assert_eq!(
            relative_path(Path::new("/repo/a.py"), Path::new("/repo/a.py")),
            "a.py"
        );
        assert!(has_embedded_code("src/App.VUE"));
        assert!(has_embedded_code("docs/guide.mdx"));
        assert!(!has_embedded_code("src/app.ts"));
        assert!(!has_embedded_code(".v"));
    }

    /// The size limit holds on the opened file, not only on what its
    /// metadata said: `/dev/zero` reports no size and never ends.
    #[cfg(unix)]
    #[test]
    fn reads_stop_one_byte_past_the_limit() {
        let read = read_inside(Path::new("/dev"), Path::new("/dev/zero"), 1024);
        assert!(matches!(read, Ok(Contents::TooLarge(1025))));
        let dir = std::env::temp_dir().join(format!("gitgo-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let root = std::fs::canonicalize(&dir).expect("canonical");
        std::fs::write(root.join("a.ts"), [b'x'; 2048]).expect("write");
        assert!(matches!(
            read_inside(&root, &root.join("a.ts"), 1024),
            Ok(Contents::TooLarge(2048))
        ));
        assert!(matches!(
            read_inside(&root, &root.join("a.ts"), 2048),
            Ok(Contents::Bytes(bytes)) if bytes.len() == 2048
        ));
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn skip_reasons_serialize_flat() {
        let skipped = SkippedFile {
            path: "src/huge.ts".into(),
            reason: SkipReason::TooLarge {
                bytes: 2048,
                limit: 1024,
            },
        };
        let json = serde_json::to_value(&skipped).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({"path": "src/huge.ts", "reason": "too_large", "bytes": 2048, "limit": 1024})
        );
        let back: SkippedFile = serde_json::from_value(json).expect("deserializes");
        assert_eq!(back, skipped);
        assert!(!SkipReason::Generated.is_policy());
        assert!(SkipReason::Test.is_policy());
        assert_eq!(
            SkipReason::TooLarge {
                bytes: 2048,
                limit: 1024
            }
            .to_string(),
            "too large (2048 bytes, limit 1024)"
        );
    }

    #[test]
    fn utf16le_files_scan_cleanly_without_lossy_warning() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-utf16-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let encode_utf16le = |s: &str| {
            let mut out = vec![0xFF, 0xFE];
            for unit in s.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        };

        // Typical Windows-generated Supabase types_db.ts in UTF-16LE with BOM.
        let types_db = "export type Json = string | number | boolean | null;\n\
                        export interface Database {\n  public: { Tables: { products: { Row: { id: string } } } };\n}\n";
        std::fs::write(dir.join("types_db.ts"), encode_utf16le(types_db)).expect("write types_db");

        // A UTF-16LE source file calling Stripe API should also be prefiltered and scanned accurately.
        let billing_ts = "import Stripe from 'stripe';\n\
                          const stripe = new Stripe(process.env.STRIPE_KEY!);\n\
                          export async function getSub(id: string) {\n\
                            return stripe.subscriptions.retrieve(id);\n\
                          }\n";
        std::fs::write(dir.join("billing.ts"), encode_utf16le(billing_ts)).expect("write billing");

        let report = scan_repo(&dir, &ScanOptions::default(), &gitgo_core::NullSink);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert!(
            report.lossy.is_empty(),
            "valid UTF-16LE files must not be marked lossy: {:?}",
            report.lossy
        );
        assert_eq!(report.files_scanned, 2);
        assert!(
            report
                .usages
                .iter()
                .any(|u| u.span.file == "billing.ts" && u.sdk_path == "subscriptions.retrieve"),
            "expected Stripe call in UTF-16LE file: {:?}",
            report.usages
        );

        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn bomless_utf16_supabase_file_with_cjk_text_is_scanned() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-bomless-utf16-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("utils/supabase")).expect("temp dir");

        // BOM-less UTF-16LE, mostly CJK comment text, so ASCII units are a minority.
        let admin = "import { createClient } from '@supabase/supabase-js';\n\
                     // 用户名称数据用户名称数据用户名称数据用户名称数据用户名称数据\n\
                     const supabase = createClient(process.env.SUPABASE_URL!, process.env.KEY!);\n\
                     export async function listProducts() {\n\
                       return supabase.from('products').select('*');\n\
                     }\n";
        let mut bytes = Vec::new();
        for unit in admin.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(dir.join("utils/supabase/admin.ts"), &bytes).expect("write admin");

        let report = scan_repo(&dir, &ScanOptions::default(), &gitgo_core::NullSink);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.lossy.is_empty(), "{:?}", report.lossy);
        assert!(
            report
                .usages
                .iter()
                .any(|u| u.vendor == "supabase" && u.span.file == "utils/supabase/admin.ts"),
            "expected Supabase call in BOM-less UTF-16LE file: {:?}",
            report.usages
        );

        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn scans_supabase_across_imported_factory_wrapper_modules() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-supabase-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("utils/supabase")).expect("dirs");
        std::fs::create_dir_all(dir.join("app/api")).expect("dirs");

        std::fs::write(
            dir.join("utils/supabase/server.ts"),
            "import { createServerClient } from '@supabase/ssr';\n\
             export function getDb(cookies: any) {\n\
               return createServerClient(process.env.URL!, process.env.KEY!, { cookies });\n\
             }\n",
        )
        .expect("write wrapper");

        // Never mentions `supabase` or `createClient` directly — relies on cross-file factory propagation!
        std::fs::write(
            dir.join("app/api/sync.ts"),
            "import { getDb } from '../../utils/supabase/server';\n\
             export async function run(cookies: any) {\n\
               const db = getDb(cookies);\n\
               await db.from('customers').upsert({ id: 'c1' });\n\
               await db.auth.getUser();\n\
             }\n",
        )
        .expect("write consumer");

        let report = scan_repo(&dir, &ScanOptions::default(), &gitgo_core::NullSink);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let calls: Vec<(&str, &str, &str)> = report
            .usages
            .iter()
            .filter(|u| u.vendor == "supabase")
            .map(|u| (u.span.file.as_str(), u.kind.as_str(), u.sdk_path.as_str()))
            .collect();
        assert_eq!(
            calls,
            vec![
                ("app/api/sync.ts", "call", "from.customers.upsert"),
                ("app/api/sync.ts", "call", "auth.getUser"),
                (
                    "utils/supabase/server.ts",
                    "client_init",
                    "createServerClient"
                ),
            ]
        );

        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
