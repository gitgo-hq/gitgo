//! The scan: pick files, split long ones into parts, ask the model about
//! each part (a few at a time, within the call budget), check every answer
//! and merge the sites.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use futures_util::StreamExt as _;
use gitgo_core::{Impact, MatchConfidence, SpecDiff};
use serde::{Deserialize, Serialize};

use crate::answer::{self, Lines, Part};
use crate::config::{ConfigError, ModelConfig};
use crate::model::{ModelRequest, ScanModel, TokenUsage, Turn};
use crate::prompt::{self, Listed};
use crate::redact::redact;
use crate::select::{Selection, Selector, SkipReason, Skipped, Source};

/// Longest line sent, in characters; the rest is cut. Spans still point at
/// the whole line.
const MAX_LINE_CHARS: usize = 2_000;
/// Most bytes of numbered text in one part.
const MAX_PART_BYTES: usize = 96 * 1024;

/// What to scan for.
#[derive(Debug, Clone, Copy)]
pub struct ModelScan<'a> {
    /// Lower-case vendor id (`stripe`, `shopify`, or a contract name), put
    /// on every usage.
    pub vendor: &'a str,
    pub diff: &'a SpecDiff,
    pub config: &'a ModelConfig,
    /// Keep sites the model could not tie to the operation.
    pub include_heuristic: bool,
    /// Set to stop the scan: parts not yet sent are skipped.
    pub cancel: Option<&'a AtomicBool>,
}

/// One site the model found, with its reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelFinding {
    #[serde(flatten)]
    pub impact: Impact,
    /// One sentence from the model, for the developer reading the line.
    pub reason: String,
}

/// A file the model could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileError {
    pub path: String,
    pub message: String,
}

/// The result of a model-backed scan.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelScanReport {
    /// Sorted by file, line and change.
    pub findings: Vec<ModelFinding>,
    /// Text files in a language and kind the config reads.
    pub files_considered: u64,
    /// Files at least one part of which went to the model.
    pub files_sent: u64,
    /// Files every part of which the model answered, sorted.
    pub read: Vec<String>,
    pub model_calls: u64,
    /// Files sent per language id.
    pub languages: BTreeMap<String, u64>,
    /// Changes listed to the model.
    pub changes_listed: u64,
    /// Heuristic sites left out because the scan did not ask for them.
    pub heuristic_hidden: u64,
    /// Sites the model gave that the checks dropped.
    pub sites_dropped: u64,
    pub skipped: Vec<Skipped>,
    pub errors: Vec<FileError>,
    pub usage: TokenUsage,
    /// The model that answered, as the provider names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Why the scan ended before reading every chosen file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

impl ModelScanReport {
    /// The impacts, in order.
    pub fn impacts(&self) -> Vec<Impact> {
        self.findings.iter().map(|f| f.impact.clone()).collect()
    }
}

/// Picks the files under `root` that `scan` reads. Blocking file IO: in an
/// async service, run it on a blocking thread.
pub fn select(root: &Path, scan: &ModelScan<'_>) -> Result<Selection, ConfigError> {
    Ok(Selector::new(scan.config, scan.vendor, scan.diff)?.select(root))
}

/// [`select`], then [`scan_selection`]. An empty report when the config
/// turns the scan off or no change is worth a call.
pub async fn scan_repo(
    root: &Path,
    scan: &ModelScan<'_>,
    model: &dyn ScanModel,
) -> Result<ModelScanReport, ConfigError> {
    if !scan.config.enabled {
        return Ok(ModelScanReport::default());
    }
    let selection = select(root, scan)?;
    Ok(scan_selection(selection, scan, model).await)
}

/// One part of one file.
struct Job<'s> {
    source: &'s Source,
    lines: &'s Lines<'s>,
    redacted: &'s [String],
    /// 1-based, inclusive.
    first: usize,
    last: usize,
}

/// What one part gave.
enum Outcome {
    Found(answer::Checked),
    Skipped(SkipReason),
    Failed(String),
}

/// Asks the model about every chosen file.
pub async fn scan_selection(
    selection: Selection,
    scan: &ModelScan<'_>,
    model: &dyn ScanModel,
) -> ModelScanReport {
    let limits = scan.config.limits();
    let changes = prompt::list_changes(scan.diff, limits.max_changes, scan.config.info_changes);
    let mut report = ModelScanReport {
        files_considered: selection.files_considered,
        changes_listed: changes.len() as u64,
        skipped: selection.skipped,
        errors: selection
            .errors
            .into_iter()
            .map(|(path, message)| FileError { path, message })
            .collect(),
        ..ModelScanReport::default()
    };
    if changes.is_empty() || selection.sources.is_empty() {
        return report;
    }
    let system = prompt::system(scan.vendor, scan.diff, &changes);
    let format = prompt::format();
    let tables: Vec<(Lines<'_>, Vec<String>)> = selection
        .sources
        .iter()
        .map(|s| {
            let redacted = redact(&s.text);
            let lines = Lines::new(&s.text);
            let cut: Vec<String> = Lines::new(&redacted)
                .slice(0, lines.len().saturating_sub(1))
                .into_iter()
                .map(cut_line)
                .collect();
            (lines, cut)
        })
        .collect();
    let mut jobs = Vec::new();
    for (source, (lines, redacted)) in selection.sources.iter().zip(&tables) {
        if lines.is_empty() {
            continue;
        }
        for (first, last) in parts(redacted, limits.chunk_lines) {
            jobs.push(Job {
                source,
                lines,
                redacted,
                first,
                last,
            });
        }
    }
    let calls = AtomicUsize::new(0);
    let unavailable = AtomicBool::new(false);
    let usage = Mutex::new(TokenUsage::default());
    let model_name = Mutex::new(None::<String>);
    let run = Run {
        scan,
        model,
        system: &system,
        format: &format,
        changes: &changes,
        calls: &calls,
        max_calls: limits.max_calls,
        unavailable: &unavailable,
        usage: &usage,
        model_name: &model_name,
    };
    // The parts' futures are made before the stream, not by a closure inside
    // it: a closure kept in this future would stop callers from proving it
    // `Send` (rust-lang/rust#102211). Each starts only when polled.
    let parts: Vec<_> = jobs
        .iter()
        .enumerate()
        .map(|(n, job)| run.numbered(n, job))
        .collect();
    let outcomes: Vec<(usize, Outcome)> = futures_util::stream::iter(parts)
        .buffer_unordered(limits.concurrency)
        .collect()
        .await;
    let mut outcomes = outcomes;
    outcomes.sort_by_key(|(n, _)| *n);
    let found = tally(&jobs, outcomes, &mut report);
    report.model_calls = calls.load(Ordering::Relaxed).min(limits.max_calls) as u64;
    report.usage = *usage.lock().unwrap_or_else(PoisonError::into_inner);
    report.model = model_name
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if unavailable.load(Ordering::Relaxed) {
        report.stopped = Some("the model service was out of reach or out of capacity".into());
    } else if scan.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        report.stopped = Some("the scan was cancelled".into());
    } else if report
        .skipped
        .iter()
        .any(|s| s.reason == SkipReason::Budget)
    {
        report.stopped = Some("the scan reached its file or model-call limit".into());
    }
    let (findings, hidden) = merge(found, scan.include_heuristic);
    report.findings = findings;
    report.heuristic_hidden = hidden;
    report
}

/// Adds the outcomes to `report`: sent and read files, languages, skips and
/// errors. Returns the sites found.
fn tally(
    jobs: &[Job<'_>],
    outcomes: Vec<(usize, Outcome)>,
    report: &mut ModelScanReport,
) -> Vec<answer::Found> {
    let mut found: Vec<answer::Found> = Vec::new();
    let mut sent_files = BTreeMap::<&str, &str>::new();
    let mut incomplete = BTreeSet::<&str>::new();
    let mut file_skips = BTreeMap::<&str, SkipReason>::new();
    for (n, outcome) in outcomes {
        let job = &jobs[n];
        let path = job.source.path.as_str();
        match outcome {
            Outcome::Found(checked) => {
                let language = checked.language.unwrap_or(job.source.language);
                sent_files.insert(path, language.as_str());
                report.sites_dropped += checked.dropped as u64;
                found.extend(checked.found);
            }
            Outcome::Skipped(reason) => {
                incomplete.insert(path);
                file_skips.entry(path).or_insert(reason);
            }
            Outcome::Failed(message) => {
                incomplete.insert(path);
                sent_files
                    .entry(path)
                    .or_insert(job.source.language.as_str());
                report.errors.push(FileError {
                    path: job.source.path.clone(),
                    message,
                });
            }
        }
    }
    for (path, reason) in file_skips {
        report.skipped.push(Skipped {
            path: path.to_owned(),
            reason,
        });
    }
    report.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    report.files_sent = sent_files.len() as u64;
    report.read = sent_files
        .keys()
        .filter(|p| !incomplete.contains(*p))
        .map(|p| (*p).to_owned())
        .collect();
    for language in sent_files.values() {
        *report.languages.entry((*language).to_owned()).or_default() += 1;
    }
    found
}

/// Shared state of one scan's calls.
struct Run<'r> {
    scan: &'r ModelScan<'r>,
    model: &'r dyn ScanModel,
    system: &'r str,
    format: &'r prompt::Format,
    changes: &'r [Listed],
    calls: &'r AtomicUsize,
    max_calls: usize,
    unavailable: &'r AtomicBool,
    usage: &'r Mutex<TokenUsage>,
    model_name: &'r Mutex<Option<String>>,
}

impl Run<'_> {
    fn stopped(&self) -> bool {
        self.unavailable.load(Ordering::Relaxed)
            || self.scan.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// Takes one call from the budget.
    fn take_call(&self) -> bool {
        self.calls.fetch_add(1, Ordering::Relaxed) < self.max_calls
    }

    fn add_usage(&self, usage: TokenUsage) {
        let mut total = self.usage.lock().unwrap_or_else(PoisonError::into_inner);
        *total = total.plus(usage);
    }

    /// [`Self::part`] with the job's place in the list.
    async fn numbered(&self, n: usize, job: &Job<'_>) -> (usize, Outcome) {
        (n, self.part(job).await)
    }

    async fn part(&self, job: &Job<'_>) -> Outcome {
        if self.stopped() {
            return Outcome::Skipped(SkipReason::Stopped);
        }
        if !self.take_call() {
            return Outcome::Skipped(SkipReason::Budget);
        }
        let numbered = prompt::numbered(
            &job.redacted[job.first - 1..job.last]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            job.first,
        );
        let user = prompt::user(job.source, &numbered, job.first, job.last, job.lines.len());
        let mut request = ModelRequest {
            system: self.system.to_owned(),
            messages: vec![Turn::User(user)],
            schema: self.format.schema.clone(),
            instructions: self.format.instructions.clone(),
        };
        let part = Part {
            path: &job.source.path,
            lines: job.lines,
            first: job.first,
            last: job.last,
            language: job.source.language,
            guessed: job.source.guessed,
            vendor: self.scan.vendor,
        };
        // One more try after an answer that is not the asked JSON.
        for attempt in 0..2 {
            if attempt > 0 && !self.take_call() {
                return Outcome::Skipped(SkipReason::Budget);
            }
            let response = match self.model.complete(&request).await {
                Ok(response) => response,
                Err(error) => {
                    self.add_usage(error.usage);
                    if error.unavailable {
                        self.unavailable.store(true, Ordering::Relaxed);
                        return Outcome::Skipped(SkipReason::Stopped);
                    }
                    return Outcome::Failed(format!("the model call failed: {error}"));
                }
            };
            self.add_usage(response.usage);
            if let Some(name) = &response.model {
                self.model_name
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_or_insert_with(|| name.clone());
            }
            let problem = match response.object() {
                Ok(object) => match answer::check(object, &part, self.changes) {
                    Ok(checked) => return Outcome::Found(checked),
                    Err(problem) => problem,
                },
                Err(problem) => problem,
            };
            request.messages.push(Turn::Assistant(response.text));
            request.messages.push(Turn::User(format!(
                "That answer could not be used ({problem}). Answer again with the JSON object only."
            )));
        }
        Outcome::Failed("the model's answer was not the asked JSON object".into())
    }
}

/// Line ranges (1-based, inclusive) of at most `chunk` lines and
/// [`MAX_PART_BYTES`] bytes, overlapping by a tenth (at most 20 lines) so a
/// call cut at a boundary is whole in one part.
fn parts(lines: &[String], chunk: usize) -> Vec<(usize, usize)> {
    let total = lines.len();
    let overlap = (chunk / 10).min(20);
    let mut out = Vec::new();
    let mut first = 1;
    while first <= total {
        let mut last = (first + chunk - 1).min(total);
        let mut bytes = 0;
        for n in first..=last {
            bytes += lines[n - 1].len() + 8;
            if bytes > MAX_PART_BYTES && n > first {
                last = n - 1;
                break;
            }
        }
        out.push((first, last));
        if last == total {
            break;
        }
        first = if last - first + 1 > overlap * 2 {
            last + 1 - overlap
        } else {
            last + 1
        };
    }
    out
}

fn cut_line(line: &str) -> String {
    if line.chars().count() <= MAX_LINE_CHARS {
        line.to_owned()
    } else {
        let cut: String = line.chars().take(MAX_LINE_CHARS).collect();
        format!("{cut} [line cut]")
    }
}

/// Drops repeats (the same change at overlapping lines of one file, from
/// overlapping parts or two sites), keeping the most certain, and leaves out
/// heuristic sites unless asked. Returns the findings and how many heuristic
/// ones were left out.
fn merge(found: Vec<answer::Found>, include_heuristic: bool) -> (Vec<ModelFinding>, u64) {
    let mut kept: Vec<answer::Found> = Vec::new();
    for site in found {
        let span = &site.impact.usage.span;
        if let Some(same) = kept.iter_mut().find(|k| {
            let other = &k.impact.usage.span;
            k.change == site.change
                && other.file == span.file
                && other.start.line <= span.end.line
                && span.start.line <= other.end.line
        }) {
            if site.impact.confidence > same.impact.confidence {
                *same = site;
            }
            continue;
        }
        kept.push(site);
    }
    let mut hidden = 0;
    let mut findings: Vec<ModelFinding> = kept
        .into_iter()
        .filter(|k| {
            let keep = include_heuristic || k.impact.confidence > MatchConfidence::Heuristic;
            if !keep {
                hidden += 1;
            }
            keep
        })
        .map(|k| ModelFinding {
            impact: k.impact,
            reason: k.reason,
        })
        .collect();
    findings.sort_by(|a, b| {
        let (x, y) = (&a.impact.usage.span, &b.impact.usage.span);
        (&x.file, x.start, &a.impact.change.message).cmp(&(
            &y.file,
            y.start,
            &b.impact.change.message,
        ))
    });
    (findings, hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("line {i}")).collect()
    }

    #[test]
    fn parts_overlap_and_cover_every_line() {
        assert_eq!(parts(&lines(5), 400), [(1, 5)]);
        assert_eq!(
            parts(&lines(1000), 400),
            [(1, 400), (381, 780), (761, 1000)]
        );
        assert_eq!(parts(&lines(0), 400), []);
        let long: Vec<String> = (0..10).map(|_| "x".repeat(30_000)).collect();
        let got = parts(&long, 400);
        assert_eq!(got.first(), Some(&(1, 3)));
        assert_eq!(got.last().map(|p| p.1), Some(10));
    }

    #[test]
    fn long_lines_are_cut() {
        assert_eq!(cut_line("short"), "short");
        assert!(cut_line(&"y".repeat(5_000)).ends_with("[line cut]"));
    }
}
