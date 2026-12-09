//! The model's answer, checked against the file and the change list before
//! it becomes an [`Impact`]. A site must cite lines inside the part the
//! model read, name a listed change, and the cited lines must contain words
//! of that change: a site whose lines show nothing of it is dropped, and the
//! certainty the model claims is lowered to what the lines show.

use gitgo_core::{
    ApiUsage, ByteRange, ContractPart, FieldPath, FieldSegment, FieldUse, Impact, LangId, Language,
    MatchConfidence, OperationRef, Point, SemanticChange, Span, Surface, UsageKind,
};
use serde::Deserialize;
use serde_json::Value;

use crate::prompt::{Listed, one_line};

/// Longest site, in lines.
pub const MAX_SITE_LINES: usize = 30;

/// A file's text with its line starts.
#[derive(Debug)]
pub(crate) struct Lines<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> Lines<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(at, _)| at + 1));
        if starts.len() > 1 && starts.last() == Some(&text.len()) {
            starts.pop();
        }
        Self { text, starts }
    }

    pub(crate) fn len(&self) -> usize {
        self.starts.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Line `i` (0-based) without its line break.
    pub(crate) fn line(&self, i: usize) -> &'a str {
        let start = self.starts[i];
        let end = self
            .starts
            .get(i + 1)
            .map_or(self.text.len(), |next| next - 1);
        let line = &self.text[start..end.max(start)];
        line.strip_suffix('\r').unwrap_or(line)
    }

    /// Lines `first..=last` (0-based) without their line breaks.
    pub(crate) fn slice(&self, first: usize, last: usize) -> Vec<&'a str> {
        (first..=last).map(|i| self.line(i)).collect()
    }

    /// The span from the first non-blank character of line `first` to the
    /// last non-blank character of line `last` (0-based). `None` when the
    /// lines are blank.
    fn span(&self, file: &str, first: usize, last: usize) -> Option<Span> {
        let blank = |i: &usize| self.line(*i).trim().is_empty();
        let first = (first..=last).find(|i| !blank(i))?;
        let last = (first..=last).rev().find(|i| !blank(i))?;
        let head = self.line(first);
        let tail = self.line(last);
        let start_col = head.len() - head.trim_start().len();
        let end_col = tail.trim_end().len();
        let start = self.starts[first] + start_col;
        let end = self.starts[last] + end_col;
        Some(Span {
            file: file.to_owned(),
            bytes: ByteRange { start, end },
            start: Point {
                line: u32::try_from(first).ok()?,
                column: u32::try_from(start_col).ok()?,
            },
            end: Point {
                line: u32::try_from(last).ok()?,
                column: u32::try_from(end_col).ok()?,
            },
        })
    }
}

#[derive(Debug, Deserialize)]
struct Answer {
    #[serde(default)]
    language: String,
    // Required: an answer without it (a model that returns a verdict of its
    // own) must not read as "no sites", or the file would pass unchecked.
    sites: Vec<Site>,
}

#[derive(Debug, Deserialize)]
struct Site {
    change: String,
    start_line: i64,
    end_line: i64,
    #[serde(default)]
    code: String,
    #[serde(default)]
    certainty: String,
    #[serde(default)]
    reason: String,
}

/// A checked site.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Found {
    pub(crate) impact: Impact,
    /// The model's one-sentence reason, on one line.
    pub(crate) reason: String,
    /// Index into the change list.
    pub(crate) change: usize,
}

/// What one answer gave.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Checked {
    pub(crate) found: Vec<Found>,
    /// The language the model named, for a file whose language no table names.
    pub(crate) language: Option<Language>,
    /// Sites dropped: unknown change, lines outside the part, or no word of
    /// the change in the cited lines.
    pub(crate) dropped: usize,
}

/// The file and part one answer is about.
#[derive(Debug)]
pub(crate) struct Part<'a> {
    pub(crate) path: &'a str,
    pub(crate) lines: &'a Lines<'a>,
    /// 1-based, inclusive.
    pub(crate) first: usize,
    pub(crate) last: usize,
    pub(crate) language: Language,
    pub(crate) guessed: bool,
    pub(crate) vendor: &'a str,
}

/// Checks `answer` (the JSON object) for `part` against `changes`.
pub(crate) fn check(answer: Value, part: &Part<'_>, changes: &[Listed]) -> Result<Checked, String> {
    let answer: Answer = serde_json::from_value(answer)
        .map_err(|e| format!("the answer does not have the asked shape: {e}"))?;
    let mut checked = Checked::default();
    let mut language = part.language;
    if part.guessed {
        let named = answer.language.trim();
        // A name the model gives is a label only: a file the syntax-tree
        // scanner does not parse stays `Other`, whatever the model calls it,
        // so no fix writer treats it as TypeScript or Python.
        if let Some(id) = (!named.is_empty()).then(|| LangId::guess(named)) {
            language = Language::Other(id);
            checked.language = Some(language);
        }
    }
    for site in answer.sites {
        match check_site(&site, part, changes, language) {
            Some(found) => checked.found.push(found),
            None => checked.dropped += 1,
        }
    }
    Ok(checked)
}

fn check_site(
    site: &Site,
    part: &Part<'_>,
    changes: &[Listed],
    language: Language,
) -> Option<Found> {
    let index = changes
        .iter()
        .position(|l| l.id.eq_ignore_ascii_case(site.change.trim()))?;
    let change = &changes[index].change;
    let first = usize::try_from(site.start_line).ok()?;
    let mut last = usize::try_from(site.end_line).ok()?.max(first);
    if first < part.first || first > part.last {
        return None;
    }
    last = last.min(part.last).min(first + MAX_SITE_LINES - 1);
    let (first0, last0) = (first - 1, last - 1);
    if last0 >= part.lines.len() {
        return None;
    }
    let cited = normal(&part.lines.slice(first0, last0).join("\n"));
    let words = Words::of(change, part.vendor);
    let has_field = words.field.iter().any(|w| cited.contains(w.as_str()));
    let has_operation = words.operation.iter().any(|w| cited.contains(w.as_str()));
    let has_any =
        has_field || has_operation || words.weak.iter().any(|w| cited.contains(w.as_str()));
    let distinctive_field = words
        .field
        .iter()
        .any(|w| w.len() >= 8 && cited.contains(w.as_str()));
    let confidence = match site.certainty.trim().to_ascii_lowercase().as_str() {
        "exact" if has_field && (has_operation || distinctive_field) => MatchConfidence::Exact,
        "exact" | "operation" if has_operation => MatchConfidence::Operation,
        _ if has_any => MatchConfidence::Heuristic,
        _ => return None,
    };
    let span = part.lines.span(part.path, first0, last0)?;
    let field = (confidence == MatchConfidence::Exact)
        .then(|| field_use(change, part, first0, last0, &words, &span))
        .flatten();
    let code = one_line(&site.code, 120);
    let sdk_path = if code.is_empty() {
        one_line(part.lines.line(span.start.line as usize), 120)
    } else {
        code
    };
    let (kind, operation) = match &change.location.surface {
        Surface::Operation { method, path, .. } => (
            UsageKind::Call,
            Some(OperationRef {
                method: *method,
                path: path.clone(),
            }),
        ),
        Surface::Webhook { .. } => (UsageKind::WebhookHandler, None),
    };
    Some(Found {
        impact: Impact {
            change: change.clone(),
            usage: ApiUsage {
                vendor: part.vendor.to_owned(),
                kind,
                language,
                span,
                sdk_path,
                operation,
                method: None,
                arguments: Vec::new(),
                response_fields: Vec::new(),
            },
            field,
            confidence,
        },
        reason: one_line(&site.reason, 300),
        change: index,
    })
}

/// The changed field's use: the field path, and the first cited line that
/// names it.
fn field_use(
    change: &SemanticChange,
    part: &Part<'_>,
    first0: usize,
    last0: usize,
    words: &Words,
    whole: &Span,
) -> Option<FieldUse> {
    let path = if change.location.field_path.is_root() {
        match &change.location.part {
            ContractPart::Parameter { name, .. } => {
                FieldPath::root().child(FieldSegment::Property(name.clone()))
            }
            _ => return None,
        }
    } else {
        change.location.field_path.clone()
    };
    let line = (first0..=last0)
        .find(|i| {
            let text = normal(part.lines.line(*i));
            words.field.iter().any(|w| text.contains(w.as_str()))
        })
        .unwrap_or(whole.start.line as usize);
    let span = part
        .lines
        .span(part.path, line, line)
        .unwrap_or_else(|| whole.clone());
    Some(FieldUse { path, span })
}

/// Words of one change, normalised ([`normal`]).
#[derive(Debug, Default)]
struct Words {
    /// The changed field's name (or parameter's).
    field: Vec<String>,
    /// Resource and action words of the operation's path, its operation id,
    /// the webhook's event name and its parts.
    operation: Vec<String>,
    /// The vendor and the owning object: enough for a heuristic site.
    weak: Vec<String>,
}

const GENERIC: &[&str] = &[
    "api",
    "admin",
    "rest",
    "json",
    "graphql",
    "graphqljson",
    "v1",
    "v2",
    "v3",
    "v4",
    "id",
    "ids",
    "data",
    "object",
    "objects",
    "items",
    "list",
];

impl Words {
    fn of(change: &SemanticChange, vendor: &str) -> Self {
        let mut words = Self::default();
        let location = &change.location;
        if let Some(leaf) = location.field_path.leaf_property() {
            push(&mut words.field, leaf, 2);
        }
        if let ContractPart::Parameter { name, .. } = &location.part {
            push(&mut words.field, name, 2);
        }
        match &location.surface {
            Surface::Operation {
                path, operation_id, ..
            } => {
                for segment in path.split(['/', '.']) {
                    if segment.starts_with('{') || is_version(segment) {
                        continue;
                    }
                    push(&mut words.operation, segment, 3);
                    if let Some(single) = singular(segment) {
                        push(&mut words.operation, &single, 3);
                    }
                }
                if let Some(id) = operation_id {
                    push(&mut words.operation, id, 4);
                }
            }
            Surface::Webhook {
                name, operation_id, ..
            } => {
                push(&mut words.operation, name, 4);
                for piece in name.split(['.', '_', '/', ':']) {
                    push(&mut words.operation, piece, 4);
                }
                if let Some(id) = operation_id {
                    push(&mut words.operation, id, 4);
                }
            }
        }
        push(&mut words.weak, vendor, 3);
        if let Some(schema) = &location.schema {
            push(&mut words.weak, schema, 3);
        }
        words
    }
}

fn push(list: &mut Vec<String>, word: &str, min: usize) {
    let word = normal(word);
    if word.len() >= min && !GENERIC.contains(&word.as_str()) && !list.contains(&word) {
        list.push(word);
    }
}

fn is_version(segment: &str) -> bool {
    let s = segment.trim_start_matches(['v', 'V']);
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '.')
}

/// `invoices` → `invoice`, `entries` → `entry`.
fn singular(word: &str) -> Option<String> {
    let lower = word.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix("ies") {
        return (stem.len() >= 3).then(|| format!("{stem}y"));
    }
    lower
        .strip_suffix('s')
        .filter(|stem| stem.len() >= 4 && !stem.ends_with('s'))
        .map(str::to_owned)
}

/// Lower case without `_`, `-` and spaces, so `aggregate_usage`,
/// `aggregateUsage` and `AggregateUsage` compare equal.
fn normal(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use gitgo_core::{ApiLocation, ChangeKind, Direction, HttpMethod, Severity};
    use serde_json::json;

    use super::*;

    fn removed_field() -> SemanticChange {
        SemanticChange {
            severity: Severity::Breaking,
            direction: Some(Direction::Outbound),
            kind: ChangeKind::PropertyRemoved,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Post,
                    path: "/v1/prices".to_owned(),
                    operation_id: Some("PostPrices".to_owned()),
                },
                part: ContractPart::RequestBody { media_type: None },
                field_path: FieldPath::root()
                    .child(FieldSegment::Property("recurring".into()))
                    .child(FieldSegment::Property("aggregate_usage".into())),
                schema: Some("price".to_owned()),
            },
            message: "removed".to_owned(),
        }
    }

    fn removed_operation() -> SemanticChange {
        SemanticChange {
            severity: Severity::Breaking,
            direction: None,
            kind: ChangeKind::OperationRemoved,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Get,
                    path: "/v1/invoices/upcoming".to_owned(),
                    operation_id: Some("GetInvoicesUpcoming".to_owned()),
                },
                part: ContractPart::Operation,
                field_path: FieldPath::root(),
                schema: None,
            },
            message: "removed".to_owned(),
        }
    }

    const GO: &str = "package billing\n\
\n\
func preview(c *client.API) {\n\
\tinv, _ := c.Invoices.Upcoming(&stripe.InvoiceUpcomingParams{})\n\
\t_ = inv\n\
\tp, _ := price.New(&stripe.PriceParams{\n\
\t\tRecurring: &stripe.PriceRecurringParams{\n\
\t\t\tAggregateUsage: stripe.String(\"sum\"),\n\
\t\t},\n\
\t})\n\
\tlog.Println(\"stripe ok\")\n\
}\n";

    fn part<'a>(lines: &'a Lines<'a>, guessed: bool) -> Part<'a> {
        Part {
            path: "billing/preview.go",
            lines,
            first: 1,
            last: lines.len(),
            language: Language::from_name("go").unwrap(),
            guessed,
            vendor: "stripe",
        }
    }

    fn listed() -> Vec<Listed> {
        vec![
            Listed {
                id: "C1".into(),
                change: removed_operation(),
            },
            Listed {
                id: "C2".into(),
                change: removed_field(),
            },
        ]
    }

    #[test]
    fn sites_become_impacts_with_checked_certainty() {
        let lines = Lines::new(GO);
        let answer = json!({
            "language": "Go",
            "sites": [
                {"change": "C1", "start_line": 4, "end_line": 4, "code": "c.Invoices.Upcoming(...)", "field": "", "certainty": "operation", "reason": "GET /v1/invoices/upcoming is gone."},
                {"change": "C2", "start_line": 6, "end_line": 10, "code": "price.New(...)", "field": "AggregateUsage", "certainty": "exact", "reason": "aggregate_usage was removed."},
                // Claims exact, but the lines name no field: lowered.
                {"change": "C1", "start_line": 4, "end_line": 4, "code": "x", "field": "", "certainty": "exact", "reason": "r"},
                // Lines that show nothing of the change: dropped.
                {"change": "C2", "start_line": 1, "end_line": 2, "code": "", "field": "", "certainty": "exact", "reason": "r"},
                // An unknown change and lines outside the file: dropped.
                {"change": "C9", "start_line": 4, "end_line": 4, "code": "", "field": "", "certainty": "exact", "reason": "r"},
                {"change": "C1", "start_line": 99, "end_line": 99, "code": "", "field": "", "certainty": "exact", "reason": "r"},
                // Only the vendor's name: heuristic.
                {"change": "C1", "start_line": 11, "end_line": 11, "code": "", "field": "", "certainty": "possible", "reason": "r"}
            ]
        });
        let checked = check(answer, &part(&lines, false), &listed()).unwrap();
        assert_eq!(checked.dropped, 3);
        assert_eq!(checked.language, None);
        let got: Vec<(MatchConfidence, u32, u32)> = checked
            .found
            .iter()
            .map(|f| {
                (
                    f.impact.confidence,
                    f.impact.usage.span.start.line,
                    f.impact.usage.span.end.line,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (MatchConfidence::Operation, 3, 3),
                (MatchConfidence::Exact, 5, 9),
                (MatchConfidence::Operation, 3, 3),
                (MatchConfidence::Heuristic, 10, 10),
            ]
        );
        let exact = &checked.found[1].impact;
        assert_eq!(exact.field.as_ref().unwrap().span.start.line, 7);
        assert_eq!(exact.usage.language.as_str(), "go");
        assert_eq!(exact.usage.sdk_path, "price.New(...)");
        let op = &checked.found[0].impact;
        assert_eq!(
            op.usage.span.bytes.slice(GO),
            Some("inv, _ := c.Invoices.Upcoming(&stripe.InvoiceUpcomingParams{})")
        );
        assert_eq!(
            op.usage.operation.as_ref().unwrap().path,
            "/v1/invoices/upcoming"
        );
        assert!(op.auto_patchable());
        assert!(!checked.found[3].impact.auto_patchable());
    }

    #[test]
    fn an_unknown_file_takes_the_language_the_model_names() {
        let lines = Lines::new(GO);
        let answer = json!({"language": "Golang", "sites": [
            {"change": "C1", "start_line": 4, "end_line": 4, "code": "", "field": "", "certainty": "operation", "reason": ""}
        ]});
        let checked = check(answer, &part(&lines, true), &listed()).unwrap();
        assert_eq!(checked.language.map(Language::as_str), Some("go"));
        assert_eq!(checked.found[0].impact.usage.language.as_str(), "go");
        assert!(check(json!({"sites": "no"}), &part(&lines, true), &listed()).is_err());
    }

    #[test]
    fn an_answer_without_sites_is_refused_not_read_as_clean() {
        let lines = Lines::new(GO);
        for answer in [
            json!({}),
            json!({"language": "go"}),
            json!({"verdict": "clean", "findings": []}),
        ] {
            let problem = check(answer, &part(&lines, false), &listed()).unwrap_err();
            assert!(problem.contains("sites"), "{problem}");
        }
        let empty = check(json!({"sites": []}), &part(&lines, false), &listed()).unwrap();
        assert!(empty.found.is_empty(), "{:?}", empty.found);
        assert_eq!(empty.dropped, 0);
    }

    #[test]
    fn line_table_handles_crlf_and_trailing_text() {
        let lines = Lines::new("a\r\nb\n\n  c  ");
        assert_eq!(lines.len(), 4);
        assert_eq!(lines.line(0), "a");
        assert_eq!(lines.line(2), "");
        assert_eq!(lines.line(3), "  c  ");
        let span = lines.span("f", 2, 3).unwrap();
        assert_eq!(span.start, Point { line: 3, column: 2 });
        assert_eq!(span.bytes.slice("a\r\nb\n\n  c  "), Some("c"));
        assert!(lines.span("f", 2, 2).is_none());
        assert_eq!(Lines::new("x\n").len(), 1);
    }

    #[test]
    fn words_cover_sdk_spellings() {
        let words = Words::of(&removed_operation(), "stripe");
        assert!(words.operation.contains(&"invoice".to_owned()));
        assert!(words.operation.contains(&"upcoming".to_owned()));
        assert!(!words.operation.iter().any(|w| w == "v1"));
        let words = Words::of(&removed_field(), "stripe");
        assert_eq!(words.field, ["aggregateusage"]);
        assert_eq!(normal("AggregateUsage"), normal("aggregate_usage"));
    }
}
