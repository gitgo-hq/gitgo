//! Deterministic rewrite rules and byte edits.

use gitgo_core::{ByteRange, Impact, Language, OperationRef};
use serde::{Deserialize, Serialize};
use tree_sitter::{Query, QueryCursor, StreamingIterator};

use crate::index::same_operation;
use crate::lang::{ParseError, grammar, parse, same_grammar, syntax_errors};

/// Replace `range` of the original text with `replacement`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Edit {
    pub range: ByteRange,
    pub replacement: String,
}

/// Why a set of edits cannot be applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("edit {range} is outside the {len}-byte source")]
    OutOfBounds { range: ByteRange, len: usize },
    #[error("edit {range} does not start and end on character boundaries")]
    NotCharBoundary { range: ByteRange },
    #[error("edits {first} and {second} overlap")]
    Overlap { first: ByteRange, second: ByteRange },
}

/// Apply `edits` to `source`. Edits may come in any order; they are applied
/// by position. Overlapping edits, and two insertions at the same offset, are
/// rejected because their result would depend on order.
pub fn apply_edits(source: &str, edits: &[Edit]) -> Result<String, EditError> {
    let mut sorted: Vec<&Edit> = edits.iter().collect();
    sorted.sort_by_key(|e| (e.range.start, e.range.end));
    let mut previous: Option<&Edit> = None;
    for edit in &sorted {
        let range = edit.range;
        if range.end < range.start || range.end > source.len() {
            return Err(EditError::OutOfBounds {
                range,
                len: source.len(),
            });
        }
        if !source.is_char_boundary(range.start) || !source.is_char_boundary(range.end) {
            return Err(EditError::NotCharBoundary { range });
        }
        if let Some(prev) = previous {
            let same_insertion = prev.range.is_empty() && prev.range == range;
            if prev.range.end > range.start || same_insertion {
                return Err(EditError::Overlap {
                    first: prev.range,
                    second: range,
                });
            }
        }
        previous = Some(edit);
    }
    let mut out = String::with_capacity(
        source.len() + sorted.iter().map(|e| e.replacement.len()).sum::<usize>(),
    );
    let mut at = 0;
    for edit in sorted {
        out.push_str(&source[at..edit.range.start]);
        out.push_str(&edit.replacement);
        at = edit.range.end;
    }
    out.push_str(&source[at..]);
    Ok(out)
}

/// Why a codemod could not produce edits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodemodError {
    #[error("invalid tree-sitter query at row {row}: {message}")]
    Query { row: usize, message: String },
    #[error("the query has no captures to replace")]
    NoCaptures,
    #[error("the replacement refers to `@{0}`, which the query does not capture")]
    UnknownCapture(String),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Edit(#[from] EditError),
    #[error("the rewritten source has {} syntax error(s)", ranges.len())]
    SyntaxErrors { ranges: Vec<ByteRange> },
}

/// A stored, deterministic rewrite rule.
///
/// `query` is a tree-sitter query for `language`. Each match replaces the
/// node captured as `@target` (or, without a `target` capture, the match's
/// first capture) with `replacement`, in which `@name` stands for the source
/// text of capture `name` and `@@` for a literal `@`. Text predicates such as
/// `#eq?` and `#match?` are honoured.
///
/// A rule never edits a file on its own: [`Codemod::apply`] takes the
/// impacts found in the file and edits only inside the spans of those that
/// are auto-patchable ([`Impact::auto_patchable`]) and belong to this rule's
/// vendor, grammar and operation. Heuristic impacts never qualify.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Codemod {
    pub id: String,
    pub language: Language,
    pub vendor: String,
    /// The operation the rule migrates, when it is tied to one.
    pub operation: Option<OperationRef>,
    pub query: String,
    pub replacement: String,
}

enum Piece {
    Text(String),
    Capture(u32),
}

fn template(replacement: &str, names: &[&str]) -> Result<Vec<Piece>, CodemodError> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = replacement.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c != '@' {
            text.push(c);
            continue;
        }
        match chars.peek() {
            Some(&(_, '@')) => {
                chars.next();
                text.push('@');
            }
            Some(&(start, next)) if next == '_' || next.is_ascii_alphabetic() => {
                let mut end = start;
                while let Some(&(i, ch)) = chars.peek() {
                    if ch == '_' || ch.is_ascii_alphanumeric() {
                        end = i + ch.len_utf8();
                        chars.next();
                    } else {
                        break;
                    }
                }
                let name = &replacement[start..end];
                let index = names
                    .iter()
                    .position(|n| *n == name)
                    .ok_or_else(|| CodemodError::UnknownCapture(name.to_owned()))?;
                if !text.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut text)));
                }
                pieces.push(Piece::Capture(
                    u32::try_from(index).map_err(|_| CodemodError::NoCaptures)?,
                ));
            }
            _ => text.push('@'),
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Text(text));
    }
    Ok(pieces)
}

impl Codemod {
    /// True when this rule may edit code for `impact`: the impact is
    /// auto-patchable, and its usage has this rule's vendor, a language this
    /// rule's grammar parses, and (when the rule names one) the same
    /// operation.
    pub fn covers(&self, impact: &Impact) -> bool {
        let usage = &impact.usage;
        impact.auto_patchable()
            && usage.vendor == self.vendor
            && same_grammar(usage.language, self.language)
            && match &self.operation {
                Some(rule) => usage
                    .operation
                    .as_ref()
                    .is_some_and(|op| same_operation(rule, op)),
                None => true,
            }
    }

    /// The edits this rule makes to `source`, the text of repository file
    /// `file`, sorted by position.
    ///
    /// Only matches whose replaced node lies entirely inside the focus span
    /// ([`Impact::focus`]) of an impact in `file` that this rule
    /// [covers](Self::covers) are edited; every other match is left alone.
    /// Without such impacts the result is empty.
    ///
    /// Fails when the query or template is invalid, when two kept matches
    /// would edit overlapping text, or when the rewritten source no longer
    /// parses cleanly.
    pub fn apply(
        &self,
        file: &str,
        source: &str,
        impacts: &[Impact],
    ) -> Result<Vec<Edit>, CodemodError> {
        let (edits, _) = self.apply_inner(file, source, impacts)?;
        Ok(edits)
    }

    fn apply_inner(
        &self,
        file: &str,
        source: &str,
        impacts: &[Impact],
    ) -> Result<(Vec<Edit>, String), CodemodError> {
        let ts_language = grammar(self.language).ok_or(ParseError::Grammar(self.language))?;
        let query = Query::new(&ts_language, &self.query).map_err(|e| CodemodError::Query {
            row: e.row,
            message: e.message,
        })?;
        let names = query.capture_names();
        if names.is_empty() {
            return Err(CodemodError::NoCaptures);
        }
        let pieces = template(&self.replacement, names)?;
        let allowed: Vec<ByteRange> = impacts
            .iter()
            .filter(|impact| impact.focus().file == file && self.covers(impact))
            .map(|impact| impact.focus().bytes)
            .collect();
        if allowed.is_empty() {
            return Ok((Vec::new(), source.to_owned()));
        }
        let target = query.capture_index_for_name("target");
        let tree = parse(self.language, source)?;
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&query, tree.root_node(), source.as_bytes());
        let mut edits = Vec::new();
        while let Some(m) = matches.next() {
            let captures = m.captures();
            let node = match target {
                Some(index) => captures.iter().find(|c| c.index == index),
                None => captures.first(),
            };
            let Some(node) = node.map(|c| c.node) else {
                continue;
            };
            let range = ByteRange {
                start: node.start_byte(),
                end: node.end_byte(),
            };
            if !allowed.iter().any(|span| span.contains(range)) {
                continue;
            }
            let mut replacement = String::new();
            for piece in &pieces {
                match piece {
                    Piece::Text(text) => replacement.push_str(text),
                    Piece::Capture(index) => {
                        if let Some(capture) = captures.iter().find(|c| c.index == *index) {
                            replacement
                                .push_str(source.get(capture.node.byte_range()).unwrap_or(""));
                        }
                    }
                }
            }
            edits.push(Edit { range, replacement });
        }
        edits.sort();
        edits.dedup();
        let rewritten = apply_edits(source, &edits)?;
        let ranges = syntax_errors(self.language, &rewritten);
        if !ranges.is_empty() {
            return Err(CodemodError::SyntaxErrors { ranges });
        }
        Ok((edits, rewritten))
    }

    /// `source` with this rule applied for `impacts` (see [`Self::apply`]).
    pub fn rewrite(
        &self,
        file: &str,
        source: &str,
        impacts: &[Impact],
    ) -> Result<String, CodemodError> {
        let (_, rewritten) = self.apply_inner(file, source, impacts)?;
        Ok(rewritten)
    }
}
