//! Pure-Rust YAML 1.2 loader built on `saphyr-parser` (zero `unsafe`, zero C
//! libyaml bindings) with strict nesting-depth and alias-expansion budgets.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};

use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use serde_json::Value as JsonValue;

use crate::document::nesting;
use crate::error::SpecError;

/// Values a YAML document may expand to through aliases, whatever its size.
pub(crate) const MIN_YAML_VALUES: usize = 100_000;
/// Bytes of string that count as one more value when expanding aliases.
pub(crate) const STRING_BYTES_PER_VALUE: usize = 8;
/// Length from which a number literal counts like a string of that length.
pub(crate) const LONG_NUMBER: usize = 64;
/// Longest number a double-quoted `!!int` or `!!float` scalar may spell.
pub(crate) const MAX_ESCAPED_NUMBER: usize = 4096;

/// A parsed YAML value, preserving key order and non-string keys so downstream
/// OpenAPI lowering can report exact JSON-pointer locations on invalid keys or
/// non-finite floats.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    String(String),
    Sequence(Vec<YamlValue>),
    Mapping(Vec<(YamlValue, YamlValue)>),
}

impl YamlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_mapping(&self) -> Option<&[(YamlValue, YamlValue)]> {
        match self {
            Self::Mapping(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        let entries = self.as_mapping()?;
        entries
            .iter()
            .rev()
            .find_map(|(k, v)| (k.as_str() == Some(key)).then_some(v))
    }
}

/// Normalizes YAML 1.1 Unicode line breaks (`U+0085`, `U+2028`, `U+2029`) outside
/// quoted strings so both YAML 1.1 and YAML 1.2 documents parse uniformly:
/// inside flow collections (`[...]` / `{...}`) they become spaces (avoiding
/// column-0 indentation errors in YAML 1.2), and in block context, comments,
/// or block scalars they become `\n`.
#[derive(Default)]
struct BreakNormState {
    flow_depth: usize,
    in_single: bool,
    in_double: bool,
    escaped: bool,
    block_min: Option<usize>,
    block_indent: Option<usize>,
}

fn is_unicode_break(ch: char) -> bool {
    matches!(ch, '\u{0085}' | '\u{2028}' | '\u{2029}')
}

fn parse_block_header_digit(rest: &str) -> Option<usize> {
    for b in rest.bytes().take(2) {
        if matches!(b, b' ' | b'\t' | b'#') {
            break;
        }
        if matches!(b, b'1'..=b'9') {
            return Some(usize::from(b - b'0'));
        }
        if !matches!(b, b'+' | b'-') {
            break;
        }
    }
    None
}

fn scan_normal_line(line: &str, st: &mut BreakNormState, out: &mut String) -> bool {
    let line_indent = line.bytes().take_while(|&b| b == b' ').count();
    let mut chars = line.char_indices().peekable();
    let mut prev_allows_quote = true;
    let mut prev_was_space = true;
    let mut in_comment = false;
    while let Some((idx, ch)) = chars.next() {
        if st.in_double {
            out.push(ch);
            if st.escaped {
                st.escaped = false;
            } else if ch == '\\' {
                st.escaped = true;
            } else if ch == '"' {
                st.in_double = false;
                prev_allows_quote = false;
                prev_was_space = false;
            }
            continue;
        }
        if st.in_single {
            out.push(ch);
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    if let Some((_, escaped_q)) = chars.next() {
                        out.push(escaped_q);
                    }
                } else {
                    st.in_single = false;
                    prev_allows_quote = false;
                    prev_was_space = false;
                }
            }
            continue;
        }
        if in_comment {
            out.push(ch);
            continue;
        }
        if ch == '#' && prev_was_space {
            in_comment = true;
            out.push(ch);
            continue;
        }
        if st.flow_depth == 0 && prev_allows_quote && matches!(ch, '|' | '>') {
            let after = &line[idx + ch.len_utf8()..];
            let digit = parse_block_header_digit(after);
            let min = line_indent.saturating_add(digit.unwrap_or(1));
            st.block_min = Some(min);
            st.block_indent = digit.map(|d| line_indent.saturating_add(d));
            out.push_str(&line[idx..]);
            break;
        }
        match ch {
            '"' if prev_allows_quote => {
                st.in_double = true;
                out.push(ch);
            }
            '\'' if prev_allows_quote => {
                st.in_single = true;
                out.push(ch);
            }
            '[' | '{' => {
                st.flow_depth += 1;
                out.push(ch);
            }
            ']' | '}' => {
                st.flow_depth = st.flow_depth.saturating_sub(1);
                out.push(ch);
            }
            _ => out.push(ch),
        }
        prev_was_space = matches!(ch, ' ' | '\t');
        prev_allows_quote = matches!(ch, ' ' | '\t' | ':' | '[' | '{' | ',' | '-' | '?');
    }
    in_comment
}

fn normalize_unicode_breaks(text: &str) -> Cow<'_, str> {
    if !text.contains(['\u{0085}', '\u{2028}', '\u{2029}']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut st = BreakNormState::default();
    let mut rest = text;
    while !rest.is_empty() {
        let mut line_end = rest.len();
        let mut brk: Option<char> = None;
        let mut brk_len = 0usize;
        for (idx, ch) in rest.char_indices() {
            if ch == '\n' || ch == '\r' || is_unicode_break(ch) {
                line_end = idx;
                brk = Some(ch);
                brk_len = if ch == '\r' && rest.as_bytes().get(idx + 1) == Some(&b'\n') {
                    2
                } else {
                    ch.len_utf8()
                };
                break;
            }
        }
        let line = &rest[..line_end];
        let raw_brk = &rest[line_end..line_end + brk_len];
        rest = &rest[line_end + brk_len..];

        let mut handled_block = false;
        if let Some(min) = st.block_min {
            let spaces = line.bytes().take_while(|&b| b == b' ').count();
            let blank = line.bytes().all(|b| b == b' ' || b == b'\t');
            if blank || spaces >= st.block_indent.unwrap_or(min) {
                if !blank && st.block_indent.is_none() {
                    st.block_indent = Some(spaces);
                }
                out.push_str(line);
                handled_block = true;
            } else {
                st.block_min = None;
                st.block_indent = None;
            }
        }
        let in_comment = if handled_block {
            false
        } else {
            scan_normal_line(line, &mut st, &mut out)
        };
        if let Some(ch) = brk {
            if is_unicode_break(ch) {
                if st.in_double && st.escaped {
                    st.escaped = false;
                    out.push('\n');
                } else if st.in_double || st.in_single {
                    out.push(ch);
                } else if handled_block || in_comment || st.flow_depth == 0 {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            } else {
                if st.in_double && st.escaped {
                    st.escaped = false;
                }
                out.push_str(raw_brk);
            }
        }
    }
    Cow::Owned(out)
}

enum Frame {
    Seq {
        anchor: usize,
        items: Vec<YamlValue>,
        cost: usize,
        max_child_depth: usize,
    },
    Map {
        anchor: usize,
        entries: Vec<(YamlValue, YamlValue, bool)>,
        pending_key: Option<(YamlValue, usize, usize, bool)>,
        cost: usize,
        max_child_depth: usize,
    },
}

struct YamlLoader {
    limit: usize,
    budget: usize,
    total_charge: usize,
    anchors: HashMap<usize, (YamlValue, usize, usize)>,
    stack: Vec<Frame>,
    root: Option<YamlValue>,
    doc_finished: bool,
}

impl YamlLoader {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            budget: limit,
            total_charge: 0,
            anchors: HashMap::new(),
            stack: Vec::new(),
            root: None,
            doc_finished: false,
        }
    }

    fn charge(&mut self, cost: usize) -> Result<(), SpecError> {
        self.total_charge = self.total_charge.saturating_add(cost);
        if cost > self.budget {
            return Err(SpecError::Parse {
                format: "YAML",
                reason: format!(
                    "aliases expand this document to more than {} values (a string, or a number of at least {LONG_NUMBER} bytes, counts one more value per {STRING_BYTES_PER_VALUE} bytes; the limit is one value per byte of the document, at least {MIN_YAML_VALUES})",
                    self.limit
                ),
            });
        }
        self.budget -= cost;
        Ok(())
    }

    fn depth_err(line: Option<usize>) -> SpecError {
        let reason = match line {
            Some(l) => format!(
                "nesting deeper than {} levels at line {l}",
                nesting::MAX_DEPTH
            ),
            None => format!("nesting deeper than {} levels", nesting::MAX_DEPTH),
        };
        SpecError::Parse {
            format: "YAML",
            reason,
        }
    }

    fn push_value(&mut self, val: YamlValue, cost: usize, depth: usize, is_plain_merge: bool) {
        match self.stack.last_mut() {
            None => {
                self.root = Some(val);
            }
            Some(Frame::Seq {
                items,
                cost: frame_cost,
                max_child_depth,
                ..
            }) => {
                items.push(val);
                *frame_cost = frame_cost.saturating_add(cost);
                *max_child_depth = (*max_child_depth).max(depth);
            }
            Some(Frame::Map {
                entries,
                pending_key,
                cost: frame_cost,
                max_child_depth,
                ..
            }) => {
                if let Some((k, k_cost, k_depth, k_merge)) = pending_key.take() {
                    entries.push((k, val, k_merge));
                    *frame_cost = frame_cost.saturating_add(k_cost).saturating_add(cost);
                    *max_child_depth = (*max_child_depth).max(k_depth).max(depth);
                } else {
                    *pending_key = Some((val, cost, depth, is_plain_merge));
                }
            }
        }
    }

    fn finish_sequence(&mut self) -> Result<(), SpecError> {
        let Some(Frame::Seq {
            anchor,
            items,
            cost,
            max_child_depth,
        }) = self.stack.pop()
        else {
            return Err(SpecError::Parse {
                format: "YAML",
                reason: "unexpected sequence end".into(),
            });
        };
        let depth = max_child_depth.saturating_add(1);
        let val = YamlValue::Sequence(items);
        if anchor != 0 {
            self.anchors.insert(anchor, (val.clone(), cost, depth));
        }
        self.push_value(val, cost, depth, false);
        Ok(())
    }

    fn finish_mapping(&mut self) -> Result<(), SpecError> {
        let Some(Frame::Map {
            anchor,
            mut entries,
            pending_key,
            mut cost,
            mut max_child_depth,
        }) = self.stack.pop()
        else {
            return Err(SpecError::Parse {
                format: "YAML",
                reason: "unexpected mapping end".into(),
            });
        };
        if let Some((k, k_cost, k_depth, is_merge)) = pending_key {
            entries.push((k, YamlValue::Null, is_merge));
            cost = cost.saturating_add(k_cost);
            max_child_depth = max_child_depth.max(k_depth);
        }
        let resolved = resolve_mapping_merges(entries);
        let depth = max_child_depth.saturating_add(1);
        let val = YamlValue::Mapping(resolved);
        if anchor != 0 {
            self.anchors.insert(anchor, (val.clone(), cost, depth));
        }
        self.push_value(val, cost, depth, false);
        Ok(())
    }

    fn handle_event(&mut self, event: Event<'_>, line: usize) -> Result<bool, SpecError> {
        match event {
            Event::Nothing | Event::StreamStart => {}
            Event::StreamEnd => return Ok(true),
            Event::DocumentStart(_) => {
                if self.doc_finished {
                    return Ok(true);
                }
            }
            Event::DocumentEnd => {
                self.doc_finished = true;
            }
            Event::SequenceStart(anchor, _tag) => {
                if self.stack.len() >= nesting::MAX_DEPTH {
                    return Err(Self::depth_err(Some(line)));
                }
                self.charge(1)?;
                self.stack.push(Frame::Seq {
                    anchor,
                    items: Vec::new(),
                    cost: 1,
                    max_child_depth: 0,
                });
            }
            Event::MappingStart(anchor, _tag) => {
                if self.stack.len() >= nesting::MAX_DEPTH {
                    return Err(Self::depth_err(Some(line)));
                }
                self.charge(1)?;
                self.stack.push(Frame::Map {
                    anchor,
                    entries: Vec::new(),
                    pending_key: None,
                    cost: 1,
                    max_child_depth: 0,
                });
            }
            Event::SequenceEnd => self.finish_sequence()?,
            Event::MappingEnd => self.finish_mapping()?,
            Event::Scalar(raw, style, anchor, tag) => {
                let is_plain_merge = style == ScalarStyle::Plain
                    && raw == "<<"
                    && tag
                        .as_deref()
                        .is_none_or(|t| t.is_yaml_core_schema() && t.suffix == "merge");
                let (val, cost) = parse_scalar(&raw, style, tag.as_deref())?;
                self.charge(cost)?;
                if anchor != 0 {
                    self.anchors.insert(anchor, (val.clone(), cost, 0));
                }
                self.push_value(val, cost, 0, is_plain_merge);
            }
            Event::Alias(id) => {
                let Some((cost, alias_depth)) = self
                    .anchors
                    .get(&id)
                    .map(|(_, cost, depth)| (*cost, *depth))
                else {
                    return Err(SpecError::Parse {
                        format: "YAML",
                        reason: format!("unknown anchor {id}"),
                    });
                };
                if self.stack.len().saturating_add(alias_depth) > nesting::MAX_DEPTH {
                    return Err(Self::depth_err(Some(line)));
                }
                self.charge(cost)?;
                let cloned = self.anchors[&id].0.clone();
                self.push_value(cloned, cost, alias_depth, false);
            }
        }
        Ok(false)
    }
}

#[derive(Copy, Clone)]
struct MergeKey<'a>(&'a YamlValue);

impl MergeKey<'_> {
    fn float_bits(f: f64) -> u64 {
        if f.to_bits() == (-0.0_f64).to_bits() {
            0.0_f64.to_bits()
        } else if f.is_nan() {
            f64::NAN.to_bits()
        } else {
            f.to_bits()
        }
    }
}

impl PartialEq for MergeKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (YamlValue::Null, YamlValue::Null) => true,
            (YamlValue::Bool(a), YamlValue::Bool(b)) => a == b,
            (YamlValue::Int(a), YamlValue::Int(b)) => a == b,
            (YamlValue::UInt(a), YamlValue::UInt(b)) => a == b,
            (YamlValue::Float(a), YamlValue::Float(b)) => {
                Self::float_bits(*a) == Self::float_bits(*b)
            }
            (YamlValue::String(a), YamlValue::String(b)) => a == b,
            (YamlValue::Sequence(a), YamlValue::Sequence(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| MergeKey(x) == MergeKey(y))
            }
            (YamlValue::Mapping(a), YamlValue::Mapping(b)) => {
                a.len() == b.len()
                    && a.iter().zip(b.iter()).all(|((ak, av), (bk, bv))| {
                        MergeKey(ak) == MergeKey(bk) && MergeKey(av) == MergeKey(bv)
                    })
            }
            _ => false,
        }
    }
}

impl Eq for MergeKey<'_> {}

impl Hash for MergeKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self.0).hash(state);
        match self.0 {
            YamlValue::Null => {}
            YamlValue::Bool(b) => b.hash(state),
            YamlValue::Int(i) => i.hash(state),
            YamlValue::UInt(u) => u.hash(state),
            YamlValue::Float(f) => Self::float_bits(*f).hash(state),
            YamlValue::String(s) => s.hash(state),
            YamlValue::Sequence(items) => {
                items.len().hash(state);
                for item in items {
                    MergeKey(item).hash(state);
                }
            }
            YamlValue::Mapping(entries) => {
                entries.len().hash(state);
                for (k, v) in entries {
                    MergeKey(k).hash(state);
                    MergeKey(v).hash(state);
                }
            }
        }
    }
}

fn resolve_mapping_merges(
    entries: Vec<(YamlValue, YamlValue, bool)>,
) -> Vec<(YamlValue, YamlValue)> {
    if !entries.iter().any(|(_, _, is_merge)| *is_merge) {
        return entries.into_iter().map(|(k, v, _)| (k, v)).collect();
    }
    let mut explicit: Vec<(YamlValue, YamlValue)> = Vec::with_capacity(entries.len());
    let mut merged: Vec<(YamlValue, YamlValue)> = Vec::new();
    for (k, v, is_merge) in entries {
        if is_merge {
            match v {
                YamlValue::Mapping(m) => merged.extend(m),
                YamlValue::Sequence(seq)
                    if seq.iter().all(|item| matches!(item, YamlValue::Mapping(_))) =>
                {
                    for item in seq {
                        if let YamlValue::Mapping(m) = item {
                            merged.extend(m);
                        }
                    }
                }
                other => explicit.push((k, other)),
            }
        } else {
            explicit.push((k, v));
        }
    }
    let mut keep = vec![false; merged.len()];
    {
        let mut seen: HashSet<MergeKey<'_>> =
            HashSet::with_capacity(explicit.len().saturating_add(merged.len()));
        for (ek, _) in &explicit {
            seen.insert(MergeKey(ek));
        }
        for (idx, (mk, _)) in merged.iter().enumerate() {
            if seen.insert(MergeKey(mk)) {
                keep[idx] = true;
            }
        }
    }
    for ((mk, mv), keep_entry) in merged.into_iter().zip(keep) {
        if keep_entry {
            explicit.push((mk, mv));
        }
    }
    explicit
}

/// Parse YAML text with strict nesting-depth and alias-expansion budgets.
pub fn parse_yaml(text: &str) -> Result<YamlValue, SpecError> {
    parse_yaml_with_charge(text).map(|(v, _)| v)
}

pub(crate) fn parse_yaml_with_charge(text: &str) -> Result<(YamlValue, usize), SpecError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(line) = nesting::too_deep(text) {
        return Err(YamlLoader::depth_err(Some(line)));
    }
    let normalized = normalize_unicode_breaks(text);
    let mut loader = YamlLoader::new(text.len().max(MIN_YAML_VALUES));
    for item in Parser::new_from_str(&normalized) {
        let (event, span) = item.map_err(|err| SpecError::Parse {
            format: "YAML",
            reason: err.to_string(),
        })?;
        if loader.handle_event(event, span.start.line())? {
            break;
        }
    }
    Ok((loader.root.unwrap_or(YamlValue::Null), loader.total_charge))
}

fn scalar_cost(raw_len: usize, is_string: bool) -> usize {
    let extra = if is_string || raw_len >= LONG_NUMBER {
        raw_len / STRING_BYTES_PER_VALUE
    } else {
        0
    };
    1usize.saturating_add(extra)
}

fn parse_scalar(
    raw: &str,
    style: ScalarStyle,
    tag: Option<&Tag>,
) -> Result<(YamlValue, usize), SpecError> {
    let core_tag = tag
        .filter(|t| t.is_yaml_core_schema())
        .map(|t| t.suffix.as_str());

    if matches!(core_tag, Some("int" | "float"))
        && style == ScalarStyle::DoubleQuoted
        && raw.len() > MAX_ESCAPED_NUMBER
    {
        return Err(SpecError::Parse {
            format: "YAML",
            reason: format!(
                "a number written with escapes is {} bytes long once decoded; the limit is {MAX_ESCAPED_NUMBER}",
                raw.len()
            ),
        });
    }

    match core_tag {
        Some("str") => {
            let cost = scalar_cost(raw.len(), true);
            return Ok((YamlValue::String(raw.to_owned()), cost));
        }
        Some("null") => return Ok((YamlValue::Null, 1)),
        Some("bool") => {
            return match raw {
                "true" | "True" | "TRUE" => Ok((YamlValue::Bool(true), 1)),
                "false" | "False" | "FALSE" => Ok((YamlValue::Bool(false), 1)),
                _ => Err(SpecError::Parse {
                    format: "YAML",
                    reason: format!("invalid !!bool scalar {raw}"),
                }),
            };
        }
        Some("int") => {
            let val = parse_yaml_int(raw).ok_or_else(|| SpecError::Parse {
                format: "YAML",
                reason: format!("invalid !!int scalar {raw}"),
            })?;
            return Ok((val, scalar_cost(raw.len(), false)));
        }
        Some("float") => {
            let val = parse_yaml_float(raw).ok_or_else(|| SpecError::Parse {
                format: "YAML",
                reason: format!("invalid !!float scalar {raw}"),
            })?;
            return Ok((YamlValue::Float(val), scalar_cost(raw.len(), false)));
        }
        _ => {}
    }

    if style != ScalarStyle::Plain {
        let cost = scalar_cost(raw.len(), true);
        return Ok((YamlValue::String(raw.to_owned()), cost));
    }

    // YAML 1.2 Core Schema plain scalar resolution.
    match raw {
        "" | "~" | "null" | "Null" | "NULL" => return Ok((YamlValue::Null, 1)),
        "true" | "True" | "TRUE" => return Ok((YamlValue::Bool(true), 1)),
        "false" | "False" | "FALSE" => return Ok((YamlValue::Bool(false), 1)),
        ".inf" | "+.inf" | ".Inf" | "+.Inf" | ".INF" | "+.INF" => {
            return Ok((YamlValue::Float(f64::INFINITY), 1));
        }
        "-.inf" | "-.Inf" | "-.INF" => return Ok((YamlValue::Float(f64::NEG_INFINITY), 1)),
        ".nan" | ".NaN" | ".NAN" => return Ok((YamlValue::Float(f64::NAN), 1)),
        _ => {}
    }

    if let Some(int_val) = parse_yaml_int(raw) {
        return Ok((int_val, scalar_cost(raw.len(), false)));
    }
    if looks_like_yaml_float(raw)
        && let Some(f) = parse_yaml_float(raw)
    {
        return Ok((YamlValue::Float(f), scalar_cost(raw.len(), false)));
    }

    let cost = scalar_cost(raw.len(), true);
    Ok((YamlValue::String(raw.to_owned()), cost))
}

fn parse_yaml_int(raw: &str) -> Option<YamlValue> {
    if raw.is_empty() {
        return None;
    }
    let (signed, neg, body) = if let Some(rest) = raw.strip_prefix('-') {
        (true, true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (true, false, rest)
    } else {
        (false, false, raw)
    };
    if body.is_empty() {
        return None;
    }
    // YAML 1.2 Core Schema: 0x / 0o / 0b prefixes are unsigned only.
    let (radix, digits) = if !signed && let Some(hex) = body.strip_prefix("0x") {
        (16, hex)
    } else if !signed && let Some(oct) = body.strip_prefix("0o") {
        (8, oct)
    } else if !signed && let Some(bin) = body.strip_prefix("0b") {
        (2, bin)
    } else {
        // Leading-zero decimals like `0123` stay strings (YAML 1.2 / serde_yaml_ng).
        if body.len() > 1 && body.starts_with('0') {
            return None;
        }
        if !body.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (10, body)
    };
    if digits.is_empty() || !digits.bytes().all(|b| char::from(b).is_digit(radix)) {
        return None;
    }
    let mag = u64::from_str_radix(digits, radix).ok()?;
    if neg {
        let max_neg = i64::MAX.cast_unsigned() + 1;
        match mag.cmp(&max_neg) {
            std::cmp::Ordering::Less =>
            {
                #[allow(clippy::cast_possible_wrap, reason = "mag <= i64::MAX")]
                Some(YamlValue::Int(-(mag as i64)))
            }
            std::cmp::Ordering::Equal => Some(YamlValue::Int(i64::MIN)),
            std::cmp::Ordering::Greater => None,
        }
    } else if let Ok(v) = i64::try_from(mag) {
        Some(YamlValue::Int(v))
    } else {
        Some(YamlValue::UInt(mag))
    }
}

fn looks_like_yaml_float(raw: &str) -> bool {
    let body = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if body.is_empty() {
        return false;
    }
    let first = body.as_bytes()[0];
    (first.is_ascii_digit() || first == b'.')
        && body.contains(['.', 'e', 'E'])
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
}

fn parse_yaml_float(raw: &str) -> Option<f64> {
    match raw {
        ".inf" | "+.inf" | ".Inf" | "+.Inf" | ".INF" | "+.INF" => Some(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => Some(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => Some(f64::NAN),
        _ => {
            if !looks_like_yaml_float(raw)
                && !raw
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-'))
            {
                return None;
            }
            raw.parse::<f64>().ok()
        }
    }
}

/// Renders a `serde_json::Value` as clean block-style YAML 1.2 (for round-trip
/// tests and diagnostic export).
pub fn to_yaml_string(value: &JsonValue) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::String(s) => write_yaml_str(s, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                    push_indent(indent, out);
                }
                out.push('-');
                match item {
                    JsonValue::Object(m) if !m.is_empty() => {
                        out.push(' ');
                        write_yaml_object(m, indent + 2, true, out);
                    }
                    JsonValue::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        push_indent(indent + 2, out);
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push(' ');
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            write_yaml_object(map, indent, false, out);
        }
    }
}

fn write_yaml_object(
    map: &serde_json::Map<String, JsonValue>,
    indent: usize,
    first_inline: bool,
    out: &mut String,
) {
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 || (!first_inline && !out.is_empty() && !out.ends_with('\n')) {
            out.push('\n');
            push_indent(indent, out);
        }
        write_yaml_key(k, out);
        out.push(':');
        match v {
            JsonValue::Object(m) if !m.is_empty() => {
                out.push('\n');
                push_indent(indent + 2, out);
                write_yaml_object(m, indent + 2, true, out);
            }
            JsonValue::Array(a) if !a.is_empty() => {
                out.push('\n');
                push_indent(indent + 2, out);
                write_yaml_value(v, indent + 2, out);
            }
            _ => {
                out.push(' ');
                write_yaml_value(v, indent + 2, out);
            }
        }
    }
}

fn push_indent(n: usize, out: &mut String) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn needs_quoting(s: &str) -> bool {
    if s.is_empty()
        || s.starts_with([
            ' ', '\t', '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'',
            '"', '%', '@', '`',
        ])
        || s.ends_with([' ', '\t', ':'])
        || s.contains([
            '\n', '\r', '\t', '#', '"', '\'', '{', '}', '[', ']', '\\', '\u{0085}', '\u{2028}',
            '\u{2029}',
        ])
        || s.contains(": ")
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return true;
    }
    matches!(
        s,
        "~" | "null"
            | "Null"
            | "NULL"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | "+.inf"
            | "-.inf"
            | ".Inf"
            | "+.Inf"
            | "-.Inf"
            | ".INF"
            | "+.INF"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
            | "<<"
    ) || parse_yaml_int(s).is_some()
        || looks_like_yaml_float(s)
}

fn write_yaml_quoted(s: &str, out: &mut String) {
    let encoded = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
    if !encoded.contains(['\u{0085}', '\u{2028}', '\u{2029}']) {
        out.push_str(&encoded);
        return;
    }
    for ch in encoded.chars() {
        match ch {
            '\u{0085}' => out.push_str("\\N"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            other => out.push(other),
        }
    }
}

fn write_yaml_key(k: &str, out: &mut String) {
    if needs_quoting(k) {
        write_yaml_quoted(k, out);
    } else {
        out.push_str(k);
    }
}

fn write_yaml_str(s: &str, out: &mut String) {
    if needs_quoting(s) {
        write_yaml_quoted(s, out);
    } else {
        out.push_str(s);
    }
}
