//! A first pass over YAML text that finds nesting too deep to parse.
//!
//! libyaml, which `serde_yaml_ng` reads with, does work for every token in
//! proportion to the number of `[` and `{` collections open around it, and
//! `serde_yaml_ng` applies its depth limit only after libyaml has read the
//! whole document. So `x: [[[[…` takes time in the square of its length
//! (80 KB took 26 s) before it fails anyway. This pass reads the text once
//! and stops at the first line nested deeper than [`MAX_DEPTH`].
//!
//! It follows libyaml's rules for what is structure: quoted, plain and block
//! scalars, comments, tags and anchors are skipped, and block collections
//! count once per indentation column. Where it cannot tell, it counts low, so
//! it refuses only nesting that `serde_yaml_ng` refuses too.

/// The depth `serde_yaml_ng` reads: 128 collections, each inside the last.
pub(crate) const MAX_DEPTH: usize = 128;

/// Maximum tokens inside a single open flow collection before rejecting
/// pathological flow-collection lookahead (`saphyr-parser` buffers flow
/// lookahead across commas/entries in proportion to nesting depth).
const MAX_FLOW_TOKENS: usize = 500_000;

/// Maximum depth-weighted token work inside a single open flow collection.
const MAX_FLOW_WORK: usize = 4_000_000;

/// The first line, counting from 1, at which `text` nests deeper than
/// [`MAX_DEPTH`] or exceeds the flow-collection complexity budget.
pub(crate) fn too_deep(text: &str) -> Option<usize> {
    let mut scan = Scan::default();
    lines(text.as_bytes())
        .position(|line| scan.line(line).is_err())
        .map(|index| index + 1)
}

/// Nesting went past [`MAX_DEPTH`].
struct TooDeep;

#[derive(Default)]
struct Scan {
    /// Columns of the open block collections, innermost last. A mapping and a
    /// sequence in the same column count once, which only counts low.
    blocks: Vec<usize>,
    /// Open flow collections (`[`, `{`).
    flow: usize,
    /// Tokens seen inside the currently open outermost flow collection.
    flow_tokens: usize,
    /// Depth-weighted token work inside the currently open outermost flow collection.
    flow_work: usize,
    /// What the last line left open.
    carry: Carry,
}

/// A scalar that goes on past the end of a line.
#[derive(Default, Clone, Copy)]
enum Carry {
    #[default]
    Nothing,
    /// A plain scalar in block context: lines indented more than the
    /// innermost block collection continue it.
    Plain,
    /// A plain scalar inside a flow collection.
    FlowPlain,
    /// A quoted scalar that this quote character closes.
    Quote(u8),
    /// A block scalar (`|`, `>`). Lines indented at least `min` are its text;
    /// the first such line sets `indent` for the rest.
    Block { min: usize, indent: Option<usize> },
}

impl Scan {
    fn line(&mut self, line: &[u8]) -> Result<(), TooDeep> {
        // libyaml skips a UTF-8 BOM at column 0 of ANY line (`IS_BOM!` in
        // `scanner.rs`); strip it here too so a BOM-prefixed flow collection
        // (`\u{feff}[[[[...`) cannot masquerade as a plain scalar.
        let line = line.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(line);
        let spaces = line.iter().take_while(|&&b| b == b' ').count();
        let blank = line.iter().all(|&b| b == b' ' || b == b'\t');
        match self.carry {
            Carry::Block { min, indent } => {
                if blank {
                    return Ok(());
                }
                if spaces >= indent.unwrap_or(min) {
                    self.carry = Carry::Block {
                        min,
                        indent: Some(indent.unwrap_or(spaces)),
                    };
                    return Ok(());
                }
                self.carry = Carry::Nothing;
            }
            Carry::Quote(quote) => {
                let Some(end) = close_quote(line, 0, quote) else {
                    return Ok(());
                };
                self.carry = Carry::Nothing;
                // A quoted scalar over several lines cannot be a key, so in
                // block context the rest of the line cannot open anything
                // libyaml accepts.
                if self.flow > 0 {
                    self.flow_from(line, end)?;
                }
                return Ok(());
            }
            Carry::Plain => {
                if blank {
                    return Ok(());
                }
                let column = skip_blanks(line, 0);
                let ends = line[column] == b'#'
                    || is_document_marker(line)
                    || self.blocks.last().map_or(column == 0, |&top| column <= top);
                if !ends {
                    return Ok(());
                }
                self.carry = Carry::Nothing;
            }
            Carry::FlowPlain | Carry::Nothing => {}
        }
        if self.flow > 0 {
            // A flow collection that ends on a later line than it started
            // cannot be a key either.
            self.flow_from(line, 0)?;
            return Ok(());
        }
        self.block_line(line, spaces)
    }

    /// A line in block context that starts with `spaces` spaces.
    fn block_line(&mut self, line: &[u8], spaces: usize) -> Result<(), TooDeep> {
        if matches!(line.get(spaces), None | Some(b'#')) {
            return Ok(());
        }
        if spaces == 0 {
            if is_document_marker(line) {
                self.blocks.clear();
                if line.starts_with(b"...") {
                    return Ok(());
                }
                return self.node(line, skip_blanks(line, 3));
            }
            if line[0] == b'%' {
                return Ok(());
            }
        }
        // The line closes the block collections indented more than it.
        while self.blocks.last().is_some_and(|&top| top > spaces) {
            self.blocks.pop();
        }
        // `-`, `?` and `:` each start an entry; several can share a line
        // (`- - x`, `- ? x`).
        let mut at = spaces;
        while matches!(line.get(at), Some(b'-' | b'?' | b':')) && is_blank_or_end(line, at + 1) {
            self.open_block(at)?;
            at = skip_blanks(line, at + 1);
        }
        self.node(line, at)
    }

    /// The node at `at` in block context, and the value after it while it is
    /// a key (`a: b: c` is not YAML, but counting it does no harm).
    fn node(&mut self, line: &[u8], mut at: usize) -> Result<(), TooDeep> {
        loop {
            let start = at;
            while matches!(line.get(at), Some(b'!' | b'&')) {
                at = skip_blanks(line, property_end(line, at, false));
            }
            let end = match line.get(at) {
                None | Some(b'#') => return Ok(()),
                Some(b'|' | b'>') => {
                    self.carry = self.block_scalar(&line[at + 1..]);
                    return Ok(());
                }
                Some(b'[' | b'{') => {
                    self.open_flow()?;
                    match self.flow_from(line, at + 1)? {
                        Some(end) => end,
                        None => return Ok(()),
                    }
                }
                Some(&quote @ (b'\'' | b'"')) => {
                    if let Some(end) = close_quote(line, at + 1, quote) {
                        end
                    } else {
                        self.carry = Carry::Quote(quote);
                        return Ok(());
                    }
                }
                Some(b'*') => property_end(line, at, false),
                Some(_) => match plain_end(line, at) {
                    PlainEnd::Key(colon) => colon,
                    PlainEnd::Comment => return Ok(()),
                    PlainEnd::Line => {
                        self.carry = Carry::Plain;
                        return Ok(());
                    }
                },
            };
            // `:` and a blank after the node make it a key: a mapping starts
            // where the key does, and its value follows.
            let colon = skip_blanks(line, end);
            if line.get(colon) != Some(&b':') || !is_blank_or_end(line, colon + 1) {
                return Ok(());
            }
            self.open_block(start)?;
            at = skip_blanks(line, colon + 1);
        }
    }

    /// The block scalar whose header follows `|` or `>`. Its text must be
    /// indented past the innermost block collection, or by the header's
    /// indentation digit from it.
    fn block_scalar(&self, header: &[u8]) -> Carry {
        let top = self.blocks.last().copied();
        // A YAML block scalar header holds at most one chomping indicator (`+`/`-`)
        // and one indentation digit (`1`..=`9`) before whitespace or a `#` comment.
        // Never scan past `#`/whitespace or accept `0` (e.g. `a: |#0` must not set
        // `indent = Some(0)` and hide the remainder of the document).
        let mut digit = None;
        for &b in header.iter().take(2) {
            if matches!(b, b' ' | b'\t' | b'#') {
                break;
            }
            if matches!(b, b'1'..=b'9') {
                digit = Some(usize::from(b - b'0'));
                break;
            }
            if !matches!(b, b'+' | b'-') {
                break;
            }
        }
        match digit {
            Some(digit) => {
                let indent = top.map_or(digit, |top| top + digit);
                Carry::Block {
                    min: indent,
                    indent: Some(indent),
                }
            }
            None => Carry::Block {
                min: top.map_or(1, |top| top + 1),
                indent: None,
            },
        }
    }

    /// Scan `line` from `at` inside flow collections. Returns where the
    /// outermost one closes, or `None` when the line ends first.
    fn flow_from(&mut self, line: &[u8], mut at: usize) -> Result<Option<usize>, TooDeep> {
        let mut plain = matches!(self.carry, Carry::FlowPlain);
        self.carry = Carry::Nothing;
        // A plain scalar ends at a `#` after a blank; a line start counts.
        let mut after_blank = true;
        while let Some(&b) = line.get(at) {
            if plain {
                match b {
                    b' ' | b'\t' => {
                        after_blank = true;
                        at += 1;
                        continue;
                    }
                    b'#' if after_blank => return Ok(None),
                    b',' | b'[' | b']' | b'{' | b'}' => plain = false,
                    b':' if line.get(at + 1).is_none_or(|&n| is_flow_blank(n)) => plain = false,
                    _ => {
                        after_blank = false;
                        at += 1;
                        continue;
                    }
                }
            }
            // At the start of a token.
            match b {
                b'#' => return Ok(None),
                b'[' | b'{' => {
                    self.open_flow()?;
                    at += 1;
                }
                b']' | b'}' => {
                    self.charge_flow()?;
                    self.flow = self.flow.saturating_sub(1);
                    at += 1;
                    if self.flow == 0 {
                        self.flow_tokens = 0;
                        self.flow_work = 0;
                        return Ok(Some(at));
                    }
                }
                b' ' | b'\t' => at += 1,
                // In flow context (`flow_level != 0`), libyaml treats `?` as an
                // explicit key indicator unconditionally (even immediately before
                // a quote), not only when followed by whitespace.
                b',' | b':' | b'?' => {
                    self.charge_flow()?;
                    at += 1;
                }
                b'\'' | b'"' => {
                    self.charge_flow()?;
                    let Some(end) = close_quote(line, at + 1, b) else {
                        self.carry = Carry::Quote(b);
                        return Ok(None);
                    };
                    at = end;
                }
                b'!' | b'&' | b'*' => {
                    self.charge_flow()?;
                    at = property_end(line, at, true);
                }
                _ => {
                    self.charge_flow()?;
                    plain = true;
                    after_blank = false;
                    at += 1;
                }
            }
        }
        if plain {
            self.carry = Carry::FlowPlain;
        }
        Ok(None)
    }

    fn open_block(&mut self, column: usize) -> Result<(), TooDeep> {
        if self.blocks.last().is_none_or(|&top| top < column) {
            self.blocks.push(column);
        }
        self.check()
    }

    fn open_flow(&mut self) -> Result<(), TooDeep> {
        self.flow += 1;
        self.charge_flow()?;
        self.check()
    }

    fn charge_flow(&mut self) -> Result<(), TooDeep> {
        self.flow_tokens = self.flow_tokens.saturating_add(1);
        self.flow_work = self.flow_work.saturating_add(self.flow.max(1));
        if self.flow_tokens > MAX_FLOW_TOKENS || self.flow_work > MAX_FLOW_WORK {
            Err(TooDeep)
        } else {
            Ok(())
        }
    }

    fn check(&self) -> Result<(), TooDeep> {
        if self.blocks.len() + self.flow > MAX_DEPTH {
            Err(TooDeep)
        } else {
            Ok(())
        }
    }
}

/// Lines of `text`, split where libyaml breaks lines: `\r\n`, `\r`, `\n`,
/// U+0085, U+2028 and U+2029.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let current = rest?;
        for at in 0..current.len() {
            let Some(len) = line_break_len(&current[at..]) else {
                continue;
            };
            rest = Some(&current[at + len..]);
            return Some(&current[..at]);
        }
        rest = None;
        Some(current)
    })
}

/// Length of the line break that starts `bytes`, as libyaml reads one:
/// `\r\n`, `\r`, `\n`, U+0085, U+2028 or U+2029.
pub(super) fn line_break_len(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [b'\r', b'\n', ..] | [0xC2, 0x85, ..] => Some(2),
        [b'\r' | b'\n', ..] => Some(1),
        [0xE2, 0x80, 0xA8 | 0xA9, ..] => Some(3),
        _ => None,
    }
}

fn is_blank_or_end(line: &[u8], at: usize) -> bool {
    line.get(at).is_none_or(|&b| b == b' ' || b == b'\t')
}

/// What ends a plain scalar after a `:` inside a flow collection.
fn is_flow_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b',' | b'[' | b']' | b'{' | b'}')
}

fn skip_blanks(line: &[u8], mut at: usize) -> usize {
    while matches!(line.get(at), Some(b' ' | b'\t')) {
        at += 1;
    }
    at
}

/// `---` or `...` at the start of a line, then a blank or the line end.
fn is_document_marker(line: &[u8]) -> bool {
    (line.starts_with(b"---") || line.starts_with(b"...")) && is_blank_or_end(line, 3)
}

/// Just past the quoted scalar whose text starts at `at`, if it closes on
/// this line.
fn close_quote(line: &[u8], mut at: usize, quote: u8) -> Option<usize> {
    while let Some(&b) = line.get(at) {
        if b == quote {
            // `''` is a quote inside single quotes.
            if quote == b'\'' && line.get(at + 1) == Some(&b'\'') {
                at += 2;
                continue;
            }
            return Some(at + 1);
        }
        // A backslash escapes the next character inside double quotes; at
        // the end of a line it escapes the line break.
        at += if quote == b'"' && b == b'\\' { 2 } else { 1 };
    }
    None
}

/// Just past the tag (`!`), anchor (`&`) or alias (`*`) at `at`. Anchor names
/// are `[0-9A-Za-z_-]`; a tag runs to a blank, or inside a flow collection
/// also to a flow indicator, where libyaml either ends it or fails.
fn property_end(line: &[u8], at: usize, flow: bool) -> usize {
    let mut end = at + 1;
    if line[at] == b'!' {
        if line.get(end) == Some(&b'<') {
            // A verbatim tag, `!<...>`.
            while let Some(&b) = line.get(end) {
                end += 1;
                if b == b'>' {
                    break;
                }
            }
            return end;
        }
        let ends_tag = |b: u8| matches!(b, b' ' | b'\t') || (flow && is_flow_blank(b));
        while line.get(end).is_some_and(|&b| !ends_tag(b)) {
            end += 1;
        }
    } else {
        while line
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            end += 1;
        }
    }
    end
}

/// How a plain scalar in block context ends.
enum PlainEnd {
    /// At this `:`, which makes it a key.
    Key(usize),
    /// At a comment.
    Comment,
    /// At the end of the line; it may go on.
    Line,
}

fn plain_end(line: &[u8], mut at: usize) -> PlainEnd {
    while let Some(&b) = line.get(at) {
        match b {
            b':' if is_blank_or_end(line, at + 1) => return PlainEnd::Key(at),
            b' ' | b'\t' if line.get(at + 1) == Some(&b'#') => return PlainEnd::Comment,
            _ => at += 1,
        }
    }
    PlainEnd::Line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn depth_ok(text: &str) -> bool {
        too_deep(text).is_none()
    }

    #[test]
    fn counts_flow_and_block_nesting() {
        assert_eq!(too_deep(&"[".repeat(129)), Some(1));
        assert!(depth_ok(&"[".repeat(128)));
        assert_eq!(too_deep(&format!("a:\n{}", "[\n".repeat(200))), Some(129));
        let mut stairs = String::new();
        for depth in 0..200 {
            stairs.push_str(&" ".repeat(depth));
            stairs.push_str("k:\n");
        }
        assert_eq!(too_deep(&stairs), Some(129));
        assert_eq!(too_deep(&"- ".repeat(129)), Some(1));
        // A sequence in its mapping's column (`a:\n- x`) counts once.
        assert!(depth_ok(&format!("a:\n- {}x\n", "- ".repeat(126))));
    }

    #[test]
    fn breaks_that_end_comments_and_scalars() {
        // libyaml ends a line at U+0085 and U+2028, so the brackets after
        // them are structure, not comment.
        for nel in ["\u{85}", "\u{2028}", "\u{2029}", "\r"] {
            let text = format!("a: 1 # c{nel}b: {}", "[".repeat(200));
            assert!(too_deep(&text).is_some(), "{nel:?}");
        }
    }

    #[test]
    fn flow_tokens_split_where_libyaml_splits_them() {
        // libyaml ends `!t` at the comma, and the brackets after it nest.
        assert!(too_deep(&format!("[!t,{}", "[".repeat(200))).is_some());
        // A quote inside a plain scalar is text, so it hides nothing.
        assert!(too_deep(&format!("[a 'x, {}", "[".repeat(200))).is_some());
        // A quoted scalar after a tag is skipped whole.
        assert!(depth_ok(&format!("[!t \"{}\"]", "]".repeat(200))));
        let fake_closes = format!("{}!t \"{}\"", "[".repeat(100), "]".repeat(100));
        assert!(too_deep(&fake_closes.repeat(2)).is_some());
    }

    #[test]
    fn scalars_hold_no_structure() {
        let open = "[".repeat(200);
        for text in [
            format!("a: '{open}'"),
            format!("a: \"\\\"{open}\""),
            format!("a: b{open}"),
            format!("a: b # {open}"),
            format!("# {open}"),
            format!("a: |\n  {open}\n  {open}\n"),
            format!("a: |2-\n   {open}\n"),
            format!("a: x\n  {open}\n"),
            format!("a: 'x\n{open}'"),
            format!("a: [x, 'y\n{open}']"),
            format!("a: &x !t '{open}'"),
            format!("[a:b, \"{open}\"]"),
        ] {
            assert!(depth_ok(&text), "{text}");
        }
    }

    #[test]
    fn block_scalar_comment_digit_cannot_hide_nested_flow() {
        let open = "[".repeat(200);
        for header in ["|#0", ">#0", "|0", "|-0", "|+ #1"] {
            let text = format!("a: {header}\n  x\nb: {open}\n");
            assert!(
                too_deep(&text).is_some(),
                "header {header:?} hid nested flow"
            );
        }
    }

    #[test]
    fn repeated_utf8_bom_cannot_bypass_nesting_limit() {
        let bom_nested = format!("\u{FEFF}a: {}", "[".repeat(200));
        assert!(too_deep(&bom_nested).is_some());
        let bom_lines = format!("a:\n\u{FEFF}  b: {}", "[".repeat(200));
        assert!(too_deep(&bom_lines).is_some());
    }
}
