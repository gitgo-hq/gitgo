//! GraphQL tokens with byte offsets (GraphQL spec, October 2021, section 2.1).

use crate::error::GraphqlError;

/// What a token is. Strings keep their decoded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    /// One of `! $ & ( ) ... : = @ [ ] { | }`, as its text.
    Punct(&'static str),
    Name,
    Int,
    Float,
    String(String),
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) kind: Kind,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// Splits a source into tokens, skipping whitespace, commas and comments.
#[derive(Debug)]
pub(crate) struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(src: &'a str) -> Self {
        let pos = if src.starts_with('\u{feff}') { 3 } else { 0 };
        Self {
            src,
            bytes: src.as_bytes(),
            pos,
        }
    }

    pub(crate) const fn source(&self) -> &'a str {
        self.src
    }

    pub(crate) fn error(&self, at: usize, message: impl Into<String>) -> GraphqlError {
        syntax_error(self.src, at, message)
    }

    fn skip_ignored(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' | b',' => self.pos += 1,
                b'#' => {
                    while let Some(&c) = self.bytes.get(self.pos) {
                        if c == b'\n' || c == b'\r' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                0xEF if self.src[self.pos..].starts_with('\u{feff}') => self.pos += 3,
                _ => break,
            }
        }
    }

    /// The next token. After [`Kind::End`] every call returns `End` again.
    pub(crate) fn next_token(&mut self) -> Result<Token, GraphqlError> {
        self.skip_ignored();
        let start = self.pos;
        let Some(&b) = self.bytes.get(start) else {
            return Ok(Token {
                kind: Kind::End,
                start,
                end: start,
            });
        };
        let punct = |text: &'static str, len: usize| (Kind::Punct(text), len);
        let (kind, len) = match b {
            b'!' => punct("!", 1),
            b'$' => punct("$", 1),
            b'&' => punct("&", 1),
            b'(' => punct("(", 1),
            b')' => punct(")", 1),
            b':' => punct(":", 1),
            b'=' => punct("=", 1),
            b'@' => punct("@", 1),
            b'[' => punct("[", 1),
            b']' => punct("]", 1),
            b'{' => punct("{", 1),
            b'|' => punct("|", 1),
            b'}' => punct("}", 1),
            b'.' => {
                if self.src[start..].starts_with("...") {
                    punct("...", 3)
                } else {
                    return Err(self.error(start, "expected `...`"));
                }
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let mut end = start + 1;
                while self
                    .bytes
                    .get(end)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    end += 1;
                }
                (Kind::Name, end - start)
            }
            b'-' | b'0'..=b'9' => return self.number(start),
            b'"' => return self.string(start),
            _ => {
                let ch = self.src[start..].chars().next().unwrap_or('?');
                return Err(self.error(start, format!("unexpected character {ch:?}")));
            }
        };
        self.pos = start + len;
        Ok(Token {
            kind,
            start,
            end: self.pos,
        })
    }

    fn digits(&self, mut at: usize) -> usize {
        while self.bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        at
    }

    fn number(&mut self, start: usize) -> Result<Token, GraphqlError> {
        let mut at = start;
        if self.bytes.get(at) == Some(&b'-') {
            at += 1;
        }
        match self.bytes.get(at) {
            Some(b'0') => {
                at += 1;
                if self.bytes.get(at).is_some_and(u8::is_ascii_digit) {
                    return Err(self.error(at, "a number must not start with 0"));
                }
            }
            Some(b'1'..=b'9') => at = self.digits(at),
            _ => return Err(self.error(at, "expected a digit")),
        }
        let mut float = false;
        if self.bytes.get(at) == Some(&b'.') {
            float = true;
            let after = self.digits(at + 1);
            if after == at + 1 {
                return Err(self.error(at + 1, "expected a digit after `.`"));
            }
            at = after;
        }
        if matches!(self.bytes.get(at), Some(b'e' | b'E')) {
            float = true;
            at += 1;
            if matches!(self.bytes.get(at), Some(b'+' | b'-')) {
                at += 1;
            }
            let after = self.digits(at);
            if after == at {
                return Err(self.error(at, "expected an exponent"));
            }
            at = after;
        }
        if self
            .bytes
            .get(at)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_' || *c == b'.')
        {
            return Err(self.error(at, "invalid number"));
        }
        self.pos = at;
        Ok(Token {
            kind: if float { Kind::Float } else { Kind::Int },
            start,
            end: at,
        })
    }

    fn string(&mut self, start: usize) -> Result<Token, GraphqlError> {
        if self.src[start..].starts_with("\"\"\"") {
            return self.block_string(start);
        }
        let mut value = String::new();
        let mut at = start + 1;
        loop {
            let Some(ch) = self.src[at..].chars().next() else {
                return Err(self.error(start, "unterminated string"));
            };
            match ch {
                '"' => {
                    at += 1;
                    break;
                }
                '\n' | '\r' => return Err(self.error(at, "unterminated string")),
                '\\' => {
                    let Some(esc) = self.src[at + 1..].chars().next() else {
                        return Err(self.error(at, "unterminated string"));
                    };
                    at += 2;
                    match esc {
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        '/' => value.push('/'),
                        'b' => value.push('\u{8}'),
                        'f' => value.push('\u{c}'),
                        'n' => value.push('\n'),
                        'r' => value.push('\r'),
                        't' => value.push('\t'),
                        'u' => {
                            let (ch, used) = self.unicode_escape(at)?;
                            value.push(ch);
                            at += used;
                        }
                        _ => return Err(self.error(at - 2, "invalid escape sequence")),
                    }
                }
                _ => {
                    value.push(ch);
                    at += ch.len_utf8();
                }
            }
        }
        self.pos = at;
        Ok(Token {
            kind: Kind::String(value),
            start,
            end: at,
        })
    }

    /// `\uXXXX` (with surrogate pairs) or `\u{X...}` after the `\u`.
    fn unicode_escape(&self, at: usize) -> Result<(char, usize), GraphqlError> {
        let rest = &self.src[at..];
        if let Some(braced) = rest.strip_prefix('{') {
            let close = braced
                .find('}')
                .filter(|&i| i > 0 && i <= 8)
                .ok_or_else(|| self.error(at, "invalid unicode escape"))?;
            let ch = u32::from_str_radix(&braced[..close], 16)
                .ok()
                .and_then(char::from_u32)
                .ok_or_else(|| self.error(at, "invalid unicode escape"))?;
            return Ok((ch, close + 2));
        }
        let hex4 = |s: &str| {
            s.get(..4)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
        };
        let first = hex4(rest).ok_or_else(|| self.error(at, "invalid unicode escape"))?;
        if (0xD800..0xDC00).contains(&first) {
            if let Some(low) = rest
                .get(4..)
                .and_then(|r| r.strip_prefix("\\u"))
                .and_then(hex4)
                .filter(|l| (0xDC00..0xE000).contains(l))
            {
                let code = 0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00);
                if let Some(ch) = char::from_u32(code) {
                    return Ok((ch, 10));
                }
            }
            return Err(self.error(at, "invalid unicode escape"));
        }
        char::from_u32(first)
            .map(|ch| (ch, 4))
            .ok_or_else(|| self.error(at, "invalid unicode escape"))
    }

    fn block_string(&mut self, start: usize) -> Result<Token, GraphqlError> {
        let body_start = start + 3;
        let mut raw = String::new();
        let mut at = body_start;
        loop {
            let rest = &self.src[at..];
            if rest.starts_with("\\\"\"\"") {
                raw.push_str("\"\"\"");
                at += 4;
            } else if rest.starts_with("\"\"\"") {
                at += 3;
                break;
            } else if let Some(ch) = rest.chars().next() {
                raw.push(ch);
                at += ch.len_utf8();
            } else {
                return Err(self.error(start, "unterminated block string"));
            }
        }
        self.pos = at;
        Ok(Token {
            kind: Kind::String(block_string_value(&raw)),
            start,
            end: at,
        })
    }
}

/// The value of a block string: common indentation and blank first and last
/// lines removed (spec `BlockStringValue`).
fn block_string_value(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .split("\r\n")
        .flat_map(|l| l.split(['\n', '\r']))
        .collect();
    let indent = lines
        .iter()
        .skip(1)
        .filter_map(|l| {
            let n = l.len() - l.trim_start_matches([' ', '\t']).len();
            (n < l.len()).then_some(n)
        })
        .min()
        .unwrap_or(0);
    let mut out: Vec<&str> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                *l
            } else {
                l.get(indent..).unwrap_or("")
            }
        })
        .collect();
    // Drop the leading blank lines in one step: removing them one at a time
    // shifts every later line each time, quadratic in the line count.
    let first = out
        .iter()
        .position(|l| !l.trim_matches([' ', '\t']).is_empty())
        .unwrap_or(out.len());
    out.drain(..first);
    while out
        .last()
        .is_some_and(|l| l.trim_matches([' ', '\t']).is_empty())
    {
        out.pop();
    }
    out.join("\n")
}

/// A syntax error at byte `at` of `src`, with a one-based line and column.
pub(crate) fn syntax_error(src: &str, at: usize, message: impl Into<String>) -> GraphqlError {
    let at = at.min(src.len());
    let before = src.get(..at).unwrap_or(src);
    let line = before.matches('\n').count() + 1;
    let column = before.rfind('\n').map_or(at, |nl| at - nl - 1) + 1;
    GraphqlError::Syntax {
        line,
        column,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<Kind> {
        let mut lexer = Lexer::new(src);
        let mut out = Vec::new();
        loop {
            let token = lexer.next_token().unwrap();
            if token.kind == Kind::End {
                return out;
            }
            out.push(token.kind);
        }
    }

    #[test]
    fn punctuation_names_and_numbers() {
        assert_eq!(
            kinds("query($a: Int! = -1.5e3) { ...F, x # c\n }"),
            vec![
                Kind::Name,
                Kind::Punct("("),
                Kind::Punct("$"),
                Kind::Name,
                Kind::Punct(":"),
                Kind::Name,
                Kind::Punct("!"),
                Kind::Punct("="),
                Kind::Float,
                Kind::Punct(")"),
                Kind::Punct("{"),
                Kind::Punct("..."),
                Kind::Name,
                Kind::Name,
                Kind::Punct("}"),
            ]
        );
    }

    #[test]
    fn strings_decode_escapes_and_block_indentation() {
        assert_eq!(
            kinds(r#""a\"bé\u{1F600}\n""#),
            vec![Kind::String("a\"bé😀\n".to_owned())]
        );
        assert_eq!(
            kinds("\"\"\"\n    first\n      second\n    \\\"\"\"\n  \"\"\""),
            vec![Kind::String("first\n  second\n\"\"\"".to_owned())]
        );
    }

    #[test]
    fn many_leading_blank_lines_in_a_block_string_lex_quickly() {
        // 200,000 blank lines before the text, about 200 KB. Dropping them one
        // at a time shifted every later line each time, which took minutes.
        let src = format!("\"\"\"{}  x\n\"\"\"", "\n".repeat(200_000));
        let started = std::time::Instant::now();
        assert_eq!(kinds(&src), vec![Kind::String("x".to_owned())]);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "took {elapsed:?}"
        );
    }

    #[test]
    fn errors_carry_line_and_column() {
        let mut lexer = Lexer::new("{\n  a\n  01 }");
        for _ in 0..2 {
            lexer.next_token().unwrap();
        }
        let error = lexer.next_token().unwrap_err();
        assert_eq!(
            error.to_string(),
            "GraphQL syntax error at 3:4: a number must not start with 0"
        );
        assert!(Lexer::new("\"open").next_token().is_err());
        assert!(Lexer::new("1x").next_token().is_err());
        assert!(Lexer::new("..").next_token().is_err());
    }
}
