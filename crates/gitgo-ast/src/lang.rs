//! Grammars, per-thread parsers and syntax checks.

use std::cell::RefCell;

use gitgo_core::{ByteRange, Language};
use tree_sitter::{Node, Parser, Tree};

/// Failures while parsing source text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("the tree-sitter grammar for {0} could not be loaded")]
    Grammar(Language),
    #[error("tree-sitter returned no tree for {0} source")]
    NoTree(Language),
}

/// The tree-sitter grammar for a language. JavaScript is parsed with the TSX
/// grammar, which accepts plain JavaScript and JSX. `None` for the languages
/// only the model-backed scanner reads.
pub(crate) fn grammar(language: Language) -> Option<tree_sitter::Language> {
    match language {
        Language::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        Language::Tsx | Language::JavaScript => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        Language::Python => Some(tree_sitter_python::LANGUAGE.into()),
        Language::Other(_) => None,
    }
}

/// The grammar family a language parses with; switching between two
/// languages of one family needs no `set_language` call.
const fn family(language: Language) -> Option<u8> {
    match language {
        Language::TypeScript => Some(0),
        Language::Tsx | Language::JavaScript => Some(1),
        Language::Python => Some(2),
        Language::Other(_) => None,
    }
}

/// True when both languages parse with the same grammar, so a query written
/// for one compiles and matches against the other.
pub(crate) fn same_grammar(a: Language, b: Language) -> bool {
    family(a).is_some() && family(a) == family(b)
}

struct ThreadParser {
    parser: Parser,
    family: Option<u8>,
}

thread_local! {
    /// One parser per thread; the scanner's rayon workers each reuse theirs.
    static PARSER: RefCell<ThreadParser> = RefCell::new(ThreadParser {
        parser: Parser::new(),
        family: None,
    });
}

/// Parse `source` with this thread's parser.
pub fn parse(language: Language, source: &str) -> Result<Tree, ParseError> {
    PARSER.with(|cell| {
        let mut slot = cell.borrow_mut();
        let wanted = family(language).ok_or(ParseError::Grammar(language))?;
        if slot.family != Some(wanted) {
            slot.family = None;
            let ts_language = grammar(language).ok_or(ParseError::Grammar(language))?;
            slot.parser
                .set_language(&ts_language)
                .map_err(|_| ParseError::Grammar(language))?;
            slot.family = Some(wanted);
        }
        slot.parser
            .parse(source, None)
            .ok_or(ParseError::NoTree(language))
    })
}

/// Byte ranges of every `ERROR` node and every `MISSING` node in `source`,
/// in source order. Empty when the text parses cleanly.
pub fn syntax_errors(language: Language, source: &str) -> Vec<ByteRange> {
    match parse(language, source) {
        Ok(tree) => error_ranges(tree.root_node()),
        Err(_) => vec![ByteRange {
            start: 0,
            end: source.len(),
        }],
    }
}

pub(crate) fn error_ranges(root: Node<'_>) -> Vec<ByteRange> {
    let mut out = Vec::new();
    if !root.has_error() {
        return out;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            out.push(ByteRange {
                start: node.start_byte(),
                end: node.end_byte(),
            });
            continue;
        }
        if !node.has_error() {
            continue;
        }
        for child in crate::source::children(node).into_iter().rev() {
            stack.push(child);
        }
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_sources_have_no_errors() {
        assert_eq!(
            syntax_errors(Language::TypeScript, "const a: number = 1;\n"),
            []
        );
        assert_eq!(
            syntax_errors(Language::Tsx, "const a = <div>{x}</div>;\n"),
            []
        );
        assert_eq!(
            syntax_errors(Language::JavaScript, "module.exports = { a: 1 };\n"),
            []
        );
        assert_eq!(
            syntax_errors(Language::Python, "def f(x):\n    return x\n"),
            []
        );
    }

    #[test]
    fn broken_sources_report_error_and_missing_nodes() {
        let errors = syntax_errors(Language::TypeScript, "const a = (1 + ;\n");
        assert_ne!(errors, []);
        let errors = syntax_errors(Language::Python, "def f(:\n    pass\n");
        assert_ne!(errors, []);
        // A missing closing parenthesis is a MISSING node.
        let errors = syntax_errors(Language::TypeScript, "f(1;\n");
        assert_ne!(errors, []);
    }

    #[test]
    fn one_thread_switches_grammars() {
        for _ in 0..3 {
            assert_eq!(
                parse(Language::Python, "x = 1\n")
                    .unwrap()
                    .root_node()
                    .kind(),
                "module"
            );
            assert_eq!(
                parse(Language::TypeScript, "let x = 1;\n")
                    .unwrap()
                    .root_node()
                    .kind(),
                "program"
            );
        }
    }
}
