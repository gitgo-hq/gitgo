//! GraphQL documents at GraphQL call sites: the string a call sends, parsed
//! with `gitgo-graphql`, recorded on the usage as field uses that
//! `gitgo_graphql::match_impacts` resolves against a schema.
//!
//! Selected fields and type conditions go to `response_fields`; arguments,
//! input object fields and enum literals to `arguments`, each with the span
//! of its name inside the string. A variable value given as an object
//! literal at the call site is recorded under `<$Type>`, the variable's
//! declared type, so new required input fields and removed ones reach it.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use gitgo_core::{ByteRange, FieldUse, Point, Span};
use gitgo_graphql::{DocumentUses, MAX_USES, document_uses};
use tree_sitter::Node;

use crate::detect::Found;
use crate::source::{SourceFile, named_children};

/// A document's text, with `${...}` / `{...}` interpolations blanked out so
/// byte offsets still line up with the file. An interpolation where a value
/// goes (after `:` or `[`) becomes the variable `$_`, so the document still
/// parses; a Python f-string's `{{` and `}}` become `{` and `}`, and string
/// escapes such as `\"` are decoded (except in raw strings).
pub(crate) struct DocumentText {
    pub(crate) text: String,
    /// Byte offset of `text` in the file.
    pub(crate) offset: usize,
}

/// The text of a string literal holding a GraphQL document: a JavaScript
/// string or template literal, or a Python string (f-strings included).
pub(crate) fn document_text(file: &SourceFile<'_>, node: Node<'_>) -> Option<DocumentText> {
    let (mut f_string, mut raw) = (false, false);
    let (start, end, holes): (usize, usize, Vec<ByteRange>) = match node.kind() {
        "string"
            if named_children(node)
                .iter()
                .any(|c| c.kind() == "string_start") =>
        {
            // Python: string_start, then content and interpolations, then string_end.
            let parts = named_children(node);
            let first = parts.iter().find(|c| c.kind() == "string_start")?;
            let last = parts.iter().rev().find(|c| c.kind() == "string_end")?;
            let prefix = file
                .src
                .get(first.start_byte()..first.end_byte())
                .unwrap_or("");
            f_string = prefix.contains(['f', 'F']);
            raw = prefix.contains(['r', 'R']);
            let holes = parts
                .iter()
                .filter(|c| c.kind() == "interpolation")
                .map(|c| ByteRange {
                    start: c.start_byte(),
                    end: c.end_byte(),
                })
                .collect();
            (first.end_byte(), last.start_byte(), holes)
        }
        "string" | "template_string" => {
            let holes = named_children(node)
                .into_iter()
                .filter(|c| c.kind() == "template_substitution")
                .map(|c| ByteRange {
                    start: c.start_byte(),
                    end: c.end_byte(),
                })
                .collect();
            (
                node.start_byte() + 1,
                node.end_byte().checked_sub(1)?,
                holes,
            )
        }
        _ => return None,
    };
    let mut bytes = file.src.get(start..end)?.as_bytes().to_vec();
    let mut blank = vec![false; bytes.len()];
    for hole in holes {
        let (from, to) = (hole.start.checked_sub(start)?, hole.end.checked_sub(start)?);
        for b in bytes.get_mut(from..to)? {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        blank.get_mut(from..to)?.fill(true);
        let before = bytes[..from]
            .iter()
            .rev()
            .find(|b| !b.is_ascii_whitespace());
        if matches!(before, Some(b':' | b'[')) && to - from >= 2 {
            bytes[from] = b'$';
            bytes[from + 1] = b'_';
        }
    }
    if !raw {
        unescape(&mut bytes, &blank);
    }
    if f_string {
        let mut i = 0;
        while i + 1 < bytes.len() {
            if !blank[i] && !blank[i + 1] && matches!(&bytes[i..i + 2], b"{{" | b"}}") {
                bytes[i + 1] = b' ';
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    Some(DocumentText {
        text: String::from_utf8(bytes).ok()?,
        offset: start,
    })
}

/// Turn the escapes GraphQL text can hold into what they stand for, keeping
/// every byte where it is: `\"` becomes ` "`, `\n` two spaces. Other escapes
/// are left alone.
fn unescape(bytes: &mut [u8], blank: &[bool]) {
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] != b'\\' || blank[i] || blank[i + 1] {
            i += 1;
            continue;
        }
        match bytes[i + 1] {
            b'"' | b'\'' | b'`' | b'$' => bytes[i] = b' ',
            b'n' | b't' | b'r' => {
                bytes[i] = b' ';
                bytes[i + 1] = b' ';
            }
            _ => {}
        }
        i += 2;
    }
}

/// Uses the GraphQL documents of one file may add up to. [`MAX_USES`]
/// bounds one document; without this a file of many calls, each just under
/// it, kept every use: about 30 MB per call, tens of GB for a 1 MiB file.
pub(crate) const MAX_FILE_USES: usize = 2 * MAX_USES;

/// Uses the GraphQL documents of one scan may add up to, over all its
/// files: many files at [`MAX_FILE_USES`] would still add up without it.
pub(crate) const MAX_SCAN_USES: usize = 5 * MAX_FILE_USES;

/// The uses a scan has kept so far, shared by all its files.
pub(crate) type ScanUses = Arc<AtomicUsize>;

/// A literal read as a document: where its text starts in the file and
/// what it uses; `None` when it is not a document this crate can read.
type Parsed = Option<Rc<(usize, DocumentUses)>>;

/// What the GraphQL documents of one file share: the file's line index,
/// built on first use, the uses kept so far, and the scan's count.
#[derive(Debug)]
pub(crate) struct FileDocuments {
    lines: OnceCell<LineIndex>,
    uses: Cell<usize>,
    scan: Option<ScanUses>,
    /// Literals already read, by start byte: one constant sent from many
    /// call sites is read and parsed once, whether or not it parses.
    parsed: RefCell<BTreeMap<usize, Parsed>>,
}

impl FileDocuments {
    pub(crate) const fn new() -> Self {
        Self {
            lines: OnceCell::new(),
            uses: Cell::new(0),
            scan: None,
            parsed: RefCell::new(BTreeMap::new()),
        }
    }

    /// Count this file's uses towards `scan` as well.
    pub(crate) fn in_scan(&mut self, scan: &ScanUses) {
        self.scan = Some(Arc::clone(scan));
    }
}

/// Read the string literal `node` as a GraphQL document and add what it
/// uses to `found`. Returns the operation variables and their named types,
/// or `None` when the text is not a GraphQL document this crate can read,
/// or when its uses would take the file past [`MAX_FILE_USES`] or the scan
/// past [`MAX_SCAN_USES`]: then it and every later document of the file (or
/// of the scan) are left out whole.
pub(crate) fn attach(
    file: &SourceFile<'_>,
    documents: &FileDocuments,
    node: Node<'_>,
    found: &mut Found,
) -> Option<Vec<(String, String)>> {
    let kept = documents.uses.get();
    let scan_total = documents.scan.as_deref();
    if kept >= MAX_FILE_USES
        || scan_total.is_some_and(|s| s.load(Ordering::Relaxed) >= MAX_SCAN_USES)
    {
        return None;
    }
    let cached = documents.parsed.borrow().get(&node.start_byte()).cloned();
    let parsed = cached.unwrap_or_else(|| {
        let parsed = document_text(file, node).and_then(|doc| {
            #[cfg(test)]
            PARSED.with(|parsed| parsed.set(parsed.get() + 1));
            let uses = document_uses(&doc.text).ok()?;
            Some(Rc::new((doc.offset, uses)))
        });
        documents
            .parsed
            .borrow_mut()
            .insert(node.start_byte(), parsed.clone());
        parsed
    })?;
    let (offset, uses) = &*parsed;
    let count = uses.uses.len();
    if count > MAX_FILE_USES - kept {
        documents.uses.set(MAX_FILE_USES);
        return None;
    }
    if let Some(total) = scan_total {
        let mut sum = total.load(Ordering::Relaxed);
        loop {
            let Some(next) = sum.checked_add(count).filter(|&t| t <= MAX_SCAN_USES) else {
                total.fetch_max(MAX_SCAN_USES, Ordering::Relaxed);
                return None;
            };
            match total.compare_exchange_weak(sum, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => sum = now,
            }
        }
    }
    documents.uses.set(kept + count);
    let lines = documents.lines.get_or_init(|| LineIndex::new(file.src));
    for u in &uses.uses {
        let span = lines.span(file.path, offset + u.range.start, offset + u.range.end);
        let field = FieldUse {
            path: u.path.clone(),
            span,
        };
        if u.role.is_response() {
            found.response_fields.push(field);
        } else {
            found.arguments.push(field);
        }
    }
    Some(uses.variables.clone())
}

/// The named type of variable `name`, from what [`attach`] returned.
pub(crate) fn variable_type<'v>(variables: &'v [(String, String)], name: &str) -> Option<&'v str> {
    variables
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, ty)| ty.as_str())
}

/// Byte offset -> zero-based line and byte column.
#[derive(Debug)]
pub(crate) struct LineIndex {
    /// Offsets of every `\n`.
    newlines: Vec<usize>,
}

#[cfg(test)]
thread_local! {
    /// Line indexes built on this thread, for tests.
    static BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Documents parsed on this thread, for tests.
    static PARSED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl LineIndex {
    pub(crate) fn new(src: &str) -> Self {
        #[cfg(test)]
        BUILT.with(|built| built.set(built.get() + 1));
        Self {
            newlines: memchr::memchr_iter(b'\n', src.as_bytes()).collect(),
        }
    }

    pub(crate) fn point(&self, offset: usize) -> Point {
        let line = self.newlines.partition_point(|&nl| nl < offset);
        let line_start = if line == 0 {
            0
        } else {
            self.newlines[line - 1] + 1
        };
        Point {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            column: u32::try_from(offset - line_start).unwrap_or(u32::MAX),
        }
    }

    fn span(&self, file: &str, start: usize, end: usize) -> Span {
        Span {
            file: file.to_owned(),
            bytes: ByteRange { start, end },
            start: self.point(start),
            end: self.point(end),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use gitgo_core::{Language, Point};

    use super::{BUILT, PARSED};
    use crate::{OperationIndex, detect};

    /// One large constant that is not a GraphQL document, sent from 200 call
    /// sites, is read and parsed once.
    #[test]
    fn a_document_used_at_many_call_sites_is_parsed_once() {
        let mut src = "import { shopifyApp } from '@shopify/shopify-app-remix/server';\n\
                       const shopify = shopifyApp({ apiKey: 'key', apiSecretKey: 'secret' });\n"
            .to_owned();
        let _ = writeln!(
            src,
            "const Q = `#graphql\n  query {{ shop(a: {}`;",
            "a ".repeat(100_000)
        );
        src.push_str(
            "export async function loader({ request }) {\n  \
             const { admin } = await shopify.authenticate.admin(request);\n",
        );
        src.push_str(&"  await admin.graphql(Q);\n".repeat(200));
        src.push_str("}\n");
        PARSED.with(|parsed| parsed.set(0));
        let usages = detect(
            Language::TypeScript,
            "app/big.tsx",
            &src,
            &OperationIndex::default(),
        );
        assert_ne!(usages, [] as [gitgo_core::ApiUsage; 0]);
        assert_eq!(PARSED.with(std::cell::Cell::get), 1, "parses");
    }

    /// Line and column of `offset`, counted the slow way.
    fn point(src: &str, offset: usize) -> Point {
        let before = &src[..offset];
        let line = before.matches('\n').count();
        let column = offset - before.rfind('\n').map_or(0, |nl| nl + 1);
        Point {
            line: u32::try_from(line).unwrap(),
            column: u32::try_from(column).unwrap(),
        }
    }

    #[test]
    fn one_line_index_per_file_and_spans_unchanged() {
        let src = "import { shopifyApp } from '@shopify/shopify-app-remix/server';\n\
                   const shopify = shopifyApp({ apiKey: 'key', apiSecretKey: 'secret' });\n\
                   export async function loader({ request }) {\n  \
                   const { admin } = await shopify.authenticate.admin(request);\n  \
                   await admin.graphql(`#graphql\n    query A { shop { name } }`);\n  \
                   await admin.graphql(`#graphql\n    query B {\n      shop { currencyCode }\n    }`);\n  \
                   await admin.graphql(`#graphql\n    mutation C($id: ID!) { productDelete(input: { id: $id }) { userErrors { message } } }`);\n\
                   }\n";
        BUILT.with(|built| built.set(0));
        let usages = detect(
            Language::TypeScript,
            "app/x.tsx",
            src,
            &OperationIndex::default(),
        );
        assert_eq!(
            BUILT.with(std::cell::Cell::get),
            1,
            "one index for three documents"
        );
        let fields: Vec<_> = usages
            .iter()
            .flat_map(|u| u.response_fields.iter().chain(&u.arguments))
            .collect();
        assert!(fields.len() >= 10, "{usages:#?}");
        for f in fields {
            assert_eq!(f.span.file, "app/x.tsx");
            assert_eq!(f.span.start, point(src, f.span.bytes.start), "{f:?}");
            assert_eq!(f.span.end, point(src, f.span.bytes.end), "{f:?}");
        }
    }
}
