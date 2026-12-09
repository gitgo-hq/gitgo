//! Uses of a field that a change to its enum values cannot affect. The
//! matcher works from usages alone and reports every read or send of the
//! field; three shapes need the code around the use to rule out:
//!
//! * A read compared for equality with another string literal
//!   (`subscription.status === 'trialing'`, documenso): a new value takes
//!   the same branch as every other value that is not `'trialing'`.
//! * A read used as a key into the object it was read from
//!   (`payment_method[payment_method.type]`, vercel/nextjs-subscription-
//!   payments and rallly): a new type indexes its own sub-object.
//! * A request argument set to a string literal that is not one of the
//!   removed values (`type="card"`, saleor; `pending_invoice_items_behavior:
//!   "include"`, rallly): the request never sends a removed value.
//!
//! A comparison with the new value itself, `includes`, `in`, `switch` and
//! any value that is not a literal are kept.

use gitgo_core::{ChangeKind, ContractPart, Direction, Impact, Language};
use serde_json::Value;
use tree_sitter::Node;

use crate::lang::parse;
use crate::source::{SourceFile, children};

/// Wrappers that pass a value through unchanged, in either grammar.
const TRANSPARENT: [&str; 4] = [
    "parenthesized_expression",
    "as_expression",
    "satisfies_expression",
    "non_null_expression",
];

/// Removes from `impacts` (one file's, `file` with `text`) those the code
/// around the field makes harmless. Parses the file again only when an
/// impact is an enum value change on a field.
pub(crate) fn drop_harmless(impacts: &mut Vec<Impact>, language: Language, file: &str, text: &str) {
    if !impacts.iter().any(|i| candidate(i, file)) {
        return;
    }
    let Ok(tree) = parse(language, text) else {
        return;
    };
    let source = SourceFile {
        path: file,
        src: text,
    };
    let root = tree.root_node();
    impacts.retain(|impact| !(candidate(impact, file) && harmless(impact, root, &source)));
}

fn candidate(impact: &Impact, file: &str) -> bool {
    impact.field.as_ref().is_some_and(|f| f.span.file == file)
        && matches!(
            impact.change.kind,
            ChangeKind::EnumValueAdded { .. } | ChangeKind::EnumValueRemoved { .. }
        )
}

fn harmless(impact: &Impact, root: Node<'_>, source: &SourceFile<'_>) -> bool {
    let Some(field) = &impact.field else {
        return false;
    };
    let sent = match impact.change.direction {
        Some(Direction::Outbound) => true,
        Some(Direction::Inbound) => false,
        None => matches!(
            impact.change.location.part,
            ContractPart::RequestBody { .. } | ContractPart::Parameter { .. }
        ),
    };
    let Some(node) = root.descendant_for_byte_range(field.span.bytes.start, field.span.bytes.end)
    else {
        return false;
    };
    match &impact.change.kind {
        ChangeKind::EnumValueRemoved { value } if sent => {
            let removed = strings(value);
            !removed.is_empty()
                && sent_literal(node, source).is_some_and(|sent| !removed.contains(&sent))
        }
        ChangeKind::EnumValueAdded { value } if !sent => {
            let added = strings(value);
            let read = outermost(node);
            (!added.is_empty()
                && compared_literal(read, source).is_some_and(|other| !added.contains(&other)))
                || indexes_own_object(read, source)
        }
        _ => false,
    }
}

/// The string values of an enum change: one, or several merged into an
/// array. Empty when any value is not a string.
fn strings(value: &Value) -> Vec<String> {
    let values = match value {
        Value::Array(values) => values.as_slice(),
        one => std::slice::from_ref(one),
    };
    values
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

/// `node` with the wrappers around it that pass its value through.
fn outermost(node: Node<'_>) -> Node<'_> {
    let mut node = node;
    while let Some(parent) = node.parent() {
        if TRANSPARENT.contains(&parent.kind()) {
            node = parent;
        } else {
            break;
        }
    }
    node
}

/// `node` with the wrappers inside it removed.
fn innermost(node: Node<'_>) -> Node<'_> {
    let mut node = node;
    while TRANSPARENT.contains(&node.kind()) {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// The string literal `read` is compared with by `===`, `!==`, `==` or
/// `!=` (JavaScript, TypeScript) or `==`, `!=` (Python), on either side.
fn compared_literal(read: Node<'_>, source: &SourceFile<'_>) -> Option<String> {
    let parent = read.parent()?;
    let other = match parent.kind() {
        "binary_expression" => {
            let operator = parent.child_by_field_name("operator")?;
            if !matches!(source.text(operator), "===" | "!==" | "==" | "!=") {
                return None;
            }
            let (left, right) = (
                parent.child_by_field_name("left")?,
                parent.child_by_field_name("right")?,
            );
            if left == read { right } else { left }
        }
        "comparison_operator" => {
            let parts = children(parent);
            let operators: Vec<&str> = parts
                .iter()
                .filter(|n| !n.is_named())
                .map(|n| source.text(*n))
                .collect();
            let operands: Vec<Node<'_>> = parts.into_iter().filter(Node::is_named).collect();
            if !matches!(operators.as_slice(), ["==" | "!="]) || operands.len() != 2 {
                return None;
            }
            if operands[0] == read {
                operands[1]
            } else {
                operands[0]
            }
        }
        _ => return None,
    };
    source.string_value(innermost(other))
}

/// `read` (`obj.type`, maybe cast) is the key into `obj` itself:
/// `obj[obj.type]`, `obj[obj.type as T]`.
fn indexes_own_object(read: Node<'_>, source: &SourceFile<'_>) -> bool {
    let inner = innermost(read);
    let receiver = match inner.kind() {
        "member_expression" | "attribute" => inner.child_by_field_name("object"),
        _ => None,
    };
    let (Some(receiver), Some(parent)) = (receiver, read.parent()) else {
        return false;
    };
    let indexed = match parent.kind() {
        "subscript_expression" if parent.child_by_field_name("index") == Some(read) => {
            parent.child_by_field_name("object")
        }
        "subscript" if parent.child_by_field_name("subscript") == Some(read) => {
            parent.child_by_field_name("value")
        }
        _ => None,
    };
    indexed.is_some_and(|object| source.text(innermost(object)) == source.text(receiver))
}

/// The string literal sent for the argument whose key or keyword is at
/// `key`: `type: 'card'` in an object literal or dictionary, `type="card"`
/// as a keyword argument.
fn sent_literal(key: Node<'_>, source: &SourceFile<'_>) -> Option<String> {
    let holder = std::iter::successors(Some(key), Node::parent)
        .take(3)
        .find(|n| matches!(n.kind(), "pair" | "keyword_argument"))?;
    let name = holder
        .child_by_field_name("key")
        .or_else(|| holder.child_by_field_name("name"))?;
    // The span is the key (or the whole pair), not something in its value.
    if holder != key && (name.start_byte() > key.start_byte() || name.end_byte() < key.end_byte()) {
        return None;
    }
    source.string_value(innermost(holder.child_by_field_name("value")?))
}

#[cfg(test)]
mod tests {
    use super::drop_harmless;
    use gitgo_core::{
        ApiLocation, ApiUsage, ByteRange, ChangeKind, ContractPart, Direction, FieldPath,
        FieldSegment, FieldUse, HttpMethod, Impact, Language, MatchConfidence, Point,
        SemanticChange, Severity, Span, Surface, UsageKind,
    };
    use serde_json::json;

    #[test]
    fn outbound_enum_removal_filters_harmless_literal_even_when_arguments_stripped() {
        let src = "stripe.paymentMethods.create({ type: 'card' });\n";
        let key_start = src.find("type").unwrap();
        let key_end = key_start + "type".len();
        let span = Span {
            file: "pay.ts".to_owned(),
            start: Point {
                line: 0,
                column: u32::try_from(key_start).unwrap(),
            },
            end: Point {
                line: 0,
                column: u32::try_from(key_end).unwrap(),
            },
            bytes: ByteRange {
                start: key_start,
                end: key_end,
            },
        };
        let field = FieldUse {
            path: FieldPath::root().child(FieldSegment::Property("type".to_owned())),
            span: span.clone(),
        };
        // Simulate a >64-field call where `matcher.rs` stripped `usage.arguments`.
        let usage = ApiUsage {
            vendor: "stripe".to_owned(),
            kind: UsageKind::Call,
            language: Language::TypeScript,
            span,
            sdk_path: "paymentMethods.create".to_owned(),
            operation: None,
            method: Some(HttpMethod::Post),
            arguments: Vec::new(),
            response_fields: Vec::new(),
        };
        let change = SemanticChange {
            severity: Severity::Breaking,
            direction: Some(Direction::Outbound),
            kind: ChangeKind::EnumValueRemoved {
                value: json!("sofort"),
            },
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Post,
                    path: "/v1/payment_methods".to_owned(),
                    operation_id: None,
                },
                part: ContractPart::RequestBody {
                    media_type: Some("application/x-www-form-urlencoded".to_owned()),
                },
                field_path: FieldPath::root().child(FieldSegment::Property("type".to_owned())),
                schema: None,
            },
            message: "sofort removed".to_owned(),
        };
        let mut impacts = vec![Impact {
            change,
            usage,
            confidence: MatchConfidence::Exact,
            field: Some(field),
        }];
        drop_harmless(&mut impacts, Language::TypeScript, "pay.ts", src);
        assert!(
            impacts.is_empty(),
            "sending literal 'card' must be dropped when only 'sofort' was removed: {impacts:?}"
        );
    }
}
