//! Spans, literal values and name conversions shared by the detectors.

use std::cell::RefCell;
use std::collections::HashMap;

use gitgo_core::{ByteRange, FieldPath, FieldSegment, FieldUse, Point, Span};
use tree_sitter::Node;

use crate::detect::MAX_SEGMENT_BYTES;

/// One file being analysed: its repository-relative path and text.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceFile<'a> {
    pub(crate) path: &'a str,
    pub(crate) src: &'a str,
}

fn point(p: tree_sitter::Point) -> Point {
    Point {
        line: u32::try_from(p.row).unwrap_or(u32::MAX),
        column: u32::try_from(p.column).unwrap_or(u32::MAX),
    }
}

impl<'a> SourceFile<'a> {
    pub(crate) fn text(&self, node: Node<'_>) -> &'a str {
        self.src.get(node.byte_range()).unwrap_or("")
    }

    pub(crate) fn span(&self, node: Node<'_>) -> Span {
        self.span_between(node, node)
    }

    /// From the start of `first` to the end of `last`.
    pub(crate) fn span_between(&self, first: Node<'_>, last: Node<'_>) -> Span {
        Span {
            file: self.path.to_owned(),
            bytes: ByteRange {
                start: first.start_byte(),
                end: last.end_byte(),
            },
            start: point(first.start_position()),
            end: point(last.end_position()),
        }
    }

    pub(crate) fn field(&self, path: FieldPath, node: Node<'_>) -> FieldUse {
        FieldUse {
            path,
            span: self.span(node),
        }
    }

    /// The value of a string literal without interpolation, in either
    /// grammar: TypeScript `string` / plain `template_string`, Python `string`.
    pub(crate) fn string_value(&self, node: Node<'_>) -> Option<String> {
        match node.kind() {
            "string" => {
                let mut value = String::new();
                for i in 0..node.named_child_count() {
                    let child = node.named_child(u32::try_from(i).ok()?)?;
                    match child.kind() {
                        "string_fragment" | "string_content" | "escape_sequence" => {
                            value.push_str(self.text(child));
                        }
                        "string_start" | "string_end" => {}
                        _ => return None,
                    }
                }
                Some(value)
            }
            "template_string" => {
                let mut value = String::new();
                for i in 0..node.named_child_count() {
                    let child = node.named_child(u32::try_from(i).ok()?)?;
                    match child.kind() {
                        "string_fragment" | "escape_sequence" => value.push_str(self.text(child)),
                        _ => return None,
                    }
                }
                Some(value)
            }
            _ => None,
        }
    }
}

/// Named children of a node, in order.
pub(crate) fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

/// All children of a node, in order. Walks a cursor: `Node::child(i)` costs
/// O(i), which adds up to quadratic time on a block with thousands of
/// statements.
pub(crate) fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).collect()
}

/// Every node under `root` (itself included) in document order.
pub(crate) fn preorder(root: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::with_capacity(root.descendant_count());
    let mut cursor = root.walk();
    loop {
        out.push(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return out;
            }
        }
    }
}

/// Each node's parent in one syntax tree, and what was worked out about
/// dead code in it. `Node::parent` searches down from the root on every
/// call, through the children of each level, so a walk up the tree that way
/// costs the square of the depth times the width: 100 nested blocks of 100
/// calls (61 KB) took 50 seconds to analyse. The map is built in one walk
/// and answers each step at once.
#[derive(Debug)]
pub(crate) struct Tree<'t> {
    parents: HashMap<usize, Node<'t>>,
    /// Node id → whether it is code that cannot run ([`Self::is_dead`]).
    dead: RefCell<HashMap<usize, bool>>,
    /// Block id → the end of its first statement that leaves it.
    exits: RefCell<HashMap<usize, usize>>,
    /// Node id → the nearest scope above it ([`Self::scope_above`]).
    scopes: RefCell<HashMap<usize, Option<Node<'t>>>>,
}

impl<'t> Tree<'t> {
    pub(crate) fn new(root: Node<'t>) -> Self {
        let mut parents = HashMap::with_capacity(root.descendant_count());
        let mut above: Vec<Node<'t>> = Vec::new();
        let mut cursor = root.walk();
        'walk: loop {
            let node = cursor.node();
            if let Some(&parent) = above.last() {
                parents.insert(node.id(), parent);
            }
            if cursor.goto_first_child() {
                above.push(node);
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    break 'walk;
                }
                above.pop();
            }
        }
        Self {
            parents,
            dead: RefCell::new(HashMap::new()),
            exits: RefCell::new(HashMap::new()),
            scopes: RefCell::new(HashMap::new()),
        }
    }

    /// The nearest node above `node` that `is_scope` holds for (a function
    /// or the program, by the detector's own rule, always the same one for
    /// one tree). Name lookups go from scope to scope, not node to node, and
    /// each node's answer is worked out once.
    pub(crate) fn scope_above(
        &self,
        node: Node<'t>,
        is_scope: impl Fn(Node<'t>) -> bool,
    ) -> Option<Node<'t>> {
        let mut below = Vec::new();
        let mut current = node;
        let scope = loop {
            if let Some(&known) = self.scopes.borrow().get(&current.id()) {
                break known;
            }
            below.push(current.id());
            match self.parent(current) {
                Some(parent) if is_scope(parent) => break Some(parent),
                Some(parent) => current = parent,
                None => break None,
            }
        };
        let mut known = self.scopes.borrow_mut();
        for id in below {
            known.insert(id, scope);
        }
        scope
    }

    /// The node `node` sits in; `None` at the root.
    pub(crate) fn parent(&self, node: Node<'_>) -> Option<Node<'t>> {
        self.parents.get(&node.id()).copied()
    }

    /// Whether `node` is code that cannot run. `verdict(parent, child)`
    /// says what `child`'s place in `parent` decides: `Some(true)` dead,
    /// `Some(false)` live whatever encloses `parent` (a function, which
    /// may still be called), `None` as `parent` is. Each node is decided
    /// once.
    pub(crate) fn is_dead(
        &self,
        node: Node<'t>,
        verdict: impl Fn(Node<'t>, Node<'t>) -> Option<bool>,
    ) -> bool {
        let mut below = Vec::new();
        let mut current = node;
        let dead = loop {
            if let Some(&known) = self.dead.borrow().get(&current.id()) {
                break known;
            }
            below.push(current.id());
            let Some(parent) = self.parent(current) else {
                break false;
            };
            if let Some(dead) = verdict(parent, current) {
                break dead;
            }
            current = parent;
        };
        let mut known = self.dead.borrow_mut();
        for id in below {
            known.insert(id, dead);
        }
        dead
    }

    /// True when a named child of `block` before `node` satisfies `exits`.
    /// The block's first such child is found once.
    pub(crate) fn after_exit(
        &self,
        block: Node<'t>,
        node: Node<'t>,
        exits: impl Fn(Node<'_>) -> bool,
    ) -> bool {
        let end = *self
            .exits
            .borrow_mut()
            .entry(block.id())
            .or_insert_with(|| {
                let mut cursor = block.walk();
                block
                    .named_children(&mut cursor)
                    .find(|s| exits(*s))
                    .map_or(usize::MAX, |s| s.end_byte())
            });
        node.start_byte() >= end
    }
}

/// How deep a syntax tree nests and the most named children one node has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TreeShape {
    pub(crate) depth: usize,
    pub(crate) width: usize,
}

/// The shape of the tree under `root`, in one cursor walk.
pub(crate) fn tree_shape(root: Node<'_>) -> TreeShape {
    let mut shape = TreeShape {
        depth: 0,
        width: root.named_child_count(),
    };
    let mut cursor = root.walk();
    let mut depth = 0;
    loop {
        if cursor.goto_first_child() {
            depth += 1;
            shape.depth = shape.depth.max(depth);
            shape.width = shape.width.max(cursor.node().named_child_count());
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                shape.width = shape.width.max(cursor.node().named_child_count());
                break;
            }
            if !cursor.goto_parent() {
                return shape;
            }
            depth -= 1;
        }
    }
}

/// True when `node` is the `field` child of `parent`.
pub(crate) fn is_field(parent: Node<'_>, field: &str, node: Node<'_>) -> bool {
    parent.child_by_field_name(field) == Some(node)
}

/// A property segment, its name cut to [`MAX_SEGMENT_BYTES`].
pub(crate) fn prop(name: &str) -> FieldSegment {
    let mut end = name.len().min(MAX_SEGMENT_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    FieldSegment::Property(name[..end].to_owned())
}

/// `paymentIntents` → `payment_intents`; `PaymentIntent` → `payment_intent`;
/// already snake-case names pass through.
pub(crate) fn to_snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            let prev_lower =
                i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
            let next_lower = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
            let prev_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
            if i > 0 && (prev_lower || (prev_upper && next_lower)) && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// English plural of a snake-case resource name, the way Stripe paths spell it.
pub(crate) fn pluralize(word: &str) -> String {
    if word.ends_with('s') && !word.ends_with("ss") {
        return word.to_owned();
    }
    if let Some(stem) = word.strip_suffix('y')
        && !stem.ends_with(['a', 'e', 'i', 'o', 'u'])
    {
        return format!("{stem}ies");
    }
    if word.ends_with("ss") || word.ends_with('x') || word.ends_with("ch") || word.ends_with("sh") {
        return format!("{word}es");
    }
    format!("{word}s")
}

/// Singular of a snake-case plural (`payment_intents` → `payment_intent`).
pub(crate) fn singularize(word: &str) -> String {
    if let Some(stem) = word.strip_suffix("ies") {
        return format!("{stem}y");
    }
    for suffix in ["sses", "xes", "ches", "shes"] {
        if word.ends_with(suffix) {
            return word[..word.len() - 2].to_owned();
        }
    }
    if word.ends_with('s') && !word.ends_with("ss") && !word.ends_with("us") {
        return word[..word.len() - 1].to_owned();
    }
    word.to_owned()
}

/// A Stripe event name such as `payment_intent.succeeded`.
pub(crate) fn is_event_name(value: &str) -> bool {
    let mut parts = 0;
    for part in value.split('.') {
        parts += 1;
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return false;
        }
    }
    parts >= 2 && value.as_bytes()[0].is_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_names() {
        assert_eq!(to_snake("paymentIntents"), "payment_intents");
        assert_eq!(to_snake("PaymentIntent"), "payment_intent");
        assert_eq!(to_snake("billingPortal"), "billing_portal");
        assert_eq!(to_snake("listLineItems"), "list_line_items");
        assert_eq!(to_snake("payment_intents"), "payment_intents");
        assert_eq!(to_snake("SetupIntent"), "setup_intent");
        assert_eq!(to_snake("constructEventAsync"), "construct_event_async");
        assert_eq!(pluralize("payment_intent"), "payment_intents");
        assert_eq!(pluralize("policy"), "policies");
        assert_eq!(pluralize("tax_id"), "tax_ids");
        assert_eq!(pluralize("address"), "addresses");
        assert_eq!(pluralize("charges"), "charges");
        assert_eq!(singularize("payment_intents"), "payment_intent");
        assert_eq!(singularize("policies"), "policy");
        assert_eq!(singularize("balance"), "balance");
        assert_eq!(singularize("addresses"), "address");
        assert_eq!(singularize("charges"), "charge");
    }

    #[test]
    fn recognises_event_names() {
        assert!(is_event_name("payment_intent.succeeded"));
        assert!(is_event_name("customer.subscription.updated"));
        assert!(!is_event_name("succeeded"));
        assert!(!is_event_name("Payment.Succeeded"));
        assert!(!is_event_name("a..b"));
        assert!(!is_event_name("orders/create"));
    }
}
