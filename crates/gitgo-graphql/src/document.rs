//! What an executable GraphQL document (a query, mutation, subscription or
//! fragment) uses, as [`FieldPath`]s that [`crate::match_impacts`] resolves
//! against a schema.
//!
//! Path encoding, shared with `gitgo-ast`:
//!
//! * a path starts at an operation, `<query>`, `<mutation>` or
//!   `<subscription>` ([`FieldSegment::Variant`]), or at a fragment that no
//!   operation or other fragment in the same document spreads:
//!   `<fragment><Order>`;
//! * a selected field is a [`FieldSegment::Property`] with its real name
//!   (aliases are dropped): `$<query>.orders.edges.node.id`;
//! * a type condition (`... on Order`, a spread fragment's `on Order`) is
//!   `<Order>`;
//! * an argument follows its field after `<@arg>`: `$<query>.orders<@arg>.first`;
//!   input object fields follow as properties, list items as `[]`, an object
//!   literal itself as `<{}>` and an enum literal as `<=VALUE>`;
//! * a variable value supplied by the calling code starts at `<$TypeName>`,
//!   the variable's declared named type: `$<$ProductInput>.title`.

use std::collections::{HashMap, HashSet};

use gitgo_core::{ByteRange, FieldPath, FieldSegment};

use crate::error::GraphqlError;
use crate::parser::{Definition, Fragment, MAX_DEPTH, Selection, Value, parse_document};

/// Marks the arguments of the field before it.
pub const ARGUMENTS: &str = "@arg";
/// Marks an object literal at the position before it.
pub const OBJECT: &str = "{}";
/// Starts a fragment's own path: `<fragment><Type>`.
pub const FRAGMENT: &str = "fragment";
/// Prefix of an enum literal marker: `<=VALUE>`.
pub const ENUM_PREFIX: char = '=';
/// Prefix of a variable root: `<$TypeName>`.
pub const VARIABLE_PREFIX: char = '$';
/// Marks an object in a variable value the calling code builds that has
/// members this crate cannot see (a spread of an unknown value, a computed
/// key): `$<$ProductInput><...>`. Fields it may lack are not reported.
pub const OPEN_OBJECT: &str = "...";

/// Uses one document may expand to: fragments spread many times can multiply
/// a small document, and this keeps that bounded.
pub const MAX_USES: usize = 50_000;

/// Bytes of field paths one document may build. Each path copies the names
/// of all the fields above it, so a long name over many fields turned about
/// 1 MiB of text (a 900 KB name over 50,000 fields) into 90 GB of paths.
const MAX_PATH_BYTES: usize = 128 << 20;

/// Steps the walk may take whatever the document's size: one per selection
/// and per value it visits, kept or not. A spread that adds nothing (of a
/// fragment being expanded, or of one defined elsewhere) and an item of a
/// scalar list build no path and no use, so neither budget above sees them:
/// 150,000 `...L` inside a fragment spread at 8,000 places was a billion
/// free steps from under 1 MB of text.
const MIN_STEPS: usize = 1_000_000;

/// What `path` holds: its names plus a fixed size per segment.
fn path_bytes(path: &FieldPath) -> usize {
    path.segments()
        .iter()
        .map(|segment| {
            size_of::<FieldSegment>()
                + match segment {
                    FieldSegment::Property(text) | FieldSegment::Variant(text) => text.len(),
                    FieldSegment::Items | FieldSegment::AdditionalProperties => 0,
                }
        })
        .sum()
}

/// What a named thing in a document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UseRole {
    /// A selected field.
    Field,
    /// `... on Type` or a fragment's `on Type`.
    TypeCondition,
    Argument,
    /// A field of an input object literal.
    InputField,
    /// An enum value written as a literal.
    EnumValue,
    /// An input object literal (`{`).
    Object,
}

impl UseRole {
    /// Response-side uses ([`UseRole::Field`], [`UseRole::TypeCondition`])
    /// belong in `ApiUsage::response_fields`, the rest in `arguments`.
    pub const fn is_response(self) -> bool {
        matches!(self, Self::Field | Self::TypeCondition)
    }
}

/// One thing a document names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DocumentUse {
    pub path: FieldPath,
    /// Bytes of the name (or `{`) inside the document text.
    pub range: ByteRange,
    pub role: UseRole,
}

/// Everything [`document_uses`] finds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentUses {
    /// In document order, without repeats.
    pub uses: Vec<DocumentUse>,
    /// Operation variables and their named types (`input` -> `ProductInput`).
    pub variables: Vec<(String, String)>,
}

/// The path of a variable value the calling code supplies, for a variable of
/// named type `type_name`: `$<$ProductInput>`.
pub fn variable_root(type_name: &str) -> FieldPath {
    FieldPath::root().child(FieldSegment::Variant(format!(
        "{VARIABLE_PREFIX}{type_name}"
    )))
}

/// True when `path` uses this module's encoding.
pub fn is_graphql_path(path: &FieldPath) -> bool {
    matches!(
        path.segments().first(),
        Some(FieldSegment::Variant(v)) if v == "query"
            || v == "mutation"
            || v == "subscription"
            || v == FRAGMENT
            || v.starts_with(VARIABLE_PREFIX)
    )
}

/// Parse `text` and list the fields, type conditions, arguments and literals
/// it uses. Fragments spread from an operation are expanded in place; a
/// spread of a fragment defined elsewhere is skipped.
pub fn document_uses(text: &str) -> Result<DocumentUses, GraphqlError> {
    let definitions = parse_document(text)?;
    document_uses_from_definitions(&definitions, text.len())
}

pub(crate) fn document_uses_from_definitions(
    definitions: &[Definition],
    source_len: usize,
) -> Result<DocumentUses, GraphqlError> {
    let mut fragments: HashMap<&str, &Fragment> = HashMap::new();
    let mut from_operations: HashSet<&str> = HashSet::new();
    let mut from_fragments: HashSet<&str> = HashSet::new();
    for definition in definitions {
        match definition {
            Definition::Fragment(f) => {
                fragments.insert(&f.name.text, f);
                collect_spreads(&f.selections, &mut from_fragments);
            }
            Definition::Operation(op) => collect_spreads(&op.selections, &mut from_operations),
            Definition::Type(_) | Definition::Schema(_) | Definition::DirectiveDef => {
                return Err(GraphqlError::document(
                    "expected operations or fragments, found a type definition",
                ));
            }
        }
    }
    // Fragments an operation reaches are expanded there. Of the others, the
    // ones no fragment spreads are walked on their own (expanding what they
    // spread), then whatever is left: fragments that only spread each other.
    let mut covered: HashSet<&str> = HashSet::new();
    for name in from_operations {
        reach(name, &fragments, &mut covered);
    }
    let mut roots: HashSet<&str> = HashSet::new();
    for pass in [false, true] {
        for definition in definitions {
            if let Definition::Fragment(f) = definition {
                let name = f.name.text.as_str();
                if !covered.contains(name) && (pass || !from_fragments.contains(name)) {
                    roots.insert(name);
                    reach(name, &fragments, &mut covered);
                }
            }
        }
    }
    let mut walker = Walker {
        fragments: &fragments,
        out: DocumentUses::default(),
        seen: HashSet::new(),
        active: Vec::new(),
        expanded: HashSet::new(),
        depth: 0,
        path_bytes: 0,
        steps_left: source_len.max(MIN_STEPS),
        steps: source_len.max(MIN_STEPS),
    };
    for definition in definitions {
        match definition {
            Definition::Operation(op) => {
                let root = FieldPath::root().child(FieldSegment::Variant(op.kind.as_str().into()));
                for variable in &op.variables {
                    walker
                        .out
                        .variables
                        .push((variable.name.text.clone(), variable.ty.named().to_owned()));
                }
                walker.selections(&root, &op.selections)?;
            }
            Definition::Fragment(f) if roots.contains(f.name.text.as_str()) => {
                let root = FieldPath::root()
                    .child(FieldSegment::Variant(FRAGMENT.into()))
                    .child(FieldSegment::Variant(f.on.text.clone()));
                walker.push(root.clone(), f.on.start, f.on.end(), UseRole::TypeCondition)?;
                walker.active.push(&f.name.text);
                walker.selections(&root, &f.selections)?;
                walker.active.pop();
            }
            _ => {}
        }
    }
    Ok(walker.out)
}

/// Mark `name` and every fragment it spreads, directly or not, as covered.
fn reach<'d>(
    name: &'d str,
    fragments: &HashMap<&'d str, &'d Fragment>,
    covered: &mut HashSet<&'d str>,
) {
    let mut stack = vec![name];
    while let Some(name) = stack.pop() {
        if covered.insert(name)
            && let Some(f) = fragments.get(name)
        {
            let mut next = HashSet::new();
            collect_spreads(&f.selections, &mut next);
            stack.extend(next);
        }
    }
}

fn collect_spreads<'d>(selections: &'d [Selection], out: &mut HashSet<&'d str>) {
    for selection in selections {
        match selection {
            Selection::Field { selections, .. } | Selection::Inline { selections, .. } => {
                collect_spreads(selections, out);
            }
            Selection::Spread(name) => {
                out.insert(&name.text);
            }
        }
    }
}

struct Walker<'d> {
    fragments: &'d HashMap<&'d str, &'d Fragment>,
    out: DocumentUses,
    seen: HashSet<(FieldPath, ByteRange)>,
    /// Fragments being expanded, to stop cycles.
    active: Vec<&'d str>,
    /// Fragments already expanded at a path: a second spread there adds
    /// nothing, and walking it again would make `...F ...F` chains
    /// exponential.
    expanded: HashSet<(&'d str, FieldPath)>,
    /// Selection sets being walked, fragments included.
    depth: usize,
    /// Bytes of every path built so far, kept or not (see [`MAX_PATH_BYTES`]).
    path_bytes: usize,
    /// Steps the walk may still take (see [`MIN_STEPS`]).
    steps_left: usize,
    /// The walk's step limit: one per byte of the document, at least
    /// [`MIN_STEPS`].
    steps: usize,
}

impl<'d> Walker<'d> {
    /// Count one selection or value against the step limit.
    fn step(&mut self) -> Result<(), GraphqlError> {
        match self.steps_left.checked_sub(1) {
            Some(left) => {
                self.steps_left = left;
                Ok(())
            }
            None => Err(GraphqlError::document(format!(
                "walking the document takes more than {} steps, the limit for its size \
                 (one per byte, at least {MIN_STEPS})",
                self.steps
            ))),
        }
    }

    /// `base` with `segment` added, counted against [`MAX_PATH_BYTES`].
    fn child(
        &mut self,
        base: &FieldPath,
        segment: FieldSegment,
    ) -> Result<FieldPath, GraphqlError> {
        let path = base.child(segment);
        self.path_bytes = self.path_bytes.saturating_add(path_bytes(&path));
        if self.path_bytes > MAX_PATH_BYTES {
            return Err(GraphqlError::document(format!(
                "the document's field paths add up to more than {} MiB",
                MAX_PATH_BYTES >> 20
            )));
        }
        Ok(path)
    }

    fn push(
        &mut self,
        path: FieldPath,
        start: usize,
        end: usize,
        role: UseRole,
    ) -> Result<(), GraphqlError> {
        let range = ByteRange { start, end };
        if self.seen.insert((path.clone(), range)) {
            if self.out.uses.len() >= MAX_USES {
                return Err(GraphqlError::document(format!(
                    "the document expands to more than {MAX_USES} uses"
                )));
            }
            self.out.uses.push(DocumentUse { path, range, role });
        }
        Ok(())
    }

    fn selections(
        &mut self,
        base: &FieldPath,
        selections: &'d [Selection],
    ) -> Result<(), GraphqlError> {
        if self.depth >= MAX_DEPTH {
            return Err(GraphqlError::document(format!(
                "selections nest more than {MAX_DEPTH} levels deep, fragments included"
            )));
        }
        self.depth += 1;
        let walked = self.walk(base, selections);
        self.depth -= 1;
        walked
    }

    fn walk(&mut self, base: &FieldPath, selections: &'d [Selection]) -> Result<(), GraphqlError> {
        for selection in selections {
            self.step()?;
            match selection {
                Selection::Field {
                    name,
                    args,
                    selections,
                } => {
                    let path = self.child(base, FieldSegment::Property(name.text.clone()))?;
                    self.push(path.clone(), name.start, name.end(), UseRole::Field)?;
                    if !args.is_empty() {
                        let args_base =
                            self.child(&path, FieldSegment::Variant(ARGUMENTS.into()))?;
                        for (arg, value) in args {
                            let arg_path =
                                self.child(&args_base, FieldSegment::Property(arg.text.clone()))?;
                            self.push(arg_path.clone(), arg.start, arg.end(), UseRole::Argument)?;
                            self.value(&arg_path, value)?;
                        }
                    }
                    self.selections(&path, selections)?;
                }
                Selection::Inline { on, selections } => match on {
                    Some(on) => {
                        let path = self.child(base, FieldSegment::Variant(on.text.clone()))?;
                        self.push(path.clone(), on.start, on.end(), UseRole::TypeCondition)?;
                        self.selections(&path, selections)?;
                    }
                    None => self.selections(base, selections)?,
                },
                Selection::Spread(name) => {
                    let Some(fragment) = self.fragments.get(name.text.as_str()).copied() else {
                        continue;
                    };
                    if self.active.contains(&fragment.name.text.as_str()) {
                        continue;
                    }
                    let path = self.child(base, FieldSegment::Variant(fragment.on.text.clone()))?;
                    self.push(
                        path.clone(),
                        fragment.on.start,
                        fragment.on.end(),
                        UseRole::TypeCondition,
                    )?;
                    if !self
                        .expanded
                        .insert((fragment.name.text.as_str(), path.clone()))
                    {
                        continue;
                    }
                    self.active.push(&fragment.name.text);
                    self.selections(&path, &fragment.selections)?;
                    self.active.pop();
                }
            }
        }
        Ok(())
    }

    fn value(&mut self, base: &FieldPath, value: &'d Value) -> Result<(), GraphqlError> {
        self.step()?;
        match value {
            Value::Object(fields, start) => {
                let object = self.child(base, FieldSegment::Variant(OBJECT.into()))?;
                self.push(object, *start, start + 1, UseRole::Object)?;
                for (name, item) in fields {
                    let path = self.child(base, FieldSegment::Property(name.text.clone()))?;
                    self.push(path.clone(), name.start, name.end(), UseRole::InputField)?;
                    self.value(&path, item)?;
                }
            }
            Value::List(items) => {
                let path = self.child(base, FieldSegment::Items)?;
                for item in items {
                    self.value(&path, item)?;
                }
            }
            Value::Enum(name) => {
                let path = self.child(
                    base,
                    FieldSegment::Variant(format!("{ENUM_PREFIX}{}", name.text)),
                )?;
                self.push(path, name.start, name.end(), UseRole::EnumValue)?;
            }
            Value::Variable(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::String(_)
            | Value::Boolean(_)
            | Value::Null => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use pretty_assertions::assert_eq;

    fn listed(text: &str) -> Vec<String> {
        document_uses(text)
            .unwrap()
            .uses
            .iter()
            .map(|u| {
                format!(
                    "{} {:?} {}",
                    u.path,
                    u.role,
                    u.range.slice(text).unwrap_or("?")
                )
            })
            .collect()
    }

    #[test]
    fn fields_arguments_literals_and_fragments() {
        let text = r#"#graphql
          query Orders($q: String, $input: ProductInput!) {
            list: orders(first: 10, sortKey: CREATED_AT, query: $q) {
              edges { node { id ...Money ... on Order { name } } }
            }
            productCreate(input: { title: "x", status: ACTIVE, tags: [{ k: V }] }) { product { id } }
          }
          fragment Money on Order { total }
          fragment Unused on Product { title }
        "#;
        assert_eq!(
            listed(text),
            [
                "$<query>.orders Field orders",
                "$<query>.orders<@arg>.first Argument first",
                "$<query>.orders<@arg>.sortKey Argument sortKey",
                "$<query>.orders<@arg>.sortKey<=CREATED_AT> EnumValue CREATED_AT",
                "$<query>.orders<@arg>.query Argument query",
                "$<query>.orders.edges Field edges",
                "$<query>.orders.edges.node Field node",
                "$<query>.orders.edges.node.id Field id",
                "$<query>.orders.edges.node<Order> TypeCondition Order",
                "$<query>.orders.edges.node<Order>.total Field total",
                "$<query>.orders.edges.node<Order> TypeCondition Order",
                "$<query>.orders.edges.node<Order>.name Field name",
                "$<query>.productCreate Field productCreate",
                "$<query>.productCreate<@arg>.input Argument input",
                "$<query>.productCreate<@arg>.input<{}> Object {",
                "$<query>.productCreate<@arg>.input.title InputField title",
                "$<query>.productCreate<@arg>.input.status InputField status",
                "$<query>.productCreate<@arg>.input.status<=ACTIVE> EnumValue ACTIVE",
                "$<query>.productCreate<@arg>.input.tags InputField tags",
                "$<query>.productCreate<@arg>.input.tags[]<{}> Object {",
                "$<query>.productCreate<@arg>.input.tags[].k InputField k",
                "$<query>.productCreate<@arg>.input.tags[].k<=V> EnumValue V",
                "$<query>.productCreate.product Field product",
                "$<query>.productCreate.product.id Field id",
                "$<fragment><Product> TypeCondition Product",
                "$<fragment><Product>.title Field title",
            ]
        );
        let uses = document_uses(text).unwrap();
        assert_eq!(
            uses.variables,
            [
                ("q".to_owned(), "String".to_owned()),
                ("input".to_owned(), "ProductInput".to_owned())
            ]
        );
        assert!(uses.uses.iter().all(|u| is_graphql_path(&u.path)));
        assert_eq!(
            variable_root("ProductInput").to_string(),
            "$<$ProductInput>"
        );
    }

    #[test]
    fn cycles_and_blowups_are_bounded() {
        let cyclic =
            "query { a { ...F } } fragment F on A { b { ...G } } fragment G on B { a { ...F } }";
        assert!(document_uses(cyclic).is_ok());
        // A fragment that only another fragment spreads is expanded there,
        // not walked again on its own.
        let paths: Vec<String> =
            document_uses("fragment A on P { a { ...B } } fragment B on Q { y }")
                .unwrap()
                .uses
                .iter()
                .map(|u| u.path.to_string())
                .collect();
        assert!(
            paths.contains(&"$<fragment><P>.a<Q>.y".to_owned()),
            "{paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.starts_with("$<fragment><Q>")),
            "{paths:?}"
        );
        // Each level doubles the expansion: 2^20 uses without the cap.
        let mut text = String::from("query { ...F0 }\n");
        for i in 0..20 {
            writeln!(
                text,
                "fragment F{i} on Query {{ a{i}: x {{ ...F{n} }} b{i}: y {{ ...F{n} }} }}",
                n = i + 1
            )
            .unwrap();
        }
        text.push_str("fragment F20 on Query { z }\n");
        let error = document_uses(&text).unwrap_err().to_string();
        assert!(error.contains("more than 50000 uses"), "{error}");
        assert!(document_uses("type A { x: Int }").is_err());

        // The same fragment twice at the same place: 2^40 walks without the
        // memo, 40 levels of uses with it.
        let mut text = String::from("query { ...F0 }\n");
        for i in 0..40 {
            writeln!(
                text,
                "fragment F{i} on Query {{ ...F{n} ...F{n} }}",
                n = i + 1
            )
            .unwrap();
        }
        text.push_str("fragment F40 on Query { x }\n");
        assert_eq!(document_uses(&text).unwrap().uses.len(), 42);

        // A chain of spreads deeper than the parser's nesting limit.
        let mut text = String::from("query { ...F0 }\n");
        for i in 0..20_000 {
            writeln!(text, "fragment F{i} on Query {{ ...F{} }}", i + 1).unwrap();
        }
        text.push_str("fragment F20000 on Query { x }\n");
        let error = document_uses(&text).unwrap_err().to_string();
        assert!(error.contains("more than 128 levels"), "{error}");
    }

    /// `fragment L` holds `body` and is spread under 8,000 differently named
    /// fields, so it is expanded 8,000 times: 16,000 to 24,000 uses, under
    /// [`MAX_USES`], with short paths.
    fn spread_everywhere(body: &str) -> String {
        let mut text = String::from("query {");
        for i in 0..8_000 {
            write!(text, " f{i} {{ ...L }}").unwrap();
        }
        writeln!(text, " }}\nfragment L on X {{ {body} }}").unwrap();
        text
    }

    fn refused_quickly(text: &str) {
        let started = std::time::Instant::now();
        let error = document_uses(text).unwrap_err().to_string();
        let elapsed = started.elapsed();
        assert!(
            error.contains("walking the document takes more than 1000000 steps"),
            "{error}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "took {elapsed:?}"
        );
    }

    #[test]
    fn spreads_of_an_active_fragment_cost_steps() {
        // Each of the 8,000 expansions of `L` met 150,000 spreads of `L`
        // itself, skipped as a cycle: 1.2 billion steps.
        refused_quickly(&spread_everywhere(&"...L ".repeat(150_000)));
    }

    #[test]
    fn spreads_of_an_undefined_fragment_cost_steps() {
        refused_quickly(&spread_everywhere(&"...U ".repeat(150_000)));
    }

    #[test]
    fn scalar_list_items_cost_steps() {
        let items = "1,".repeat(150_000);
        refused_quickly(&spread_everywhere(&format!("y(a: [{items}])")));
    }

    #[test]
    fn spreads_and_list_items_within_the_step_limit_are_walked() {
        // A fragment defined elsewhere, spread 100 times, and a list of 1,000
        // items under 100 fields: about 200,000 steps.
        let mut text = String::from("query {");
        for i in 0..100 {
            write!(
                text,
                " f{i}(ids: [{}]) {{ ...Elsewhere }}",
                "1,".repeat(1_000)
            )
            .unwrap();
        }
        text.push_str(" }");
        let uses = document_uses(&text).unwrap();
        assert_eq!(uses.uses.len(), 200);
    }

    #[test]
    fn long_names_above_many_fields_hit_the_path_budget() {
        // Every use copies the 4 KB name above it, and `seen` copies it again:
        // 40,000 fields (under MAX_USES) in about 84 KB of text would hold
        // over 300 MB of paths. A 900 KB name over 50,000 fields was 90 GB.
        let text = format!(
            "query {{ {} {{ {} }} }}",
            "n".repeat(4096),
            "a ".repeat(40_000)
        );
        let error = document_uses(&text).unwrap_err().to_string();
        assert!(error.contains("field paths add up to more than"), "{error}");

        // Paths built and dropped count too: each list level in an argument
        // copies the path above it, here a 1 MiB name 100 times per argument.
        let lists = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        let text = format!(
            "query {{ {}(a: {lists}, b: {lists}, c: {lists}) }}",
            "n".repeat(1 << 20)
        );
        let started = std::time::Instant::now();
        let error = document_uses(&text).unwrap_err().to_string();
        let elapsed = started.elapsed();
        assert!(error.contains("field paths add up to more than"), "{error}");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "took {elapsed:?}"
        );
    }
}
