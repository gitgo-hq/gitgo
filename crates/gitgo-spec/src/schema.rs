//! Schema normalization: folds `OpenAPI` 3.0 and 3.1 dialects into one comparable shape.
//!
//! * `nullable: true`, `type: [T, "null"]`, `anyOf: [T, {type: null}]` and `enum: [.., null]`
//!   all become [`Site::nullable`].
//! * Single-member `allOf`/`anyOf`/`oneOf` wrappers (Stripe's `anyOf: [{$ref}]` +
//!   `nullable`) collapse into the wrapped schema.
//! * Multi-member `allOf` is merged into one shape, once per schema node.
//! * `$ref`s are kept as [`Body::Ref`] so the differ can memoize per component and
//!   terminate on recursive schemas.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ptr;
use std::rc::Rc;

use serde_json::{Map, Value};

use crate::budget::Budget;
use crate::document::{Document, OpenApiVersion};
use crate::error::SpecError;

const MAX_COMPOSITION_DEPTH: usize = 32;
/// String bytes [`values_equal`] compares for one step.
const COMPARED_BYTES_PER_STEP: usize = 64;

/// JSON-schema primitive types, excluding `null` (tracked as [`Site::nullable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct TypeSet(u8);

impl TypeSet {
    const STRING: u8 = 1;
    const NUMBER: u8 = 1 << 1;
    const INTEGER: u8 = 1 << 2;
    const BOOLEAN: u8 = 1 << 3;
    const ARRAY: u8 = 1 << 4;
    const OBJECT: u8 = 1 << 5;

    const NAMES: [(u8, &'static str); 6] = [
        (Self::STRING, "string"),
        (Self::NUMBER, "number"),
        (Self::INTEGER, "integer"),
        (Self::BOOLEAN, "boolean"),
        (Self::ARRAY, "array"),
        (Self::OBJECT, "object"),
    ];

    fn bit(name: &str) -> Option<u8> {
        Self::NAMES
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(bit, _)| *bit)
    }

    fn of_value(value: &Value) -> u8 {
        match value {
            Value::String(_) => Self::STRING,
            Value::Number(n) if n.is_i64() || n.is_u64() => Self::INTEGER,
            Value::Number(_) => Self::NUMBER,
            Value::Bool(_) => Self::BOOLEAN,
            Value::Array(_) => Self::ARRAY,
            Value::Object(_) => Self::OBJECT,
            Value::Null => 0,
        }
    }

    pub(crate) fn names(self) -> Vec<String> {
        Self::NAMES
            .iter()
            .filter(|(bit, _)| self.0 & bit != 0)
            .map(|(_, n)| (*n).to_owned())
            .collect()
    }

    /// Whether a slot typed `self` accepts every value typed `other`.
    /// `number` accepts `integer`.
    pub(crate) fn accepts(self, other: Self) -> bool {
        let mut missing = other.0 & !self.0;
        if self.0 & Self::NUMBER != 0 {
            missing &= !Self::INTEGER;
        }
        missing == 0
    }

    fn intersect(self, other: Self) -> Self {
        let mut bits = self.0 & other.0;
        if self.0 & Self::NUMBER != 0 && other.0 & Self::INTEGER != 0
            || other.0 & Self::NUMBER != 0 && self.0 & Self::INTEGER != 0
        {
            bits |= Self::INTEGER;
        }
        Self(bits)
    }
}

/// Flags that belong to the *usage site* of a schema rather than its structure.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors one independent JSON Schema keyword"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Site {
    pub nullable: bool,
    pub deprecated: bool,
    pub read_only: bool,
    pub write_only: bool,
    /// Stripe `x-expansionResources`: an id string that expands into an object on request.
    pub expandable: bool,
}

impl Site {
    fn from_map(map: &Map<String, Value>) -> Self {
        Self {
            nullable: declares_null(map),
            deprecated: flag(map, "deprecated"),
            read_only: flag(map, "readOnly"),
            write_only: flag(map, "writeOnly"),
            expandable: map.contains_key("x-expansionResources"),
        }
    }

    fn merge(self, other: Self) -> Self {
        Self {
            nullable: self.nullable || other.nullable,
            deprecated: self.deprecated || other.deprecated,
            read_only: self.read_only || other.read_only,
            write_only: self.write_only || other.write_only,
            expandable: self.expandable || other.expandable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Additional<'a> {
    Any,
    Forbidden,
    Schema(&'a Value),
}

/// How a numeric/string constraint narrows the accepted value space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// Smaller is tighter (`maxLength`, `maximum`).
    Upper,
    /// Larger is tighter (`minLength`, `minimum`).
    Lower,
    /// Any change is tighter (`pattern`, `multipleOf`).
    Exact,
}

pub(crate) const CONSTRAINTS: [(&str, Bound); 13] = [
    ("maxLength", Bound::Upper),
    ("minLength", Bound::Lower),
    ("maximum", Bound::Upper),
    ("minimum", Bound::Lower),
    ("exclusiveMaximum", Bound::Upper),
    ("exclusiveMinimum", Bound::Lower),
    ("maxItems", Bound::Upper),
    ("minItems", Bound::Lower),
    ("maxProperties", Bound::Upper),
    ("minProperties", Bound::Lower),
    ("uniqueItems", Bound::Exact),
    ("pattern", Bound::Exact),
    ("multipleOf", Bound::Exact),
];

/// Whether a constraint keyword applies to values of type `bit`.
fn constraint_applies(name: &str, bit: u8) -> bool {
    let types = match name {
        "maxLength" | "minLength" | "pattern" => TypeSet::STRING,
        "maxItems" | "minItems" | "uniqueItems" => TypeSet::ARRAY,
        "maxProperties" | "minProperties" => TypeSet::OBJECT,
        _ => TypeSet::NUMBER | TypeSet::INTEGER,
    };
    types & bit != 0
}

/// Whether a `format` applies to values of type `bit`: the numeric formats
/// to numbers, every other format to strings.
fn format_applies(format: &str, bit: u8) -> bool {
    let types = match format {
        "int32" | "int64" | "float" | "double" => TypeSet::NUMBER | TypeSet::INTEGER,
        _ => TypeSet::STRING,
    };
    types & bit != 0
}

/// The `discriminator` of a union: the property whose value names the branch,
/// and explicit value → schema mappings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Discriminator<'a> {
    pub property_name: Option<&'a str>,
    /// Discriminator value → mapped schema (`#/components/schemas/card` or `card`).
    pub mapping: BTreeMap<&'a str, &'a str>,
}

impl<'a> Discriminator<'a> {
    fn from_value(value: &'a Value) -> Option<Self> {
        let Value::Object(map) = value else {
            return None;
        };
        let mapping = match map.get("mapping") {
            Some(Value::Object(mapping)) => mapping
                .iter()
                .filter_map(|(key, target)| target.as_str().map(|t| (key.as_str(), t)))
                .collect(),
            _ => BTreeMap::new(),
        };
        Some(Self {
            property_name: map.get("propertyName").and_then(Value::as_str),
            mapping,
        })
    }

    /// The components the mapping values point at, by name (the last
    /// segment of `#/components/schemas/card`, or `card` itself).
    pub(crate) fn mapped_names(&self) -> HashSet<&'a str> {
        self.mapping
            .values()
            .inspect(|_| count_mapping_read())
            .filter_map(|target| target.rsplit('/').next())
            .collect()
    }
}

#[cfg(test)]
thread_local! {
    /// Discriminator mapping entries read on this thread, to bound the work.
    pub(crate) static MAPPING_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn count_mapping_read() {
    #[cfg(test)]
    MAPPING_READS.with(|reads| reads.set(reads.get() + 1));
}

/// Structural view of an inline schema.
#[derive(Debug, Clone)]
pub(crate) struct Shape<'a> {
    /// `None` = unconstrained.
    pub types: Option<TypeSet>,
    pub format: Option<&'a str>,
    pub enumeration: Option<Vec<&'a Value>>,
    pub properties: BTreeMap<&'a str, &'a Value>,
    pub required: BTreeSet<&'a str>,
    pub items: Option<&'a Value>,
    pub additional: Additional<'a>,
    /// Non-null `anyOf`/`oneOf` branches (empty when not a union).
    pub variants: Vec<&'a Value>,
    /// The keyword the branches come from (`oneOf` when the schema has one,
    /// else `anyOf`); `None` when not a union.
    pub union_keyword: Option<&'static str>,
    /// Numeric bounds use the 3.1 form: a 3.0 `minimum` with
    /// `exclusiveMinimum: true` is stored as `exclusiveMinimum`.
    pub constraints: BTreeMap<&'static str, &'a Value>,
    pub discriminator: Option<Discriminator<'a>>,
}

impl<'a> Shape<'a> {
    fn any() -> Self {
        Self {
            types: None,
            format: None,
            enumeration: None,
            properties: BTreeMap::new(),
            required: BTreeSet::new(),
            items: None,
            additional: Additional::Any,
            variants: Vec::new(),
            union_keyword: None,
            constraints: BTreeMap::new(),
            discriminator: None,
        }
    }

    fn never() -> Self {
        Self {
            types: Some(TypeSet::default()),
            ..Self::any()
        }
    }

    fn from_map(map: &'a Map<String, Value>, site: &mut Site) -> Self {
        let mut shape = Self::any();
        match map.get("type") {
            Some(Value::String(t)) => {
                let mut set = TypeSet::default();
                if let Some(bit) = TypeSet::bit(t) {
                    set.0 |= bit;
                }
                shape.types = Some(set);
            }
            Some(Value::Array(list)) => {
                let mut set = TypeSet::default();
                for t in list.iter().filter_map(Value::as_str) {
                    if let Some(bit) = TypeSet::bit(t) {
                        set.0 |= bit;
                    }
                }
                shape.types = Some(set);
            }
            _ => {}
        }
        if let Some(Value::Array(values)) = map.get("enum") {
            if values.iter().any(Value::is_null) {
                site.nullable = true;
            }
            shape.enumeration = Some(values.iter().filter(|v| !v.is_null()).collect());
        } else if let Some(value) = map.get("const") {
            if value.is_null() {
                site.nullable = true;
                shape.enumeration = Some(Vec::new());
            } else {
                shape.enumeration = Some(vec![value]);
            }
        }
        shape.format = map.get("format").and_then(Value::as_str);
        if let Some(Value::Object(props)) = map.get("properties") {
            shape.properties = props.iter().map(|(k, v)| (k.as_str(), v)).collect();
        }
        if let Some(Value::Array(required)) = map.get("required") {
            shape.required = required.iter().filter_map(Value::as_str).collect();
        }
        shape.items = map.get("items").filter(|v| v.is_object() || v.is_boolean());
        shape.additional = match map.get("additionalProperties") {
            Some(Value::Bool(false)) => Additional::Forbidden,
            Some(schema @ Value::Object(m)) if !m.is_empty() => Additional::Schema(schema),
            _ => Additional::Any,
        };
        // Every constraint keyword takes a number, a string or a boolean: an
        // array or object there is no constraint, only something to compare.
        for (name, _) in CONSTRAINTS {
            if let Some(value) = map
                .get(name)
                .filter(|v| **v != Value::Bool(false) && !v.is_array() && !v.is_object())
            {
                shape.constraints.insert(name, value);
            }
        }
        // 3.0 marks a bound exclusive with `exclusiveMinimum: true` next to
        // `minimum`; 3.1 gives the bound itself as `exclusiveMinimum`.
        for (inclusive, exclusive) in [
            ("minimum", "exclusiveMinimum"),
            ("maximum", "exclusiveMaximum"),
        ] {
            if shape
                .constraints
                .get(exclusive)
                .is_some_and(|v| v.as_bool() == Some(true))
            {
                shape.constraints.remove(exclusive);
                if let Some(bound) = shape.constraints.remove(inclusive) {
                    shape.constraints.insert(exclusive, bound);
                }
            }
        }
        shape.discriminator = map.get("discriminator").and_then(Discriminator::from_value);
        shape
    }

    /// One shape per type of a multi-type schema (`type: [string, integer]`),
    /// each keeping only the keywords that apply to its type, so the schema
    /// pairs with union branches like `oneOf: [{type: string}, {type: integer}]`.
    /// `None` for unions and for schemas with fewer than two types.
    pub(crate) fn split_types(&self) -> Option<Vec<Self>> {
        let types = self.types?;
        if !self.variants.is_empty() || types.0.count_ones() < 2 {
            return None;
        }
        let parts = TypeSet::NAMES
            .iter()
            .filter(|(bit, _)| types.0 & bit != 0)
            .map(|(bit, _)| self.only_type(*bit))
            .collect();
        Some(parts)
    }

    fn only_type(&self, bit: u8) -> Self {
        let object = bit == TypeSet::OBJECT;
        let single = TypeSet(bit);
        Self {
            types: Some(single),
            format: self.format.filter(|f| format_applies(f, bit)),
            enumeration: self.enumeration.as_ref().map(|values| {
                values
                    .iter()
                    .copied()
                    .filter(|v| single.accepts(TypeSet(TypeSet::of_value(v))))
                    .collect()
            }),
            properties: if object {
                self.properties.clone()
            } else {
                BTreeMap::new()
            },
            required: if object {
                self.required.clone()
            } else {
                BTreeSet::new()
            },
            items: self.items.filter(|_| bit == TypeSet::ARRAY),
            additional: if object {
                self.additional
            } else {
                Additional::Any
            },
            variants: Vec::new(),
            union_keyword: None,
            constraints: self
                .constraints
                .iter()
                .filter(|(name, _)| constraint_applies(name, bit))
                .map(|(name, value)| (*name, *value))
                .collect(),
            discriminator: self.discriminator.clone().filter(|_| object),
        }
    }

    /// Work [`Shape::likeness`] does for this pair, one step per value
    /// compared; it charges values longer than that itself.
    pub(crate) fn likeness_cost(&self, other: &Self) -> usize {
        let values = |s: &Self| s.enumeration.as_ref().map_or(0, Vec::len);
        1 + self.properties.len()
            + self.required.len()
            + self.constraints.len()
            + values(self).saturating_mul(values(other))
    }

    /// How alike two union branches with the same label are: shared required
    /// properties count double, then shared property names, enum values,
    /// identical constraints and format, and item or map value schemas naming
    /// the same component or type. Pairs reordered branches.
    pub(crate) fn likeness(&self, other: &Self, budget: &Budget) -> Result<usize, SpecError> {
        let required = self.required.intersection(&other.required).count();
        let properties = self
            .properties
            .keys()
            .filter(|name| other.properties.contains_key(*name))
            .count();
        let mut values = 0;
        if let (Some(a), Some(b)) = (&self.enumeration, &other.enumeration) {
            for value in a {
                if contains_value(b, value, budget)? {
                    values += 1;
                }
            }
        }
        let mut constraints = 0;
        for (name, value) in &self.constraints {
            if let Some(theirs) = other.constraints.get(name)
                && values_equal(value, theirs, budget)?
            {
                constraints += 1;
            }
        }
        let format = usize::from(self.format.is_some() && self.format == other.format);
        let additional = match (self.additional, other.additional) {
            (Additional::Schema(a), Additional::Schema(b)) => Some((a, b)),
            _ => None,
        };
        let mut children = 0;
        for (a, b) in [self.items.zip(other.items), additional]
            .into_iter()
            .flatten()
        {
            // A shallow look: the same component, or the same type.
            for key in ["$ref", "type"] {
                if let (Some(a), Some(b)) = (a.get(key), b.get(key))
                    && values_equal(a, b, budget)?
                {
                    children += 1;
                }
            }
        }
        Ok(2 * required + properties + values + constraints + format + children)
    }

    fn infer_type(&mut self) {
        if self.types.is_some() || (!self.variants.is_empty() && !self.has_own_structure()) {
            return;
        }
        if !self.properties.is_empty() || self.additional != Additional::Any {
            self.types = Some(TypeSet(TypeSet::OBJECT));
        } else if self.items.is_some() {
            self.types = Some(TypeSet(TypeSet::ARRAY));
        } else if let Some(values) = self.enumeration.as_ref().filter(|v| !v.is_empty()) {
            let bits = values.iter().fold(0, |acc, v| acc | TypeSet::of_value(v));
            self.types = Some(TypeSet(bits));
        }
    }

    /// Entries this shape holds; the cost of building or copying it.
    pub(crate) fn weight(&self) -> usize {
        1 + self.properties.len()
            + self.required.len()
            + self.variants.len()
            + self.constraints.len()
            + self.enumeration.as_ref().map_or(0, Vec::len)
            + self.discriminator.as_ref().map_or(0, |d| d.mapping.len())
    }

    /// Whether a union's own schema describes the value beside its branches
    /// (`{type: object, properties: {..}, oneOf: [..]}`): then it is compared
    /// as the parent of its branches, never as one of them.
    pub(crate) fn has_own_structure(&self) -> bool {
        !self.properties.is_empty()
            || self.items.is_some()
            || self.enumeration.is_some()
            || self.additional != Additional::Any
    }

    /// Merge an `allOf` member into this shape. `branches` holds the
    /// identities of `self.variants`, kept by the caller across members.
    ///
    /// A value must satisfy every member, so enums intersect and the tighter
    /// of two bounds wins. Two schemas for one property, two `items` or two
    /// different `pattern`s cannot be held at once: the first is kept.
    fn absorb(
        &mut self,
        other: &Shape<'a>,
        branches: &mut HashSet<*const Value>,
        budget: &Budget,
    ) -> Result<(), SpecError> {
        for (name, schema) in &other.properties {
            self.properties.entry(name).or_insert(schema);
        }
        self.required.extend(other.required.iter().copied());
        self.types = match (self.types, other.types) {
            (Some(a), Some(b)) => Some(a.intersect(b)),
            (a, b) => a.or(b),
        };
        self.format = self.format.or(other.format);
        if let Some(theirs) = &other.enumeration {
            if let Some(mine) = &mut self.enumeration {
                budget.spend(mine.len().saturating_mul(theirs.len()))?;
                let mut kept = Vec::with_capacity(mine.len());
                for value in mine.iter() {
                    if contains_value(theirs, value, budget)? {
                        kept.push(*value);
                    }
                }
                *mine = kept;
            } else {
                self.enumeration = Some(theirs.clone());
            }
        }
        self.items = self.items.or(other.items);
        if self.additional == Additional::Any {
            self.additional = other.additional;
        }
        // The same branch node reached through two members is one branch.
        for variant in &other.variants {
            if branches.insert(ptr::from_ref(*variant)) {
                self.variants.push(variant);
            }
        }
        if !other.variants.is_empty() {
            self.union_keyword = match (self.union_keyword, other.union_keyword) {
                (Some("oneOf"), _) | (_, Some("oneOf")) => Some("oneOf"),
                (mine, theirs) => mine.or(theirs),
            };
        }
        for (name, bound) in CONSTRAINTS {
            let Some(theirs) = other.constraints.get(name).copied() else {
                continue;
            };
            let Some(mine) = self.constraints.get_mut(name) else {
                self.constraints.insert(name, theirs);
                continue;
            };
            let tighter = match (bound, mine.as_f64(), theirs.as_f64()) {
                (Bound::Upper, Some(m), Some(t)) => t < m,
                (Bound::Lower, Some(m), Some(t)) => t > m,
                _ => false,
            };
            if tighter {
                *mine = theirs;
            }
        }
        Ok(())
    }

    /// Short label naming this schema inside a union (`string`, `object`, `string-enum`).
    pub(crate) fn label(&self) -> String {
        if !self.variants.is_empty() {
            return "union".to_owned();
        }
        let mut label = match self.types {
            Some(t) if t.0 != 0 => t.names().join("|"),
            Some(_) => "never".to_owned(),
            None => "any".to_owned(),
        };
        if self.enumeration.is_some() {
            label.push_str("-enum");
        }
        label
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Body<'a> {
    /// A named component. Its structure is compared lazily, once per component pair.
    Ref {
        name: &'a str,
    },
    Inline(Rc<Shape<'a>>),
}

/// A schema slot after dialect folding.
#[derive(Debug, Clone)]
pub(crate) struct Normalized<'a> {
    pub site: Site,
    pub body: Body<'a>,
    /// Identity of the structural node: the resolved target for refs, the
    /// (possibly unwrapped) schema object otherwise.
    pub node: &'a Value,
}

impl<'a> Normalized<'a> {
    pub(crate) fn ref_name(&self) -> Option<&'a str> {
        match self.body {
            Body::Ref { name } => Some(name),
            Body::Inline(_) => None,
        }
    }

    /// Short union-branch label: component name for refs, type label otherwise.
    pub(crate) fn label(&self) -> String {
        match &self.body {
            Body::Ref { name } => (*name).to_owned(),
            Body::Inline(shape) => shape.label(),
        }
    }
}

/// A merged `allOf` node, kept for the rest of the diff.
#[derive(Debug, Clone)]
struct Merged<'a> {
    site: Site,
    shape: Rc<Shape<'a>>,
}

/// Normalizes the schemas of one document, merging each `allOf` node once.
///
/// Every step is charged to the diff's shared [`Budget`].
#[derive(Debug)]
pub(crate) struct Normalizer<'a> {
    doc: &'a Document,
    budget: &'a Budget,
    merged: RefCell<HashMap<*const Value, Merged<'a>>>,
    /// Composition nodes currently being merged on the active call stack, so
    /// circular `allOf`/`$ref` chains break cleanly instead of hitting the
    /// composition depth error.
    in_progress: RefCell<HashSet<*const Value>>,
}

impl<'a> Normalizer<'a> {
    pub(crate) fn new(doc: &'a Document, budget: &'a Budget) -> Self {
        Self {
            doc,
            budget,
            merged: RefCell::new(HashMap::new()),
            in_progress: RefCell::new(HashSet::new()),
        }
    }

    pub(crate) fn doc(&self) -> &'a Document {
        self.doc
    }

    pub(crate) fn normalize(&self, value: &'a Value) -> Result<Normalized<'a>, SpecError> {
        self.normalize_at(value, 0)
    }

    /// Normalize `value`. An `allOf` node is merged once and then reused, so a
    /// composition costs its distinct nodes, however often they are shared.
    fn normalize_at(&self, value: &'a Value, depth: usize) -> Result<Normalized<'a>, SpecError> {
        self.budget.spend(1)?;
        if depth > MAX_COMPOSITION_DEPTH {
            return Err(SpecError::Invalid {
                pointer: value
                    .get("$ref")
                    .and_then(Value::as_str)
                    .unwrap_or("#")
                    .to_owned(),
                reason: format!(
                    "schema composition nests deeper than {MAX_COMPOSITION_DEPTH} levels"
                ),
            });
        }
        let map = match value {
            Value::Object(map) => map,
            Value::Bool(false) => {
                let normalized = Normalized {
                    site: Site::default(),
                    body: Body::Inline(Rc::new(Shape::never())),
                    node: value,
                };
                return Ok(normalized);
            }
            _ => {
                let normalized = Normalized {
                    site: Site::default(),
                    body: Body::Inline(Rc::new(Shape::any())),
                    node: value,
                };
                return Ok(normalized);
            }
        };
        if let Some(hit) = self.merged.borrow().get(&ptr::from_ref(value)) {
            let normalized = Normalized {
                site: hit.site,
                body: Body::Inline(Rc::clone(&hit.shape)),
                node: value,
            };
            return Ok(normalized);
        }
        let mut site = Site::from_map(map);

        if map.contains_key("$ref") {
            let (target, name) = self.doc.resolve(value)?;
            if let Value::Object(target_map) = target {
                site.nullable |= declares_null(target_map);
            }
            // `OpenAPI` 3.1 applies the keywords beside a `$ref` too (3.0
            // ignores them): `{$ref: Id, maxLength: 20}` is `Id` narrowed.
            if self.doc.version() == OpenApiVersion::V3_1 && has_structure(map) {
                return self.merge(value, map, site, (Vec::new(), None), Some(target), depth);
            }
            let normalized = Normalized {
                site,
                body: Body::Ref {
                    name: name.unwrap_or_default(),
                },
                node: target,
            };
            return Ok(normalized);
        }

        let structural = has_structure(map);
        if let Some(Value::Array(all)) = map.get("allOf")
            && all.len() == 1
            && !structural
            && !map.contains_key("anyOf")
            && !map.contains_key("oneOf")
        {
            let inner = self.normalize_at(&all[0], depth + 1)?;
            let normalized = Normalized {
                site: inner.site.merge(site),
                ..inner
            };
            return Ok(normalized);
        }

        let mut variants = Vec::new();
        let mut keyword = None;
        for key in ["anyOf", "oneOf"] {
            if let Some(Value::Array(list)) = map.get(key) {
                self.budget.spend(list.len())?;
                for branch in list {
                    if is_null_schema(branch) {
                        site.nullable = true;
                    } else {
                        variants.push(branch);
                        keyword = Some(key);
                    }
                }
            }
        }
        if variants.len() == 1 && !structural && !map.contains_key("allOf") {
            let inner = self.normalize_at(variants[0], depth + 1)?;
            let normalized = Normalized {
                site: inner.site.merge(site),
                ..inner
            };
            return Ok(normalized);
        }

        self.merge(value, map, site, (variants, keyword), None, depth)
    }

    /// Build the inline shape of `value`, absorbing its `allOf` members and,
    /// for a 3.1 `$ref` with keywords beside it, the `target` it names.
    /// Such nodes are kept, so each is merged once per document.
    fn merge(
        &self,
        value: &'a Value,
        map: &'a Map<String, Value>,
        mut site: Site,
        (variants, keyword): (Vec<&'a Value>, Option<&'static str>),
        target: Option<&'a Value>,
        depth: usize,
    ) -> Result<Normalized<'a>, SpecError> {
        let mut shape = Shape::from_map(map, &mut site);
        shape.variants = variants;
        shape.union_keyword = keyword;
        self.budget.spend(shape.weight())?;
        let all_of = match map.get("allOf") {
            Some(Value::Array(all)) => Some(all),
            _ => None,
        };
        let key = ptr::from_ref(value);
        if (all_of.is_some() || target.is_some()) && !self.in_progress.borrow_mut().insert(key) {
            return Ok(Normalized {
                site,
                body: Body::Inline(Rc::new(Shape::any())),
                node: value,
            });
        }
        let mut branches: HashSet<*const Value> =
            shape.variants.iter().map(|v| ptr::from_ref(*v)).collect();
        let merge_result = (|| -> Result<(), SpecError> {
            for member in target.into_iter().chain(all_of.into_iter().flatten()) {
                let member_shape = self.inline_shape(member, depth + 1)?;
                self.budget.spend(member_shape.weight())?;
                shape.absorb(&member_shape, &mut branches, self.budget)?;
            }
            Ok(())
        })();
        if all_of.is_some() || target.is_some() {
            self.in_progress.borrow_mut().remove(&key);
        }
        merge_result?;
        shape.infer_type();
        let shape = Rc::new(shape);
        if all_of.is_some() || target.is_some() {
            self.merged.borrow_mut().insert(
                ptr::from_ref(value),
                Merged {
                    site,
                    shape: Rc::clone(&shape),
                },
            );
        }
        let normalized = Normalized {
            site,
            body: Body::Inline(shape),
            node: value,
        };
        Ok(normalized)
    }

    /// Normalize `value`, dereferencing component refs until an inline shape appears.
    fn inline_shape(&self, value: &'a Value, depth: usize) -> Result<Rc<Shape<'a>>, SpecError> {
        let mut normalized = self.normalize_at(value, depth)?;
        let mut hops = depth;
        loop {
            match normalized.body {
                Body::Inline(shape) => return Ok(shape),
                Body::Ref { .. } => {
                    hops += 1;
                    normalized = self.normalize_at(normalized.node, hops)?;
                }
            }
        }
    }
}

/// Whether `values` holds `value`, compared with [`values_equal`].
fn contains_value(values: &[&Value], value: &Value, budget: &Budget) -> Result<bool, SpecError> {
    for candidate in values {
        if values_equal(candidate, value, budget)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `a == b`, charging `budget` for the work past one step: a step per
/// array element or object entry compared, and one per
/// [`COMPARED_BYTES_PER_STEP`] bytes of strings and keys of equal length.
/// Enum and constraint values can be objects of any size that a document
/// compares many times, so their comparisons are paid for as they go: a
/// comparison of two short scalars costs nothing more.
fn values_equal(a: &Value, b: &Value, budget: &Budget) -> Result<bool, SpecError> {
    match (a, b) {
        (Value::String(a), Value::String(b)) => {
            if a.len() == b.len() {
                budget.spend(a.len() / COMPARED_BYTES_PER_STEP)?;
            }
            Ok(a == b)
        }
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (a, b) in a.iter().zip(b) {
                budget.spend(1)?;
                if !values_equal(a, b, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(a), Value::Object(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (key, a) in a {
                budget.spend(1 + key.len() / COMPARED_BYTES_PER_STEP)?;
                match b.get(key) {
                    Some(b) if values_equal(a, b, budget)? => {}
                    _ => return Ok(false),
                }
            }
            Ok(true)
        }
        _ => Ok(a == b),
    }
}

/// readOnly / writeOnly flags of a property schema, looking through one `$ref`.
pub(crate) fn access_flags(doc: &Document, value: &Value) -> (bool, bool) {
    let Value::Object(map) = value else {
        return (false, false);
    };
    let mut read_only = flag(map, "readOnly");
    let mut write_only = flag(map, "writeOnly");
    if map.contains_key("$ref")
        && let Ok((Value::Object(target), _)) = doc.resolve(value)
    {
        read_only |= flag(target, "readOnly");
        write_only |= flag(target, "writeOnly");
    }
    (read_only, write_only)
}

fn flag(map: &Map<String, Value>, key: &str) -> bool {
    map.get(key) == Some(&Value::Bool(true))
}

/// Whether a schema admits `null` in any of the dialects the module header
/// lists: `nullable`, a `null` type, a `null` enum value or `const`, or a
/// `null` branch of `anyOf`/`oneOf`.
fn declares_null(map: &Map<String, Value>) -> bool {
    if flag(map, "nullable") {
        return true;
    }
    let typed = match map.get("type") {
        Some(Value::String(t)) => t == "null",
        Some(Value::Array(list)) => list.iter().any(|t| t == "null"),
        _ => false,
    };
    let listed = match map.get("enum") {
        Some(Value::Array(values)) => values.iter().any(Value::is_null),
        _ => map.get("const").is_some_and(Value::is_null),
    };
    let branch = ["anyOf", "oneOf"].iter().any(
        |key| matches!(map.get(*key), Some(Value::Array(list)) if list.iter().any(is_null_schema)),
    );
    typed || listed || branch
}

/// Keywords that describe the value itself, so a wrapper (`allOf`/`anyOf`/
/// `oneOf` of one schema, or a 3.1 `$ref`) carrying them is not just the
/// schema it wraps.
fn has_structure(map: &Map<String, Value>) -> bool {
    [
        "type",
        "properties",
        "items",
        "additionalProperties",
        "enum",
        "const",
        "required",
        "format",
        "discriminator",
    ]
    .iter()
    .chain(CONSTRAINTS.iter().map(|(name, _)| name))
    .any(|k| map.contains_key(*k))
}

fn is_null_schema(value: &Value) -> bool {
    let Value::Object(map) = value else {
        return false;
    };
    match map.get("type") {
        Some(Value::String(t)) => return t == "null",
        Some(Value::Array(list)) => return list.len() == 1 && list[0] == "null",
        _ => {}
    }
    matches!(map.get("enum"), Some(Value::Array(v)) if v.len() == 1 && v[0].is_null())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Document {
        Document::from_value(json!({
            "openapi": "3.1.0",
            "components": {"schemas": {
                "charge": {"type": "object", "properties": {"id": {"type": "string"}}},
                "nullable_charge": {"type": "object", "nullable": true}
            }}
        }))
        .unwrap()
    }

    fn inline<'a>(n: &'a Normalized<'a>) -> &'a Shape<'a> {
        match &n.body {
            Body::Inline(s) => s.as_ref(),
            Body::Ref { name } => panic!("expected inline shape, got ref {name}"),
        }
    }

    fn unlimited() -> Budget {
        Budget::with_limit(u64::MAX)
    }

    #[test]
    fn nullable_dialects_fold_together() {
        let d = doc();
        let forms = [
            json!({"type": "string", "nullable": true}),
            json!({"type": ["string", "null"]}),
            json!({"anyOf": [{"type": "string"}, {"type": "null"}]}),
            json!({"oneOf": [{"type": "null"}, {"type": "string"}]}),
            json!({"type": "string", "enum": ["a", null]}),
        ];
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        for form in &forms {
            let n = schemas.normalize(form).unwrap();
            assert!(n.site.nullable, "{form} should be nullable");
            assert_eq!(inline(&n).types.unwrap().names(), ["string"], "{form}");
        }
    }

    #[test]
    fn stripe_nullable_ref_wrapper_collapses_to_ref() {
        let d = doc();
        let wrapped = json!({"anyOf": [{"$ref": "#/components/schemas/charge"}], "nullable": true, "description": "x"});
        let target_nullable = json!({"$ref": "#/components/schemas/nullable_charge"});
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let n = schemas.normalize(&wrapped).unwrap();
        assert_eq!(n.ref_name(), Some("charge"));
        assert!(n.site.nullable);
        assert!(schemas.normalize(&target_nullable).unwrap().site.nullable);
    }

    #[test]
    fn all_of_merges_properties_and_required() {
        let d = doc();
        let merged = json!({"allOf": [
            {"$ref": "#/components/schemas/charge"},
            {"type": "object", "required": ["amount"], "properties": {"amount": {"type": "integer"}}}
        ]});
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let n = schemas.normalize(&merged).unwrap();
        let shape = inline(&n);
        assert_eq!(
            shape.properties.keys().copied().collect::<Vec<_>>(),
            ["amount", "id"]
        );
        assert!(shape.required.contains("amount"));
        assert_eq!(shape.types.unwrap().names(), ["object"]);
    }

    #[test]
    fn integer_is_accepted_by_number() {
        let number = TypeSet(TypeSet::NUMBER);
        let integer = TypeSet(TypeSet::INTEGER);
        assert!(number.accepts(integer));
        assert!(!integer.accepts(number));
        assert_eq!(number.intersect(integer), integer);
    }

    #[test]
    fn union_labels_name_components_and_types() {
        let d = doc();
        let charge = json!({"$ref": "#/components/schemas/charge"});
        let string_enum = json!({"type": "string", "enum": [""]});
        let object = json!({"properties": {"a": {}}});
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let label = |value| schemas.normalize(value).unwrap().label();
        assert_eq!(label(&charge), "charge");
        assert_eq!(label(&string_enum), "string-enum");
        assert_eq!(label(&object), "object");
    }

    /// `level0` has `breadth` refs to `level1` in its `allOf`, and so on down to
    /// a leaf with one property per level name.
    fn all_of_tower(levels: usize, breadth: usize) -> Document {
        let mut schemas = serde_json::Map::new();
        for level in 0..levels {
            let member = json!({"$ref": format!("#/components/schemas/level{}", level + 1)});
            schemas.insert(
                format!("level{level}"),
                json!({
                    "allOf": vec![member; breadth],
                    "properties": {format!("own{level}"): {"type": "string"}}
                }),
            );
        }
        schemas.insert(
            format!("level{levels}"),
            json!({"type": "object", "required": ["leaf"], "properties": {"leaf": {"type": "integer"}}}),
        );
        Document::from_value(json!({"openapi": "3.0.0", "components": {"schemas": schemas}}))
            .unwrap()
    }

    #[test]
    fn all_of_members_are_merged_once_per_node() {
        // 8^5 = 32768 schemas when written out.
        let d = all_of_tower(5, 8);
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let root = d.root().pointer("/components/schemas/level0").unwrap();
        let n = schemas.normalize(root).unwrap();
        let shape = inline(&n);
        assert_eq!(
            shape.properties.keys().copied().collect::<Vec<_>>(),
            ["leaf", "own0", "own1", "own2", "own3", "own4"]
        );
        assert!(shape.required.contains("leaf"));
        assert_eq!(shape.types.unwrap().names(), ["object"]);
        assert!(budget.used() < 1_000, "used {} steps", budget.used());
    }

    #[test]
    fn a_huge_composition_costs_its_distinct_nodes() {
        // 8^12 (about 69 billion) schemas when written out; twelve levels of
        // eight shared parents are merged once each.
        let d = all_of_tower(12, 8);
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let root = d.root().pointer("/components/schemas/level0").unwrap();
        let n = schemas.normalize(root).unwrap();
        let shape = inline(&n);
        assert!(shape.properties.contains_key("leaf"));
        assert_eq!(
            shape.properties.len(),
            13,
            "leaf and one own field per level"
        );
        assert!(budget.used() < 2_000, "used {} steps", budget.used());
    }

    /// `{enum: [..]}` with `n` arrays of `len` zeros, each ended by its own
    /// number from `first`: telling any two apart reads every element.
    fn deep_enum(n: usize, len: usize, first: usize) -> Value {
        let values: Vec<Value> = (first..first + n)
            .map(|last| {
                let mut value = vec![json!(0); len];
                value.push(json!(last));
                Value::Array(value)
            })
            .collect();
        json!({ "enum": values })
    }

    fn shape(value: &Value) -> Shape<'_> {
        Shape::from_map(value.as_object().unwrap(), &mut Site::default())
    }

    /// [`Shape::likeness`] after paying [`Shape::likeness_cost`], as the differ calls it.
    fn charged_likeness(a: &Shape<'_>, b: &Shape<'_>, budget: &Budget) -> usize {
        budget.spend(a.likeness_cost(b)).unwrap();
        a.likeness(b, budget).unwrap()
    }

    #[test]
    fn comparing_nested_enum_values_is_charged_by_their_size() {
        let (n, len) = (20, 500);
        let (a, b) = (deep_enum(n, len, 0), deep_enum(n, len, 1000));
        let (a, b) = (shape(&a), shape(&b));
        // Every one of the n * n pairs is compared element by element.
        let compared = u64::try_from(n * n * len).unwrap();

        let budget = unlimited();
        assert_eq!(charged_likeness(&a, &b, &budget), 0);
        assert!(budget.used() >= compared, "{} < {compared}", budget.used());

        let budget = unlimited();
        let mut merged = a.clone();
        merged.absorb(&b, &mut HashSet::new(), &budget).unwrap();
        assert_eq!(merged.enumeration.as_ref().map(Vec::len), Some(0));
        assert!(budget.used() >= compared, "{} < {compared}", budget.used());
    }

    #[test]
    fn non_scalar_values_of_scalar_constraints_are_ignored() {
        let schema = json!({
            "maximum": {"a": [1, 2]},
            "pattern": ["x"],
            "minLength": 3,
            "uniqueItems": true
        });
        let shape = shape(&schema);
        assert_eq!(
            shape.constraints.keys().copied().collect::<Vec<_>>(),
            ["minLength", "uniqueItems"]
        );
    }

    #[test]
    fn circular_all_of_ref_breaks_cycle_without_depth_error() {
        let spec = json!({
            "openapi": "3.0.3",
            "info": { "title": "Cycle", "version": "1" },
            "paths": {},
            "components": {
                "schemas": {
                    "A": {
                        "allOf": [
                            { "$ref": "#/components/schemas/B" },
                            { "type": "object", "properties": { "a": { "type": "string" } } }
                        ]
                    },
                    "B": {
                        "allOf": [
                            { "$ref": "#/components/schemas/A" },
                            { "type": "object", "properties": { "b": { "type": "integer" } } }
                        ]
                    }
                }
            }
        });
        let doc = Document::parse(spec.to_string().as_bytes()).unwrap();
        let budget = Budget::with_limit(100_000);
        let norm = Normalizer::new(&doc, &budget);
        let a = &doc.root()["components"]["schemas"]["A"];
        let res = norm
            .normalize(a)
            .expect("circular allOf should not fail with depth error");
        let Body::Inline(shape) = res.body else {
            panic!("expected inline merged shape");
        };
        assert!(shape.properties.contains_key("a"));
        assert!(shape.properties.contains_key("b"));
    }

    #[test]
    fn repeated_union_branches_merge_into_one() {
        let d = Document::from_value(json!({
            "openapi": "3.0.0",
            "components": {"schemas": {
                "either": {"anyOf": [{"type": "string"}, {"type": "integer"}]}
            }}
        }))
        .unwrap();
        let merged = json!({"allOf": [
            {"$ref": "#/components/schemas/either"},
            {"$ref": "#/components/schemas/either"}
        ]});
        let budget = unlimited();
        let schemas = Normalizer::new(&d, &budget);
        let n = schemas.normalize(&merged).unwrap();
        assert_eq!(inline(&n).variants.len(), 2);
    }
}
