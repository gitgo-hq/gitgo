//! The breaking-change engine.
//!
//! Operations are matched by `(method, normalized path)`. Schemas are compared
//! per *component pair*: the structural diff of two schema nodes is computed once
//! (memoized on node identity and data direction) and records references to child
//! components as edges. Each operation then walks the component graph breadth-first
//! from its body/parameter roots, so every change is reported against every
//! operation it affects, on the shortest field path, and recursive schemas terminate.
//! A change several components inherit through `allOf` is reported once per
//! root, and the walk skips pairs whose reachable changes are all reported, so
//! its cost tracks distinct pairs rather than roots times reachable pairs.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ptr;
use std::rc::Rc;

use gitgo_core::{
    ApiLocation, ChangeKind, ContractPart, Direction, FieldPath, FieldSegment, HttpMethod,
    SemanticChange, Severity, SpecDiff, Surface,
};
use serde_json::Value;

use crate::budget::Budget;
use crate::document::Document;
use crate::error::SpecError;
use crate::message::describe;
use crate::schema::{
    self, Additional, Body, Bound, CONSTRAINTS, Discriminator, Normalized, Normalizer, Shape, Site,
};
use crate::surface::{self, OperationEntry, OperationKey, Operations, ResponseEntry, Unreadable};

/// Tuning knobs for [`diff_documents`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    /// Descend into Stripe expandable references (`x-expansionResources`).
    ///
    /// Off by default: an expandable field is an id string unless the caller
    /// passes `expand[]`, and changes inside the expanded resource are already
    /// reported on the endpoints that return it directly.
    pub follow_expansions: bool,
    /// Keep [`Severity::Info`] changes (additions, relaxations) in the output.
    pub include_info: bool,
    /// Maximum component hops below an operation root; `None` is unlimited.
    pub max_component_depth: Option<usize>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            follow_expansions: false,
            include_info: true,
            max_component_depth: None,
        }
    }
}

/// Compare two API descriptions and classify every contract change.
///
/// There is no fixed cap on document size or on the number of changes. Work,
/// and the memory the reported changes hold, are bounded in proportion to the
/// size of the two documents (see `Budget`), which only a document built to
/// amplify (a few kilobytes standing for millions of schemas) can exceed; it
/// then gets [`SpecError::Invalid`] instead of a partial diff.
pub fn diff_documents(
    old: &Document,
    new: &Document,
    options: &DiffOptions,
) -> Result<SpecDiff, SpecError> {
    let budget = Budget::for_documents(old, new);
    diff_with_budget(old, new, options, &budget)
}

fn diff_with_budget(
    old: &Document,
    new: &Document,
    options: &DiffOptions,
    budget: &Budget,
) -> Result<SpecDiff, SpecError> {
    let engine = Engine {
        cmp: Comparer {
            old: Normalizer::new(old, budget),
            new: Normalizer::new(new, budget),
            budget,
        },
        options: *options,
        memo: HashMap::new(),
        origins: HashMap::new(),
        closures: HashMap::new(),
        out: Vec::new(),
    };
    let changes = engine.run()?;
    Ok(SpecDiff {
        title: new.title().or_else(|| old.title()).map(str::to_owned),
        from_version: old.api_version().to_owned(),
        to_version: new.api_version().to_owned(),
        changes,
    })
}

const fn by_direction(dir: Direction, outbound: Severity, inbound: Severity) -> Severity {
    match dir {
        Direction::Outbound => outbound,
        Direction::Inbound => inbound,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PairKey {
    old: *const Value,
    new: *const Value,
    dir: Direction,
}

/// The pair of schema nodes a change was found at: a property's own schemas,
/// or the nodes of the pair, item or branch being compared. Null on the side
/// that lacks the node.
type NodePair = (*const Value, *const Value);

#[derive(Debug)]
struct LocalChange {
    path: FieldPath,
    kind: ChangeKind,
    severity: Severity,
    site: NodePair,
}

#[derive(Debug)]
struct Edge<'a> {
    path: FieldPath,
    old: &'a Value,
    new: &'a Value,
    name: Option<&'a str>,
    expandable: bool,
}

#[derive(Debug, Default)]
struct PairDiff<'a> {
    changes: Vec<LocalChange>,
    edges: Vec<Edge<'a>>,
    /// Per change: its [`Origin`] id, or `None` when the options drop it.
    origins: Vec<Option<u32>>,
}

/// Identity of a change independent of the pair it was found in: where it
/// sits (node pair and path below the pair) and what it is. Components that
/// inherit one schema through `allOf` each report its changes from the same
/// nodes, and an operation that reaches several of them gets each once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Origin {
    site: NodePair,
    path: FieldPath,
    code: &'static str,
    /// Position among the pair's changes with the same site, path and code.
    ordinal: u32,
}

#[derive(Debug)]
struct PairCx<'a> {
    dir: Direction,
    diff: PairDiff<'a>,
    budget: &'a Budget,
    /// Inline shape pairs being compared on the current recursion path.
    inline: Vec<(*const Value, *const Value)>,
    /// Nodes the changes pushed now are found at.
    site: NodePair,
}

/// Inline shapes compared by direct recursion before the rest of the pair is
/// handed to the breadth-first walk (which is iterative and visits each pair
/// once). A merged `allOf` can contain itself through a property, and inline
/// nesting is otherwise as deep as the document.
const MAX_INLINE_DEPTH: usize = 32;

impl<'a> PairCx<'a> {
    fn new(dir: Direction, budget: &'a Budget, site: NodePair) -> Self {
        Self {
            dir,
            diff: PairDiff::default(),
            budget,
            inline: Vec::new(),
            site,
        }
    }

    fn push(&mut self, path: &FieldPath, kind: ChangeKind, outbound: Severity, inbound: Severity) {
        self.diff.changes.push(LocalChange {
            path: path.clone(),
            kind,
            severity: by_direction(self.dir, outbound, inbound),
            site: self.site,
        });
    }

    /// Run `f` with changes attributed to `site`.
    fn at<T>(&mut self, site: NodePair, f: impl FnOnce(&mut Self) -> T) -> T {
        let outer = std::mem::replace(&mut self.site, site);
        let result = f(self);
        self.site = outer;
        result
    }

    /// Whether a property with these access flags is invisible in this direction.
    fn ignores(&self, (read_only, write_only): (bool, bool)) -> bool {
        match self.dir {
            Direction::Outbound => read_only,
            Direction::Inbound => write_only,
        }
    }
}

struct Comparer<'a> {
    old: Normalizer<'a>,
    new: Normalizer<'a>,
    budget: &'a Budget,
}

impl<'a> Comparer<'a> {
    fn compare(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        old: &Normalized<'a>,
        new: &Normalized<'a>,
        expandable: bool,
    ) -> Result<(), SpecError> {
        compare_site(cx, path, old.site, new.site);
        self.compare_bodies(cx, path, old, new, expandable)
    }

    fn compare_bodies(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        old: &Normalized<'a>,
        new: &Normalized<'a>,
        expandable: bool,
    ) -> Result<(), SpecError> {
        let expandable = expandable || old.site.expandable || new.site.expandable;
        if let (Body::Inline(a), Body::Inline(b)) = (&old.body, &new.body) {
            let key = (ptr::from_ref(old.node), ptr::from_ref(new.node));
            // On a cycle, or past MAX_INLINE_DEPTH, record an edge instead.
            if cx.inline.len() < MAX_INLINE_DEPTH && !cx.inline.contains(&key) {
                cx.inline.push(key);
                let compared =
                    self.compare_shapes(cx, path, (old.node, a), (new.node, b), expandable);
                cx.inline.pop();
                return compared;
            }
        }
        cx.diff.edges.push(Edge {
            path: path.clone(),
            old: old.node,
            new: new.node,
            name: new.ref_name().or_else(|| old.ref_name()),
            expandable,
        });
        Ok(())
    }

    fn compare_shapes(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        (old_node, a): (&'a Value, &Rc<Shape<'a>>),
        (new_node, b): (&'a Value, &Rc<Shape<'a>>),
        expandable: bool,
    ) -> Result<(), SpecError> {
        let (old_union, new_union) = (!a.variants.is_empty(), !b.variants.is_empty());
        if old_union || new_union {
            // A side without branches is one branch of the other side's union
            // (`string` → `anyOf[string, $ref customer]`), unless that union
            // has object or array content of its own beside its branches.
            let union = if old_union { a } else { b };
            if old_union != new_union && !union.has_own_structure() {
                let (old, new) = ((old_node, a), (new_node, b));
                return self.compare_variants(cx, path, old, new, (expandable, true));
            }
        } else {
            compare_discriminator(cx, path, (a, &[]), (b, &[]))?;
        }
        // The schema's own keywords hold for every branch, so they are
        // compared first, then the branches.
        compare_types(cx, path, a, b);
        compare_format(cx, path, a.format, b.format);
        compare_enum(cx, path, a, b)?;
        compare_constraints(cx, path, a, b)?;
        self.compare_properties(cx, path, a, b)?;
        if let (Some(old_items), Some(new_items)) = (a.items, b.items) {
            let o = self.old.normalize(old_items)?;
            let n = self.new.normalize(new_items)?;
            let site = (ptr::from_ref(old_items), ptr::from_ref(new_items));
            cx.at(site, |cx| {
                self.compare(cx, &path.child(FieldSegment::Items), &o, &n, false)
            })?;
        }
        self.compare_additional(cx, path, a.additional, b.additional)?;
        if old_union || new_union {
            let (old, new) = ((old_node, a), (new_node, b));
            self.compare_variants(cx, path, old, new, (expandable, false))?;
        }
        Ok(())
    }

    fn compare_properties(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        a: &Shape<'a>,
        b: &Shape<'a>,
    ) -> Result<(), SpecError> {
        for (name, old_schema) in &a.properties {
            let old_access = schema::access_flags(self.old.doc(), old_schema);
            let Some(new_schema) = b.properties.get(name) else {
                if !cx.ignores(old_access) {
                    let child = path.child(FieldSegment::Property((*name).to_owned()));
                    cx.at((ptr::from_ref(*old_schema), ptr::null()), |cx| {
                        cx.push(
                            &child,
                            ChangeKind::PropertyRemoved,
                            Severity::Breaking,
                            Severity::Breaking,
                        );
                    });
                }
                continue;
            };
            let new_access = schema::access_flags(self.new.doc(), new_schema);
            if cx.ignores(old_access) && cx.ignores(new_access) {
                continue;
            }
            let child = path.child(FieldSegment::Property((*name).to_owned()));
            let (was_required, is_required) =
                (a.required.contains(name), b.required.contains(name));
            let site = (ptr::from_ref(*old_schema), ptr::from_ref(*new_schema));
            cx.at(site, |cx| {
                if !was_required && is_required && !cx.ignores(new_access) {
                    cx.push(
                        &child,
                        ChangeKind::PropertyBecameRequired,
                        Severity::Breaking,
                        Severity::Info,
                    );
                }
                if was_required && !is_required {
                    cx.push(
                        &child,
                        ChangeKind::PropertyBecameOptional,
                        Severity::Info,
                        Severity::Breaking,
                    );
                }
                let o = self.old.normalize(old_schema)?;
                let n = self.new.normalize(new_schema)?;
                self.compare(cx, &child, &o, &n, false)
            })?;
        }
        for (name, new_schema) in &b.properties {
            if a.properties.contains_key(name)
                || cx.ignores(schema::access_flags(self.new.doc(), new_schema))
            {
                continue;
            }
            let required = b.required.contains(name);
            let outbound = if required {
                Severity::Breaking
            } else {
                Severity::Info
            };
            let child = path.child(FieldSegment::Property((*name).to_owned()));
            cx.at((ptr::null(), ptr::from_ref(*new_schema)), |cx| {
                cx.push(
                    &child,
                    ChangeKind::PropertyAdded { required },
                    outbound,
                    Severity::Info,
                );
            });
        }
        // `required` may name a property neither side declares under
        // `properties` (one a branch, `allOf` member or undeclared extra
        // carries); it binds all the same.
        let undeclared =
            |name: &str| !a.properties.contains_key(name) && !b.properties.contains_key(name);
        for name in b.required.difference(&a.required).filter(|n| undeclared(n)) {
            let child = path.child(FieldSegment::Property((*name).to_owned()));
            cx.push(
                &child,
                ChangeKind::PropertyBecameRequired,
                Severity::Breaking,
                Severity::Info,
            );
        }
        for name in a.required.difference(&b.required).filter(|n| undeclared(n)) {
            let child = path.child(FieldSegment::Property((*name).to_owned()));
            cx.push(
                &child,
                ChangeKind::PropertyBecameOptional,
                Severity::Info,
                Severity::Breaking,
            );
        }
        Ok(())
    }

    fn compare_additional(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        old: Additional<'a>,
        new: Additional<'a>,
    ) -> Result<(), SpecError> {
        let relaxed = |cx: &mut PairCx<'a>, tightened: bool| {
            let constraint = "additionalProperties".to_owned();
            if tightened {
                cx.push(
                    path,
                    ChangeKind::ConstraintTightened {
                        constraint,
                        from: None,
                        to: None,
                    },
                    Severity::Breaking,
                    Severity::Info,
                );
            } else {
                cx.push(
                    path,
                    ChangeKind::ConstraintRelaxed {
                        constraint,
                        from: None,
                        to: None,
                    },
                    Severity::Info,
                    Severity::Risky,
                );
            }
        };
        match (old, new) {
            (Additional::Schema(o), Additional::Schema(n)) => {
                let site = (ptr::from_ref(o), ptr::from_ref(n));
                let o = self.old.normalize(o)?;
                let n = self.new.normalize(n)?;
                let child = path.child(FieldSegment::AdditionalProperties);
                cx.at(site, |cx| self.compare(cx, &child, &o, &n, false))?;
            }
            (Additional::Any | Additional::Schema(_), Additional::Forbidden) => cx.push(
                path,
                ChangeKind::AdditionalPropertiesRestricted,
                Severity::Breaking,
                Severity::Info,
            ),
            (Additional::Forbidden, Additional::Any | Additional::Schema(_)) => cx.push(
                path,
                ChangeKind::AdditionalPropertiesAllowed,
                Severity::Info,
                Severity::Risky,
            ),
            (Additional::Any, Additional::Schema(_)) => relaxed(cx, true),
            (Additional::Schema(_), Additional::Any) => relaxed(cx, false),
            (Additional::Any, Additional::Any) | (Additional::Forbidden, Additional::Forbidden) => {
            }
        }
        Ok(())
    }

    /// Union comparison. With `bare_is_branch`, a side without branches acts
    /// as a single branch of itself, so `string` → `anyOf[string, $ref customer]`
    /// reads as "variant `customer` added". Otherwise a side without branches
    /// is a schema that gained or lost its union: the branches are one more
    /// condition a value must meet, reported as a constraint added or removed.
    fn compare_variants(
        &self,
        cx: &mut PairCx<'a>,
        path: &FieldPath,
        (old_node, a): (&'a Value, &Rc<Shape<'a>>),
        (new_node, b): (&'a Value, &Rc<Shape<'a>>),
        (expandable, bare_is_branch): (bool, bool),
    ) -> Result<(), SpecError> {
        let old = self.branches(&self.old, old_node, a, bare_is_branch)?;
        let new = self.branches(&self.new, new_node, b, bare_is_branch)?;
        compare_discriminator(cx, path, (a, &old), (b, &new))?;
        if old.is_empty() || new.is_empty() {
            union_added_or_removed(cx, path, (a, &old), (b, &new))?;
            return Ok(());
        }

        let pairs = pair_branches(self.budget, &old, &new)?;
        let mut old_paired = vec![false; old.len()];
        let mut new_paired = vec![false; new.len()];
        for &(i, j) in &pairs {
            old_paired[i] = true;
            new_paired[j] = true;
            let child = path.child(FieldSegment::Variant(new[j].label.clone()));
            let (o, n) = (&old[i].normalized, &new[j].normalized);
            let site = (ptr::from_ref(o.node), ptr::from_ref(n.node));
            cx.at(site, |cx| self.compare_bodies(cx, &child, o, n, expandable))?;
        }
        for (branch, _) in old.iter().zip(&old_paired).filter(|(_, paired)| !**paired) {
            cx.push(
                path,
                ChangeKind::VariantRemoved {
                    variant: branch.label.clone(),
                },
                Severity::Breaking,
                Severity::Info,
            );
        }
        for (branch, _) in new.iter().zip(&new_paired).filter(|(_, paired)| !**paired) {
            cx.push(
                path,
                ChangeKind::VariantAdded {
                    variant: branch.label.clone(),
                },
                Severity::Info,
                Severity::Risky,
            );
        }
        Ok(())
    }

    /// The branches of one side of a union comparison. A side without
    /// branches is one branch of itself when `bare_is_branch` (else it has
    /// none), and a multi-type schema is one branch per type, so
    /// `type: [string, integer]` and `oneOf: [{type: string}, {type: integer}]`
    /// compare equal.
    fn branches(
        &self,
        schemas: &Normalizer<'a>,
        node: &'a Value,
        shape: &Rc<Shape<'a>>,
        bare_is_branch: bool,
    ) -> Result<Vec<Branch<'a>>, SpecError> {
        if shape.variants.is_empty() && !bare_is_branch {
            return Ok(Vec::new());
        }
        let whole = if shape.variants.is_empty() {
            vec![Normalized {
                site: Site::default(),
                body: Body::Inline(Rc::clone(shape)),
                node,
            }]
        } else {
            shape
                .variants
                .iter()
                .map(|variant| schemas.normalize(variant))
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut split = Vec::with_capacity(whole.len());
        for normalized in whole {
            let parts = match &normalized.body {
                Body::Inline(shape) => shape.split_types(),
                Body::Ref { .. } => None,
            };
            let Some(parts) = parts else {
                split.push(normalized);
                continue;
            };
            for part in parts {
                self.budget.spend(part.weight())?;
                split.push(Normalized {
                    site: normalized.site,
                    body: Body::Inline(Rc::new(part)),
                    node: normalized.node,
                });
            }
        }
        let mut seen: HashMap<String, usize> = HashMap::new();
        let branches = split
            .into_iter()
            .map(|normalized| {
                let base = normalized.label();
                let count = seen.entry(base.clone()).or_insert(0);
                let label = if *count == 0 {
                    base.clone()
                } else {
                    format!("{base}#{count}")
                };
                *count += 1;
                Branch {
                    base,
                    label,
                    normalized,
                }
            })
            .collect();
        Ok(branches)
    }
}

/// One branch of a union side.
struct Branch<'a> {
    /// Component name or type label; branches pair within the same base.
    base: String,
    /// `base`, with `#n` on the second and later branches sharing it.
    label: String,
    normalized: Normalized<'a>,
}

/// Pair the branches of two union sides, as `(old, new)` index pairs in old
/// order. Branches pair within the same component name or type label; when a
/// label has several inline branches (two `object`s), they pair by
/// [`Shape::likeness`], and position only breaks ties. One branch left over
/// on each side pairs with the other (a type or component change).
fn pair_branches(
    budget: &Budget,
    old: &[Branch<'_>],
    new: &[Branch<'_>],
) -> Result<Vec<(usize, usize)>, SpecError> {
    let mut groups: BTreeMap<&str, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (i, branch) in old.iter().enumerate() {
        groups.entry(branch.base.as_str()).or_default().0.push(i);
    }
    for (j, branch) in new.iter().enumerate() {
        groups.entry(branch.base.as_str()).or_default().1.push(j);
    }
    let mut pairs = Vec::new();
    let mut old_taken = vec![false; old.len()];
    let mut new_taken = vec![false; new.len()];
    for (olds, news) in groups.values() {
        let ambiguous = olds.len() > 1 || news.len() > 1;
        budget.spend(olds.len() * news.len())?;
        let mut candidates = Vec::with_capacity(olds.len() * news.len());
        for (gi, &i) in olds.iter().enumerate() {
            for (gj, &j) in news.iter().enumerate() {
                let likeness = match (&old[i].normalized.body, &new[j].normalized.body) {
                    (Body::Inline(a), Body::Inline(b)) if ambiguous => {
                        budget.spend(a.likeness_cost(b))?;
                        a.likeness(b, budget)?
                    }
                    _ => 0,
                };
                candidates.push((Reverse(likeness), gi.abs_diff(gj), i, j));
            }
        }
        candidates.sort_unstable();
        for (_, _, i, j) in candidates {
            if !old_taken[i] && !new_taken[j] {
                old_taken[i] = true;
                new_taken[j] = true;
                pairs.push((i, j));
            }
        }
    }
    let left = |taken: &[bool]| -> Vec<usize> {
        taken
            .iter()
            .enumerate()
            .filter(|(_, taken)| !**taken)
            .map(|(i, _)| i)
            .collect()
    };
    if let ([i], [j]) = (left(&old_taken).as_slice(), left(&new_taken).as_slice()) {
        pairs.push((*i, *j));
    }
    pairs.sort_unstable();
    Ok(pairs)
}

/// A schema with content of its own gained (`old` has no branches) or lost
/// its `anyOf`/`oneOf`. Its branches are one more condition every value must
/// meet, so gaining them narrows what is accepted, like a new bound.
fn union_added_or_removed(
    cx: &mut PairCx<'_>,
    path: &FieldPath,
    (a, old): (&Shape<'_>, &[Branch<'_>]),
    (b, new): (&Shape<'_>, &[Branch<'_>]),
) -> Result<(), SpecError> {
    let bytes: usize = old.iter().chain(new).map(|branch| branch.label.len()).sum();
    cx.budget.spend(1 + bytes / 16)?;
    let labels = |branches: &[Branch<'_>]| {
        (!branches.is_empty()).then(|| {
            Value::Array(
                branches
                    .iter()
                    .map(|branch| Value::String(branch.label.clone()))
                    .collect(),
            )
        })
    };
    let (from, to) = (labels(old), labels(new));
    if new.is_empty() {
        let constraint = a.union_keyword.unwrap_or("anyOf").to_owned();
        let kind = ChangeKind::ConstraintRelaxed {
            constraint,
            from,
            to,
        };
        cx.push(path, kind, Severity::Info, Severity::Risky);
    } else {
        let constraint = b.union_keyword.unwrap_or("anyOf").to_owned();
        let kind = ChangeKind::ConstraintTightened {
            constraint,
            from,
            to,
        };
        cx.push(path, kind, Severity::Breaking, Severity::Info);
    }
    Ok(())
}

/// Values the discriminator property carries on the wire: the mapping keys,
/// plus the component name of each `$ref` branch the mapping does not name.
/// The mapping is read once into a set, and the mapping and branches are
/// charged by count and bytes: both can be tens of thousands long.
fn discriminator_values<'a>(
    discriminator: &Discriminator<'a>,
    branches: &[Branch<'a>],
    budget: &Budget,
) -> Result<BTreeSet<&'a str>, SpecError> {
    let names = branches
        .iter()
        .filter_map(|branch| branch.normalized.ref_name());
    let bytes: usize = discriminator
        .mapping
        .iter()
        .map(|(key, target)| key.len() + target.len())
        .chain(names.clone().map(str::len))
        .sum();
    budget.spend(discriminator.mapping.len() + branches.len() + bytes / 16)?;
    let mapped = discriminator.mapped_names();
    let mut values: BTreeSet<&'a str> = discriminator.mapping.keys().copied().collect();
    values.extend(names.filter(|name| !mapped.contains(name)));
    Ok(values)
}

/// `discriminator` changes. The same payload carries a different value, or
/// the value in a different property, once a mapping key is removed or
/// renamed or `propertyName` changes, so data sent and data received both
/// break. A new key is like a new enum value.
fn compare_discriminator<'a>(
    cx: &mut PairCx<'_>,
    path: &FieldPath,
    (a, old_branches): (&Shape<'a>, &[Branch<'a>]),
    (b, new_branches): (&Shape<'a>, &[Branch<'a>]),
) -> Result<(), SpecError> {
    let (old, new) = match (&a.discriminator, &b.discriminator) {
        (None, None) => return Ok(()),
        (Some(old), Some(new)) => (old, new),
        (None, Some(new)) => {
            // The vendor now picks the branch by a property: requests without it may fail.
            let kind = discriminator_property_changed(None, new.property_name);
            cx.push(path, kind, Severity::Risky, Severity::Info);
            return Ok(());
        }
        (Some(old), None) => {
            // Payloads no longer promise the property readers switch on.
            let kind = discriminator_property_changed(old.property_name, None);
            cx.push(path, kind, Severity::Info, Severity::Risky);
            return Ok(());
        }
    };
    if old.property_name != new.property_name {
        let kind = discriminator_property_changed(old.property_name, new.property_name);
        cx.push(path, kind, Severity::Breaking, Severity::Breaking);
        return Ok(());
    }
    let at = new.property_name.map_or_else(
        || path.clone(),
        |name| path.child(FieldSegment::Property(name.to_owned())),
    );
    let old_values = discriminator_values(old, old_branches, cx.budget)?;
    let new_values = discriminator_values(new, new_branches, cx.budget)?;
    for value in old_values.difference(&new_values) {
        let kind = discriminator_value_removed(value);
        cx.push(&at, kind, Severity::Breaking, Severity::Breaking);
    }
    for value in new_values.difference(&old_values) {
        let kind = discriminator_value_added(value);
        cx.push(&at, kind, Severity::Info, Severity::Risky);
    }
    Ok(())
}

fn discriminator_property_changed(from: Option<&str>, to: Option<&str>) -> ChangeKind {
    ChangeKind::DiscriminatorChanged {
        from: from.map(str::to_owned),
        to: to.map(str::to_owned),
    }
}

/// A discriminator value is an enum value of the discriminator property.
fn discriminator_value_removed(value: &str) -> ChangeKind {
    ChangeKind::DiscriminatorValueRemoved {
        value: value.to_owned(),
    }
}

fn discriminator_value_added(value: &str) -> ChangeKind {
    ChangeKind::DiscriminatorValueAdded {
        value: value.to_owned(),
    }
}

fn compare_site(cx: &mut PairCx<'_>, path: &FieldPath, old: Site, new: Site) {
    if old.nullable != new.nullable {
        let (outbound, inbound) = if new.nullable {
            (Severity::Info, Severity::Breaking)
        } else {
            (Severity::Breaking, Severity::Info)
        };
        cx.push(
            path,
            ChangeKind::NullabilityChanged {
                nullable: new.nullable,
            },
            outbound,
            inbound,
        );
    }
    if !old.deprecated && new.deprecated {
        cx.push(
            path,
            ChangeKind::PropertyDeprecated,
            Severity::Risky,
            Severity::Risky,
        );
    }
    if !old.read_only && new.read_only {
        cx.push(
            path,
            ChangeKind::BecameReadOnly,
            Severity::Breaking,
            Severity::Info,
        );
    }
    if !old.write_only && new.write_only {
        cx.push(
            path,
            ChangeKind::BecameWriteOnly,
            Severity::Info,
            Severity::Breaking,
        );
    }
}

fn compare_types(cx: &mut PairCx<'_>, path: &FieldPath, a: &Shape<'_>, b: &Shape<'_>) {
    if a.types == b.types {
        return;
    }
    let names = |t: Option<schema::TypeSet>| {
        t.map_or_else(|| vec!["any".to_owned()], schema::TypeSet::names)
    };
    let widened = match (a.types, b.types) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(from), Some(to)) => to.accepts(from),
    };
    let narrowed = match (a.types, b.types) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(from), Some(to)) => from.accepts(to),
    };
    let outbound = if widened {
        Severity::Info
    } else {
        Severity::Breaking
    };
    let inbound = if narrowed {
        Severity::Info
    } else if b.types.is_none() {
        Severity::Risky
    } else {
        Severity::Breaking
    };
    cx.push(
        path,
        ChangeKind::TypeChanged {
            from: names(a.types),
            to: names(b.types),
        },
        outbound,
        inbound,
    );
}

/// Formats that JSON Schema or `OpenAPI` define and that validators check,
/// so a value that passed before may now be refused (`date-time`, `email`)
/// or arrive in another shape. Any other format (Stripe's `currency`,
/// `unix-time` and `decimal`) is a label a vendor adds for its SDK
/// generators: adding or dropping it changes no request or response.
const CHECKED_FORMATS: [&str; 20] = [
    "date-time",
    "date",
    "time",
    "duration",
    "email",
    "idn-email",
    "hostname",
    "idn-hostname",
    "ipv4",
    "ipv6",
    "uri",
    "uri-reference",
    "iri",
    "uuid",
    "regex",
    "int32",
    "int64",
    "float",
    "double",
    "byte",
];

fn is_checked_format(format: &str) -> bool {
    CHECKED_FORMATS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(format))
}

fn compare_format(cx: &mut PairCx<'_>, path: &FieldPath, old: Option<&str>, new: Option<&str>) {
    if old == new {
        return;
    }
    let (outbound, inbound) = match (old, new) {
        // A label added or dropped: the values the field takes are the same.
        (None, Some(label)) | (Some(label), None) if !is_checked_format(label) => {
            (Severity::Info, Severity::Info)
        }
        (None, Some(_)) => (Severity::Risky, Severity::Info),
        (Some(_), None) => (Severity::Info, Severity::Risky),
        _ => (Severity::Risky, Severity::Risky),
    };
    cx.push(
        path,
        ChangeKind::FormatChanged {
            from: old.map(str::to_owned),
            to: new.map(str::to_owned),
        },
        outbound,
        inbound,
    );
}

fn compare_enum(
    cx: &mut PairCx<'_>,
    path: &FieldPath,
    a: &Shape<'_>,
    b: &Shape<'_>,
) -> Result<(), SpecError> {
    match (&a.enumeration, &b.enumeration) {
        (Some(old), Some(new)) => {
            // Enum values can be large objects, repeated, in a schema compared
            // once per path that reaches it: charge for every value before
            // serializing any, then serialize each once.
            let bytes: usize = old.iter().chain(new).map(|v| value_bytes(v)).sum();
            cx.budget.spend(old.len() + new.len() + bytes / 16)?;
            let old_keys: Vec<String> = old.iter().map(ToString::to_string).collect();
            let new_keys: Vec<String> = new.iter().map(ToString::to_string).collect();
            let old_set: HashSet<&str> = old_keys.iter().map(String::as_str).collect();
            let new_set: HashSet<&str> = new_keys.iter().map(String::as_str).collect();
            // A value listed twice is one change, copied once.
            let mut reported: HashSet<&str> = HashSet::new();
            for (value, key) in old.iter().zip(&old_keys) {
                if !new_set.contains(key.as_str()) && reported.insert(key.as_str()) {
                    cx.push(
                        path,
                        ChangeKind::EnumValueRemoved {
                            value: (*value).clone(),
                        },
                        Severity::Breaking,
                        Severity::Info,
                    );
                }
            }
            for (value, key) in new.iter().zip(&new_keys) {
                if !old_set.contains(key.as_str()) && reported.insert(key.as_str()) {
                    cx.push(
                        path,
                        ChangeKind::EnumValueAdded {
                            value: (*value).clone(),
                        },
                        Severity::Info,
                        Severity::Risky,
                    );
                }
            }
        }
        (None, Some(new)) => {
            // The change copies every value: charge for them first.
            let bytes: usize = new.iter().map(|v| value_bytes(v)).sum();
            cx.budget.spend(new.len() + bytes / 16)?;
            cx.push(
                path,
                ChangeKind::EnumConstraintAdded {
                    values: new.iter().map(|v| (*v).clone()).collect(),
                },
                Severity::Breaking,
                Severity::Info,
            );
        }
        (Some(_), None) => cx.push(
            path,
            ChangeKind::EnumConstraintRemoved,
            Severity::Info,
            Severity::Risky,
        ),
        (None, None) => {}
    }
    Ok(())
}

/// Bytes a JSON value takes to compare or copy beyond its fixed size: string
/// and key lengths, and a few bytes per array or object entry.
fn value_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        Value::Array(items) => items.iter().map(|v| 8 + value_bytes(v)).sum(),
        Value::Object(map) => map.iter().map(|(k, v)| 8 + k.len() + value_bytes(v)).sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn compare_constraints(
    cx: &mut PairCx<'_>,
    path: &FieldPath,
    a: &Shape<'_>,
    b: &Shape<'_>,
) -> Result<(), SpecError> {
    for (name, bound) in CONSTRAINTS {
        let (old, new) = (
            a.constraints.get(name).copied(),
            b.constraints.get(name).copied(),
        );
        // A shared inline schema is compared once per path that reaches it,
        // and a change copies both values: a long `pattern` reached many
        // times must run out of budget, not memory. Charged before the
        // comparison and the copy; a short value costs nothing.
        let bytes: usize = old.into_iter().chain(new).map(value_bytes).sum();
        cx.budget.spend(bytes / 16)?;
        let tightened = match (old, new) {
            (None, None) => continue,
            (Some(o), Some(n)) if o == n => continue,
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(o), Some(n)) => match (bound, o.as_f64(), n.as_f64()) {
                (Bound::Upper, Some(o), Some(n)) => n < o,
                (Bound::Lower, Some(o), Some(n)) => n > o,
                _ => true,
            },
        };
        let constraint = name.to_owned();
        let (from, to) = (old.cloned(), new.cloned());
        if tightened {
            cx.push(
                path,
                ChangeKind::ConstraintTightened {
                    constraint,
                    from,
                    to,
                },
                Severity::Breaking,
                Severity::Info,
            );
        } else {
            cx.push(
                path,
                ChangeKind::ConstraintRelaxed {
                    constraint,
                    from,
                    to,
                },
                Severity::Info,
                Severity::Risky,
            );
        }
    }
    Ok(())
}

/// One document's view of an operation: readable, or why it is not.
type Side<'s, 'a> = Result<&'s OperationEntry<'a>, &'s Unreadable<'a>>;

/// Every operation of one document, readable or not, in key order.
fn sides<'s, 'a, K: Ord>(ops: &'s Operations<'a, K>) -> Vec<(&'s K, Side<'s, 'a>)> {
    let mut all: Vec<(&'s K, Side<'s, 'a>)> = ops
        .entries
        .iter()
        .map(|(key, entry)| (key, Ok(entry)))
        .chain(ops.unreadable.iter().map(|(key, bad)| (key, Err(bad))))
        .collect();
    all.sort_by(|a, b| a.0.cmp(b.0));
    all
}

/// The operation at `key`, or why it (or its whole path item `item`) could not be read.
fn side<'s, 'a, K: Ord>(ops: &'s Operations<'a, K>, key: &K, item: &str) -> Option<Side<'s, 'a>> {
    match ops.entries.get(key) {
        Some(entry) => Some(Ok(entry)),
        None => ops
            .unreadable
            .get(key)
            .or_else(|| ops.unreadable_items.get(item))
            .map(Err),
    }
}

/// Raw path (or webhook name) and `operationId` of one side.
fn origin<'a>(side: Side<'_, 'a>) -> (&'a str, Option<&'a str>) {
    match side {
        Ok(entry) => (entry.path, entry.operation_id),
        Err(unreadable) => (unreadable.path, unreadable.operation_id),
    }
}

struct Pending<'a> {
    old: &'a Value,
    new: &'a Value,
    prefix: FieldPath,
    schema: Option<&'a str>,
    depth: usize,
}

struct Engine<'a> {
    cmp: Comparer<'a>,
    options: DiffOptions,
    memo: HashMap<PairKey, Rc<PairDiff<'a>>>,
    /// Interned [`Origin`]s.
    origins: HashMap<Origin, u32>,
    /// Per pair: the sorted origin ids of every change reachable from it.
    closures: HashMap<PairKey, Rc<[u32]>>,
    out: Vec<SemanticChange>,
}

/// One pair on the depth-first stack of [`Engine::closure`].
struct Frame<'a> {
    key: PairKey,
    pair: Rc<PairDiff<'a>>,
    next_edge: usize,
}

impl<'a> Engine<'a> {
    fn run(mut self) -> Result<Vec<SemanticChange>, SpecError> {
        let old_ops = surface::operations(self.cmp.old.doc(), self.cmp.budget)?;
        let new_ops = surface::operations(self.cmp.new.doc(), self.cmp.budget)?;
        self.diff_all(
            &old_ops,
            &new_ops,
            |key| key.path.as_str(),
            |item, method| OperationKey {
                path: item.to_owned(),
                method,
            },
            |key, path, operation_id| Surface::Operation {
                method: key.method,
                path: path.to_owned(),
                operation_id,
            },
            false,
        )?;
        let old_hooks = surface::webhooks(self.cmp.old.doc(), self.cmp.budget)?;
        let new_hooks = surface::webhooks(self.cmp.new.doc(), self.cmp.budget)?;
        self.diff_all(
            &old_hooks,
            &new_hooks,
            |(name, _)| name.as_str(),
            |name, method| (name.to_owned(), method),
            |(name, method), _, operation_id| Surface::Webhook {
                name: name.clone(),
                method: *method,
                operation_id,
            },
            true,
        )?;
        Ok(self.out)
    }

    /// Match the operations (or webhooks) of two documents and diff each
    /// pair. An operation either document could not read is reported once
    /// as not compared, and the rest of the diff goes on.
    fn diff_all<K: Ord>(
        &mut self,
        old: &Operations<'a, K>,
        new: &Operations<'a, K>,
        item: impl Fn(&K) -> &str,
        key_of: impl Fn(&str, HttpMethod) -> K,
        surface_of: impl Fn(&K, &str, Option<String>) -> Surface,
        webhook: bool,
    ) -> Result<(), SpecError> {
        for (key, old_side) in sides(old) {
            let new_side = side(new, key, item(key));
            let (old_path, old_id) = origin(old_side);
            let (path, id) = new_side.map_or((old_path, old_id), origin);
            let surface = surface_of(key, path, id.or(old_id).map(str::to_owned));
            match (old_side, new_side) {
                (Ok(old_op), Some(Ok(new_op))) => {
                    self.diff_operation(&surface, old_op, new_op, webhook)?;
                }
                (_, None) => {
                    self.record_operation(
                        &surface,
                        ChangeKind::OperationRemoved,
                        Severity::Breaking,
                    )?;
                }
                (Err(unreadable), Some(_)) => {
                    self.record_not_compared(&surface, "old", &unreadable.error)?;
                }
                (Ok(_), Some(Err(unreadable))) => {
                    self.record_not_compared(&surface, "new", &unreadable.error)?;
                }
            }
        }
        for (key, new_side) in sides(new) {
            if old.entries.contains_key(key) || old.unreadable.contains_key(key) {
                continue;
            }
            let (path, id) = origin(new_side);
            let surface = surface_of(key, path, id.map(str::to_owned));
            match old.unreadable_items.get(item(key)) {
                Some(unreadable) => self.record_not_compared(&surface, "old", &unreadable.error)?,
                None => {
                    self.record_operation(&surface, ChangeKind::OperationAdded, Severity::Info)?;
                }
            }
        }
        // A path item one version cannot read, where no operation of either
        // version carried the not-compared report above: unreadable in both,
        // or unreadable in one and absent from the other. Its methods are
        // unknown, so every method at that path is reported as not compared;
        // otherwise the diff would read as clean for it.
        let covered: BTreeSet<&str> = [old, new]
            .into_iter()
            .flat_map(|ops| ops.entries.keys().chain(ops.unreadable.keys()))
            .map(&item)
            .collect();
        let uncovered = old
            .unreadable_items
            .iter()
            .map(|(name, bad)| (name, "old", bad))
            .chain(
                new.unreadable_items
                    .iter()
                    .filter(|(name, _)| !old.unreadable_items.contains_key(*name))
                    .map(|(name, bad)| (name, "new", bad)),
            )
            .filter(|(name, _, _)| !covered.contains(name.as_str()));
        for (name, version, unreadable) in uncovered {
            for method in HttpMethod::ALL {
                let surface = surface_of(&key_of(name.as_str(), method), unreadable.path, None);
                self.record_not_compared(&surface, version, &unreadable.error)?;
            }
        }
        Ok(())
    }

    /// An operation one version describes in a way the engine cannot read
    /// (a `$ref` that does not resolve, a parameter without `in`). Nothing
    /// else is reported for it, so the change says so and why.
    fn record_not_compared(
        &mut self,
        surface: &Surface,
        version: &str,
        error: &SpecError,
    ) -> Result<(), SpecError> {
        let location = ApiLocation {
            surface: surface.clone(),
            part: ContractPart::Operation,
            field_path: FieldPath::root(),
            schema: None,
        };
        let kind = ChangeKind::OperationNotCompared {
            reason: format!("in the {version} version, {error}"),
        };
        let message = describe(&kind, &location);
        self.cmp.budget.spend(1 + message.len() / 16)?;
        self.out.push(SemanticChange {
            severity: Severity::Risky,
            direction: None,
            kind,
            location,
            message,
        });
        Ok(())
    }

    fn record_operation(
        &mut self,
        surface: &Surface,
        kind: ChangeKind,
        severity: Severity,
    ) -> Result<(), SpecError> {
        self.record(
            surface,
            ContractPart::Operation,
            None,
            FieldPath::root(),
            None,
            kind,
            severity,
        )
    }

    fn record_part(
        &mut self,
        surface: &Surface,
        part: ContractPart,
        dir: Direction,
        kind: ChangeKind,
        severity: Severity,
    ) -> Result<(), SpecError> {
        self.record(
            surface,
            part,
            Some(dir),
            FieldPath::root(),
            None,
            kind,
            severity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        surface: &Surface,
        part: ContractPart,
        direction: Option<Direction>,
        field_path: FieldPath,
        schema: Option<&str>,
        kind: ChangeKind,
        severity: Severity,
    ) -> Result<(), SpecError> {
        if severity == Severity::Info && !self.options.include_info {
            return Ok(());
        }
        let location = ApiLocation {
            surface: surface.clone(),
            part,
            field_path,
            schema: schema.map(str::to_owned),
        };
        let message = describe(&kind, &location);
        // The message quotes the field path and any enum or bound values the
        // change carries, so its length tracks the memory this change holds.
        self.cmp
            .budget
            .spend(1 + location.field_path.segments().len() + message.len() / 16)?;
        self.out.push(SemanticChange {
            severity,
            direction,
            kind,
            location,
            message,
        });
        Ok(())
    }

    /// Webhooks invert data flow: the vendor sends the request to you.
    fn diff_operation(
        &mut self,
        surface: &Surface,
        old: &OperationEntry<'a>,
        new: &OperationEntry<'a>,
        webhook: bool,
    ) -> Result<(), SpecError> {
        let (request_dir, response_dir) = if webhook {
            (Direction::Inbound, Direction::Outbound)
        } else {
            (Direction::Outbound, Direction::Inbound)
        };

        if !old.deprecated && new.deprecated {
            self.record_operation(surface, ChangeKind::OperationDeprecated, Severity::Risky)?;
        }
        // Generators name methods after the operationId: a rename breaks
        // code built on a generated client although no request changes.
        // An operationId only added or only dropped is not reported.
        if let (Some(from), Some(to)) = (old.operation_id, new.operation_id)
            && from != to
        {
            let kind = ChangeKind::OperationIdChanged {
                from: from.to_owned(),
                to: to.to_owned(),
            };
            self.record_operation(surface, kind, Severity::Breaking)?;
        }
        self.diff_security(surface, old, new)?;
        self.diff_parameters(surface, old, new, request_dir)?;
        self.diff_request_body(surface, old, new, request_dir)?;
        self.diff_responses(surface, old, new, response_dir, webhook)
    }

    fn diff_security(
        &mut self,
        surface: &Surface,
        old: &OperationEntry<'a>,
        new: &OperationEntry<'a>,
    ) -> Result<(), SpecError> {
        let schemes = |set: &std::collections::BTreeSet<&str>| {
            set.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
        };
        for removed in old.security.difference(&new.security) {
            self.record(
                surface,
                ContractPart::Security,
                None,
                FieldPath::root(),
                None,
                ChangeKind::SecurityRequirementRemoved {
                    schemes: schemes(removed),
                },
                Severity::Breaking,
            )?;
        }
        for added in new.security.difference(&old.security) {
            self.record(
                surface,
                ContractPart::Security,
                None,
                FieldPath::root(),
                None,
                ChangeKind::SecurityRequirementAdded {
                    schemes: schemes(added),
                },
                Severity::Info,
            )?;
        }
        // Scopes required within alternatives whose schemes did not change.
        for (kind, severity) in surface::security_scope_changes(old, new, self.cmp.budget)? {
            self.record(
                surface,
                ContractPart::Security,
                None,
                FieldPath::root(),
                None,
                kind,
                severity,
            )?;
        }
        Ok(())
    }

    fn diff_parameters(
        &mut self,
        surface: &Surface,
        old: &OperationEntry<'a>,
        new: &OperationEntry<'a>,
        dir: Direction,
    ) -> Result<(), SpecError> {
        for (key, old_param) in &old.parameters {
            let new_param = new.parameters.get(key);
            let part = ContractPart::Parameter {
                location: key.location,
                name: new_param.map_or(old_param.name, |p| p.name).to_owned(),
            };
            let Some(new_param) = new_param else {
                self.record_part(
                    surface,
                    part,
                    dir,
                    ChangeKind::ParameterRemoved,
                    Severity::Breaking,
                )?;
                continue;
            };
            if !old_param.required && new_param.required {
                let severity = by_direction(dir, Severity::Breaking, Severity::Info);
                self.record_part(
                    surface,
                    part.clone(),
                    dir,
                    ChangeKind::ParameterBecameRequired,
                    severity,
                )?;
            }
            if old_param.required && !new_param.required {
                let severity = by_direction(dir, Severity::Info, Severity::Breaking);
                self.record_part(
                    surface,
                    part.clone(),
                    dir,
                    ChangeKind::ParameterBecameOptional,
                    severity,
                )?;
            }
            if !old_param.deprecated && new_param.deprecated {
                self.record_part(
                    surface,
                    part.clone(),
                    dir,
                    ChangeKind::ParameterDeprecated,
                    Severity::Risky,
                )?;
            }
            if let (Some(o), Some(n)) = (old_param.schema, new_param.schema) {
                self.diff_schema(surface, &part, dir, o, n)?;
            }
        }
        for (key, new_param) in new
            .parameters
            .iter()
            .filter(|(k, _)| !old.parameters.contains_key(*k))
        {
            let part = ContractPart::Parameter {
                location: key.location,
                name: new_param.name.to_owned(),
            };
            let outbound = if new_param.required {
                Severity::Breaking
            } else {
                Severity::Info
            };
            let severity = by_direction(dir, outbound, Severity::Info);
            self.record_part(
                surface,
                part,
                dir,
                ChangeKind::ParameterAdded {
                    required: new_param.required,
                },
                severity,
            )?;
        }
        Ok(())
    }

    fn diff_request_body(
        &mut self,
        surface: &Surface,
        old: &OperationEntry<'a>,
        new: &OperationEntry<'a>,
        dir: Direction,
    ) -> Result<(), SpecError> {
        let body_part = ContractPart::RequestBody { media_type: None };
        match (&old.request_body, &new.request_body) {
            (None, None) => {}
            (None, Some(body)) => {
                let outbound = if body.required {
                    Severity::Breaking
                } else {
                    Severity::Info
                };
                let severity = by_direction(dir, outbound, Severity::Info);
                self.record_part(
                    surface,
                    body_part,
                    dir,
                    ChangeKind::RequestBodyAdded {
                        required: body.required,
                    },
                    severity,
                )?;
            }
            (Some(_), None) => {
                self.record_part(
                    surface,
                    body_part,
                    dir,
                    ChangeKind::RequestBodyRemoved,
                    Severity::Breaking,
                )?;
            }
            (Some(old_body), Some(new_body)) => {
                if !old_body.required && new_body.required {
                    let severity = by_direction(dir, Severity::Breaking, Severity::Info);
                    self.record_part(
                        surface,
                        body_part.clone(),
                        dir,
                        ChangeKind::RequestBodyBecameRequired,
                        severity,
                    )?;
                }
                if old_body.required && !new_body.required {
                    let severity = by_direction(dir, Severity::Info, Severity::Breaking);
                    self.record_part(
                        surface,
                        body_part,
                        dir,
                        ChangeKind::RequestBodyBecameOptional,
                        severity,
                    )?;
                }
                for (media, old_schema) in &old_body.content {
                    let part = ContractPart::RequestBody {
                        media_type: Some(media.clone()),
                    };
                    match new_body.content.get(media) {
                        None => self.record(
                            surface,
                            part,
                            Some(dir),
                            FieldPath::root(),
                            None,
                            ChangeKind::MediaTypeRemoved,
                            Severity::Breaking,
                        )?,
                        Some(new_schema) => {
                            if let (Some(o), Some(n)) = (old_schema, new_schema) {
                                self.diff_schema(surface, &part, dir, o, n)?;
                            }
                        }
                    }
                }
                for media in new_body
                    .content
                    .keys()
                    .filter(|m| !old_body.content.contains_key(*m))
                {
                    let part = ContractPart::RequestBody {
                        media_type: Some(media.clone()),
                    };
                    self.record_part(
                        surface,
                        part,
                        dir,
                        ChangeKind::MediaTypeAdded,
                        Severity::Info,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn diff_responses(
        &mut self,
        surface: &Surface,
        old: &OperationEntry<'a>,
        new: &OperationEntry<'a>,
        dir: Direction,
        webhook: bool,
    ) -> Result<(), SpecError> {
        for (status, old_response) in &old.responses {
            let status_part = ContractPart::Response {
                status: status.clone(),
                media_type: None,
            };
            let success = status.starts_with('2');
            let Some(new_response) = new.responses.get(status) else {
                let severity = if success && !webhook {
                    Severity::Breaking
                } else {
                    Severity::Info
                };
                self.record_part(
                    surface,
                    status_part,
                    dir,
                    ChangeKind::ResponseStatusRemoved,
                    severity,
                )?;
                continue;
            };
            for (media, old_schema) in &old_response.content {
                let part = ContractPart::Response {
                    status: status.clone(),
                    media_type: Some(media.clone()),
                };
                match new_response.content.get(media) {
                    None => {
                        let severity = by_direction(dir, Severity::Info, Severity::Breaking);
                        self.record_part(
                            surface,
                            part,
                            dir,
                            ChangeKind::MediaTypeRemoved,
                            severity,
                        )?;
                    }
                    Some(new_schema) => {
                        if let (Some(o), Some(n)) = (old_schema, new_schema) {
                            self.diff_schema(surface, &part, dir, o, n)?;
                        }
                    }
                }
            }
            for media in new_response
                .content
                .keys()
                .filter(|m| !old_response.content.contains_key(*m))
            {
                let part = ContractPart::Response {
                    status: status.clone(),
                    media_type: Some(media.clone()),
                };
                self.record_part(
                    surface,
                    part,
                    dir,
                    ChangeKind::MediaTypeAdded,
                    Severity::Info,
                )?;
            }
            self.diff_response_headers(surface, status, old_response, new_response, dir)?;
        }
        for status in new
            .responses
            .keys()
            .filter(|s| !old.responses.contains_key(*s))
        {
            let part = ContractPart::Response {
                status: status.clone(),
                media_type: None,
            };
            let severity = if status.starts_with('2') && !webhook {
                Severity::Risky
            } else {
                Severity::Info
            };
            self.record_part(
                surface,
                part,
                dir,
                ChangeKind::ResponseStatusAdded,
                severity,
            )?;
        }
        Ok(())
    }

    fn diff_response_headers(
        &mut self,
        surface: &Surface,
        status: &str,
        old_response: &ResponseEntry<'a>,
        new_response: &ResponseEntry<'a>,
        dir: Direction,
    ) -> Result<(), SpecError> {
        for (key, old_header) in &old_response.headers {
            let new_header = new_response.headers.get(key);
            let part = ContractPart::ResponseHeader {
                status: status.to_owned(),
                name: new_header.map_or(old_header.name, |h| h.name).to_owned(),
            };
            let Some(new_header) = new_header else {
                let inbound = if old_header.required {
                    Severity::Breaking
                } else {
                    Severity::Risky
                };
                let severity = by_direction(dir, Severity::Info, inbound);
                self.record_part(
                    surface,
                    part,
                    dir,
                    ChangeKind::ResponseHeaderRemoved {
                        required: old_header.required,
                    },
                    severity,
                )?;
                continue;
            };
            if !old_header.required && new_header.required {
                let severity = by_direction(dir, Severity::Breaking, Severity::Info);
                self.record_part(
                    surface,
                    part.clone(),
                    dir,
                    ChangeKind::ResponseHeaderBecameRequired,
                    severity,
                )?;
            }
            if old_header.required && !new_header.required {
                let severity = by_direction(dir, Severity::Info, Severity::Breaking);
                self.record_part(
                    surface,
                    part.clone(),
                    dir,
                    ChangeKind::ResponseHeaderBecameOptional,
                    severity,
                )?;
            }
            if let (Some(o), Some(n)) = (old_header.schema, new_header.schema) {
                self.diff_schema(surface, &part, dir, o, n)?;
            }
        }
        for (_, new_header) in new_response
            .headers
            .iter()
            .filter(|(k, _)| !old_response.headers.contains_key(*k))
        {
            let part = ContractPart::ResponseHeader {
                status: status.to_owned(),
                name: new_header.name.to_owned(),
            };
            let outbound = if new_header.required {
                Severity::Breaking
            } else {
                Severity::Info
            };
            let severity = by_direction(dir, outbound, Severity::Info);
            self.record_part(
                surface,
                part,
                dir,
                ChangeKind::ResponseHeaderAdded {
                    required: new_header.required,
                },
                severity,
            )?;
        }
        Ok(())
    }

    /// Breadth-first walk of the component graph below one body/parameter
    /// root. Each change is reported once per root, on the shortest path. A
    /// pair whose reachable changes are all reported already is not entered,
    /// so a root costs the pairs that lead to new changes, not every pair it
    /// can reach (see [`Engine::closure`]).
    fn diff_schema(
        &mut self,
        surface: &Surface,
        part: &ContractPart,
        dir: Direction,
        old_root: &'a Value,
        new_root: &'a Value,
    ) -> Result<(), SpecError> {
        let old = self.cmp.old.normalize(old_root)?;
        let new = self.cmp.new.normalize(new_root)?;

        let root_site = (ptr::from_ref(old.node), ptr::from_ref(new.node));
        let mut root_cx = PairCx::new(dir, self.cmp.budget, root_site);
        compare_site(&mut root_cx, &FieldPath::root(), old.site, new.site);
        for change in root_cx.diff.changes {
            self.record(
                surface,
                part.clone(),
                Some(dir),
                change.path,
                None,
                change.kind,
                change.severity,
            )?;
        }

        // With a depth limit the walk stops early anyway; closing over the
        // whole graph would only add work below the limit.
        let prune = self.options.max_component_depth.is_none();
        let mut reported: HashSet<u32> = HashSet::new();
        let root = PairKey {
            old: root_site.0,
            new: root_site.1,
            dir,
        };
        if prune && self.covered(old.node, new.node, dir, &reported)? {
            return Ok(());
        }
        let mut seen = HashSet::from([root]);
        let mut queue = VecDeque::from([Pending {
            old: old.node,
            new: new.node,
            prefix: FieldPath::root(),
            schema: new.ref_name().or_else(|| old.ref_name()),
            depth: 0,
        }]);
        while let Some(item) = queue.pop_front() {
            let pair = self.pair_diff(item.old, item.new, dir)?;
            self.cmp
                .budget
                .spend(1 + pair.changes.len() + pair.edges.len())?;
            for (change, origin) in pair.changes.iter().zip(&pair.origins) {
                // `None`: dropped by the options. Already reported: the same
                // inherited change, reached through another component.
                if !origin.is_some_and(|origin| reported.insert(origin)) {
                    continue;
                }
                self.record(
                    surface,
                    part.clone(),
                    Some(dir),
                    item.prefix.join(&change.path),
                    item.schema,
                    change.kind.clone(),
                    change.severity,
                )?;
            }
            if self
                .options
                .max_component_depth
                .is_some_and(|max| item.depth >= max)
            {
                continue;
            }
            for edge in &pair.edges {
                if edge.expandable && !self.options.follow_expansions {
                    continue;
                }
                let child = PairKey {
                    old: ptr::from_ref(edge.old),
                    new: ptr::from_ref(edge.new),
                    dir,
                };
                if seen.contains(&child)
                    || (prune && self.covered(edge.old, edge.new, dir, &reported)?)
                {
                    continue;
                }
                seen.insert(child);
                let prefix = item.prefix.join(&edge.path);
                self.cmp.budget.spend(1 + prefix.segments().len())?;
                queue.push_back(Pending {
                    old: edge.old,
                    new: edge.new,
                    prefix,
                    schema: edge.name.or(item.schema),
                    depth: item.depth + 1,
                });
            }
        }
        Ok(())
    }

    /// Whether every change reachable from `key` is in `reported`. Nothing
    /// below such a pair would be recorded, so the walk skips it; anything
    /// already reported was reported on a path no longer than this one.
    fn covered(
        &mut self,
        old: &'a Value,
        new: &'a Value,
        dir: Direction,
        reported: &HashSet<u32>,
    ) -> Result<bool, SpecError> {
        let closure = self.closure(old, new, dir)?;
        let known = closure.iter().take_while(|o| reported.contains(o)).count();
        self.cmp.budget.spend(1 + known / 16)?;
        Ok(known == closure.len())
    }

    /// Origin ids of every change reachable from `key`, following the same
    /// edges as the walk (depth aside). Computed once per strongly connected
    /// group of pairs (Tarjan's algorithm, iteratively, since the graph is as
    /// deep as the document), so the cost tracks distinct pairs, not roots.
    fn closure(
        &mut self,
        old: &'a Value,
        new: &'a Value,
        dir: Direction,
    ) -> Result<Rc<[u32]>, SpecError> {
        let key = PairKey {
            old: ptr::from_ref(old),
            new: ptr::from_ref(new),
            dir,
        };
        if let Some(hit) = self.closures.get(&key) {
            return Ok(Rc::clone(hit));
        }
        // Index and lowlink of each pair visited in this call.
        let mut order: HashMap<PairKey, (usize, usize)> = HashMap::new();
        let mut stack: Vec<PairKey> = Vec::new();
        let mut on_stack: HashSet<PairKey> = HashSet::new();
        let mut frames: Vec<Frame<'a>> = Vec::new();

        order.insert(key, (0, 0));
        stack.push(key);
        on_stack.insert(key);
        let pair = self.pair_diff(old, new, dir)?;
        frames.push(Frame {
            key,
            pair,
            next_edge: 0,
        });
        while let Some(frame) = frames.last_mut() {
            let parent = frame.key;
            let next = frame
                .pair
                .edges
                .get(frame.next_edge)
                .map(|edge| (edge.old, edge.new, edge.expandable));
            frame.next_edge += 1;
            if let Some((old, new, expandable)) = next {
                if expandable && !self.options.follow_expansions {
                    continue;
                }
                let child = PairKey {
                    old: ptr::from_ref(old),
                    new: ptr::from_ref(new),
                    dir,
                };
                // A finished group has its closure; a pair seen in this call
                // without one is on the stack, in a group still being built.
                if self.closures.contains_key(&child) {
                    continue;
                }
                if let Some(&(child_index, _)) = order.get(&child) {
                    if on_stack.contains(&child)
                        && let Some(entry) = order.get_mut(&parent)
                    {
                        entry.1 = entry.1.min(child_index);
                    }
                    continue;
                }
                let index = order.len();
                order.insert(child, (index, index));
                stack.push(child);
                on_stack.insert(child);
                let pair = self.pair_diff(old, new, dir)?;
                frames.push(Frame {
                    key: child,
                    pair,
                    next_edge: 0,
                });
                continue;
            }
            let Some(done) = frames.pop() else { break };
            let (index, low) = order.get(&done.key).copied().unwrap_or_default();
            if let Some(parent) = frames.last()
                && let Some(entry) = order.get_mut(&parent.key)
            {
                entry.1 = entry.1.min(low);
            }
            if index == low {
                let mut members = Vec::new();
                while let Some(member) = stack.pop() {
                    on_stack.remove(&member);
                    members.push(member);
                    if member == done.key {
                        break;
                    }
                }
                self.close_group(&members)?;
            }
        }
        Ok(self.closures.get(&key).map(Rc::clone).unwrap_or_default())
    }

    /// Record one strongly connected group's closure: the origins of its own
    /// changes and the closures of the groups it leads to (all finished).
    fn close_group(&mut self, members: &[PairKey]) -> Result<(), SpecError> {
        let mut origins = BTreeSet::new();
        for member in members {
            let Some(pair) = self.memo.get(member).map(Rc::clone) else {
                continue;
            };
            origins.extend(pair.origins.iter().flatten().copied());
            for edge in &pair.edges {
                if edge.expandable && !self.options.follow_expansions {
                    continue;
                }
                let child = PairKey {
                    old: ptr::from_ref(edge.old),
                    new: ptr::from_ref(edge.new),
                    dir: member.dir,
                };
                if let Some(closure) = self.closures.get(&child) {
                    self.cmp.budget.spend(1 + closure.len() / 16)?;
                    origins.extend(closure.iter().copied());
                }
            }
        }
        self.cmp.budget.spend(members.len() + origins.len())?;
        let closure: Rc<[u32]> = origins.into_iter().collect();
        for member in members {
            self.closures.insert(*member, Rc::clone(&closure));
        }
        Ok(())
    }

    /// Structural diff of one node pair, computed once per direction.
    fn pair_diff(
        &mut self,
        old: &'a Value,
        new: &'a Value,
        dir: Direction,
    ) -> Result<Rc<PairDiff<'a>>, SpecError> {
        let key = PairKey {
            old: ptr::from_ref(old),
            new: ptr::from_ref(new),
            dir,
        };
        if let Some(hit) = self.memo.get(&key) {
            return Ok(Rc::clone(hit));
        }
        let mut cx = PairCx::new(dir, self.cmp.budget, (key.old, key.new));
        if !ptr::eq(old, new) {
            let o = self.cmp.old.normalize(old)?;
            let n = self.cmp.new.normalize(new)?;
            self.cmp
                .compare_bodies(&mut cx, &FieldPath::root(), &o, &n, false)?;
        }
        let paths: usize = cx
            .diff
            .changes
            .iter()
            .map(|c| c.path.segments().len())
            .chain(cx.diff.edges.iter().map(|e| e.path.segments().len()))
            .sum();
        self.cmp
            .budget
            .spend(1 + cx.diff.changes.len() + cx.diff.edges.len() + paths)?;
        cx.diff.origins = self.intern_origins(&cx.diff.changes);
        let diff = Rc::new(cx.diff);
        self.memo.insert(key, Rc::clone(&diff));
        Ok(diff)
    }

    fn intern_origins(&mut self, changes: &[LocalChange]) -> Vec<Option<u32>> {
        let mut ordinals: HashMap<(NodePair, &FieldPath, &'static str), u32> = HashMap::new();
        changes
            .iter()
            .map(|change| {
                if change.severity == Severity::Info && !self.options.include_info {
                    return None;
                }
                let code = change.kind.code();
                let ordinal = ordinals
                    .entry((change.site, &change.path, code))
                    .or_insert(0);
                let origin = Origin {
                    site: change.site,
                    path: change.path.clone(),
                    code,
                    ordinal: *ordinal,
                };
                *ordinal += 1;
                let next = u32::try_from(self.origins.len()).unwrap_or(u32::MAX);
                Some(*self.origins.entry(origin).or_insert(next))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::budget::STEPS_PER_NODE;

    const OLD: &str = include_str!("../tests/fixtures/stripe-2022-08-01.json");
    const NEW: &str = include_str!("../tests/fixtures/stripe-2022-11-15.json");

    /// An enterprise-shaped API: 300 resources inheriting two shared bases
    /// through `allOf`, linking to each other, each with five operations
    /// (1,500 in all) and shared parameters. The new version adds a required
    /// field to the base every resource inherits, so the change fans out to
    /// every operation.
    fn enterprise_spec(new_version: bool) -> Value {
        const RESOURCES: usize = 300;
        let mut schemas = serde_json::Map::new();
        let mut base_props = serde_json::Map::new();
        for i in 0..20 {
            base_props.insert(format!("b{i}"), json!({"type": "string"}));
        }
        let mut base_required = vec![json!("b0")];
        if new_version {
            base_props.insert("tenant".into(), json!({"type": "string"}));
            base_required.push(json!("tenant"));
        }
        schemas.insert(
            "base".into(),
            json!({"type": "object", "required": base_required, "properties": base_props}),
        );
        schemas.insert(
            "status".into(),
            json!({"type": "string", "enum": ["active", "archived", "deleted"]}),
        );
        schemas.insert(
            "auditable".into(),
            json!({"allOf": [
                {"$ref": "#/components/schemas/base"},
                {"properties": {
                    "created_by": {"type": "string"}, "updated_by": {"type": "string"},
                    "status": {"$ref": "#/components/schemas/status"}
                }}
            ]}),
        );
        let mut paths = serde_json::Map::new();
        for r in 0..RESOURCES {
            let mut own = serde_json::Map::new();
            for f in 0..15 {
                own.insert(format!("f{f}"), json!({"type": "string", "maxLength": 200}));
            }
            for link in 1..=3 {
                own.insert(
                    format!("link{link}"),
                    json!({"$ref": format!("#/components/schemas/res{}", (r + link) % RESOURCES)}),
                );
            }
            schemas.insert(
                format!("res{r}"),
                json!({"allOf": [
                    {"$ref": "#/components/schemas/auditable"},
                    {"type": "object", "properties": own}
                ]}),
            );
            let item = json!({"$ref": format!("#/components/schemas/res{r}")});
            let ok = |schema: &Value| {
                json!({"200": {"description": "ok",
                    "content": {"application/json": {"schema": schema}}}})
            };
            let page = json!({"type": "object", "properties": {
                "data": {"type": "array", "items": item}, "next": {"type": "string"}}});
            let params = json!([
                {"$ref": "#/components/parameters/limit"},
                {"$ref": "#/components/parameters/cursor"}
            ]);
            let body = json!({"required": true,
                "content": {"application/json": {"schema": item}}});
            let id = json!([{"name": "id", "in": "path", "required": true,
                "schema": {"type": "string"}}]);
            paths.insert(
                format!("/r{r}"),
                json!({
                    "get": {"parameters": params, "responses": ok(&page)},
                    "post": {"requestBody": body, "responses": ok(&item)}
                }),
            );
            paths.insert(
                format!("/r{r}/{{id}}"),
                json!({
                    "parameters": id,
                    "get": {"responses": ok(&item)},
                    "patch": {"requestBody": body, "responses": ok(&item)},
                    "delete": {"responses": {"204": {"description": "gone"}}}
                }),
            );
        }
        json!({
            "openapi": "3.0.3",
            "info": {"title": "Enterprise", "version": if new_version { "2" } else { "1" }},
            "paths": paths,
            "components": {
                "schemas": schemas,
                "parameters": {
                    "limit": {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                    "cursor": {"name": "cursor", "in": "query", "schema": {"type": "string"}}
                }
            }
        })
    }

    fn inline_shape<'a>(normalized: &Normalized<'a>) -> Rc<Shape<'a>> {
        match &normalized.body {
            Body::Inline(shape) => Rc::clone(shape),
            Body::Ref { name } => panic!("expected an inline shape, got {name}"),
        }
    }

    #[test]
    fn discriminator_values_read_each_mapping_entry_once() {
        // `branches` `$ref` branches the mapping does not name, against a
        // mapping of `entries`: each branch scanned the whole mapping.
        let (branches, entries) = (300, 300);
        let mapping: serde_json::Map<String, Value> = (0..entries)
            .map(|i| (format!("k{i}"), json!(format!("#/components/schemas/m{i}"))))
            .collect();
        let schema = json!({"discriminator": {"propertyName": "kind", "mapping": mapping}});
        let doc = Document::from_value(json!({"openapi": "3.0.0", "paths": {}})).unwrap();
        let budget = Budget::with_limit(u64::MAX);
        let normalized = Normalizer::new(&doc, &budget).normalize(&schema).unwrap();
        let shape = inline_shape(&normalized);
        let discriminator = shape.discriminator.as_ref().unwrap();
        let names: Vec<String> = (0..branches).map(|i| format!("b{i}")).collect();
        let branches: Vec<Branch<'_>> = names
            .iter()
            .map(|name| Branch {
                base: name.clone(),
                label: name.clone(),
                normalized: Normalized {
                    site: Site::default(),
                    body: Body::Ref {
                        name: name.as_str(),
                    },
                    node: &schema,
                },
            })
            .collect();
        schema::MAPPING_READS.with(|reads| reads.set(0));
        let budget = Budget::with_limit(u64::MAX);
        let values = discriminator_values(discriminator, &branches, &budget).unwrap();
        assert!(budget.used() >= u64::try_from(entries + branches.len()).unwrap());
        assert_eq!(values.len(), entries + branches.len());
        let reads = schema::MAPPING_READS.with(std::cell::Cell::get);
        assert!(reads <= entries + branches.len(), "{reads} mapping reads");
    }

    #[test]
    fn enum_changes_are_charged_before_serializing_and_reported_once() {
        // Fifty copies of one 1,600-byte value: the removal copies it once,
        // and every copy is charged before any is serialized.
        let doc = Document::from_value(json!({"openapi": "3.0.0", "paths": {}})).unwrap();
        let old = json!({"enum": vec!["v".repeat(1600); 50]});
        let new = json!({"enum": ["w"]});
        let free = Budget::with_limit(u64::MAX);
        let normalizer = Normalizer::new(&doc, &free);
        let a = inline_shape(&normalizer.normalize(&old).unwrap());
        let b = inline_shape(&normalizer.normalize(&new).unwrap());
        let site = (ptr::null(), ptr::null());

        let budget = Budget::with_limit(u64::MAX);
        let mut cx = PairCx::new(Direction::Outbound, &budget, site);
        compare_enum(&mut cx, &FieldPath::root(), &a, &b).unwrap();
        let kinds: Vec<&ChangeKind> = cx.diff.changes.iter().map(|c| &c.kind).collect();
        assert_eq!(
            kinds,
            [
                &ChangeKind::EnumValueRemoved {
                    value: json!("v".repeat(1600))
                },
                &ChangeKind::EnumValueAdded { value: json!("w") }
            ]
        );
        assert!(budget.used() >= 50 * 1600 / 16, "{}", budget.used());

        let budget = Budget::with_limit(1_000);
        let mut cx = PairCx::new(Direction::Outbound, &budget, site);
        assert!(compare_enum(&mut cx, &FieldPath::root(), &a, &b).is_err());
        assert!(cx.diff.changes.is_empty());
    }

    #[test]
    fn enterprise_scale_fan_out_uses_a_small_share_of_the_work_budget() {
        let old = Document::from_value(enterprise_spec(false)).unwrap();
        let new = Document::from_value(enterprise_spec(true)).unwrap();
        let nodes = u64::try_from(old.node_count() + new.node_count()).unwrap();
        let budget = Budget::for_documents(&old, &new);
        let diff = diff_with_budget(&old, &new, &DiffOptions::default(), &budget).unwrap();
        let used = budget.used();
        eprintln!(
            "enterprise: {used} steps for {nodes} JSON values ({} per 100 values), \
             {} changes, limit {}",
            used * 100 / nodes,
            diff.changes.len(),
            budget.limit()
        );
        // The new required field reaches every create and update.
        assert_eq!(
            diff.summary().operations_broken,
            600,
            "{:?}",
            diff.summary()
        );
        assert!(used * 4 < nodes * STEPS_PER_NODE, "{used} steps");
    }

    /// The work a real spec needs grows with its size; the budget's per-node
    /// allowance must leave a wide margin over it.
    #[test]
    fn stripe_upgrade_uses_a_small_share_of_the_work_budget() {
        let old = Document::parse(OLD.as_bytes()).unwrap();
        let new = Document::parse(NEW.as_bytes()).unwrap();
        let nodes = u64::try_from(old.node_count() + new.node_count()).unwrap();
        for follow_expansions in [false, true] {
            let options = DiffOptions {
                follow_expansions,
                ..DiffOptions::default()
            };
            let budget = Budget::for_documents(&old, &new);
            let diff = diff_with_budget(&old, &new, &options, &budget).unwrap();
            let used = budget.used();
            eprintln!(
                "follow_expansions={follow_expansions}: {used} steps for {nodes} JSON values \
                 ({} per 100 values), {} changes, limit {}",
                used * 100 / nodes,
                diff.changes.len(),
                budget.limit()
            );
            assert!(used * 4 < nodes * STEPS_PER_NODE, "{used} steps");
        }
    }
}
