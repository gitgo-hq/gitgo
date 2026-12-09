//! Pairs a GraphQL [`SpecDiff`] with the usages whose documents read or send
//! what changed.
//!
//! A change is about a type coordinate (`Order.fulfillments`,
//! `Query.orders(first:)`, `ProductInput.title`, `Status.OPEN`), and the same
//! type is reachable from many queries, so a usage's paths (see
//! [`crate::document`]) are first resolved against the schema the code was
//! written for, and the coordinates compared after.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use gitgo_core::{
    ApiUsage, ByteRange, ChangeKind, ContractPart, FieldPath, FieldSegment, FieldUse, Impact,
    MatchConfidence, SemanticChange, Severity, SpecDiff,
};

use crate::document::{
    ARGUMENTS, ENUM_PREFIX, FRAGMENT, OBJECT, OPEN_OBJECT, VARIABLE_PREFIX, is_graphql_path,
};
use crate::parser::OpKind;
use crate::schema::{Field, InputValue, Schema, TypeKind};

/// Impacts of `diff` (made by [`crate::diff_schemas`]) on the GraphQL usages
/// among `usages`, resolved against `schema`, the older of the two schemas.
/// Usages without GraphQL paths are ignored; pass only usages of the API the
/// schemas describe. Sorted by position, without repeats.
///
/// * A change to a selected field, an argument, an input field, an enum
///   literal or a type condition hits that use with
///   [`MatchConfidence::Exact`].
/// * An argument that is new and required, or now required without a
///   default, hits each selection of the field that does not pass it; an
///   input field likewise each object literal (or variable object) of that
///   type that lacks it. Both with [`MatchConfidence::Operation`]. Code that
///   already passes the value is not hit.
/// * A new enum value or union / interface member hits each selection of a
///   field returning that type with [`MatchConfidence::Operation`]: the code
///   may not handle it.
///
/// Every impact is kept, however many there are: n selections of a field
/// whose type gains m enum values make n * m of them. Code from an untrusted
/// source (a fork's pull request) goes through [`match_impacts_bounded`].
pub fn match_impacts(schema: &Schema, diff: &SpecDiff, usages: &[ApiUsage]) -> Vec<Impact> {
    let unbounded = Limits {
        file: usize::MAX,
        scan: usize::MAX,
    };
    match_within(schema, diff, usages, unbounded).impacts
}

/// Impacts the usages of one file may have in [`match_impacts_bounded`].
/// One selection meets each change to what it reads, so a few kilobytes of
/// document against a type that gains a few hundred enum values made tens
/// of thousands, and a little more made millions, each with its own copy of
/// the change and usage. A real file has a few impacts per call it makes.
pub const MAX_FILE_IMPACTS: usize = 2_000;

/// Impacts all usages together may have in [`match_impacts_bounded`]: many
/// files at [`MAX_FILE_IMPACTS`] would still add up without it.
pub const MAX_SCAN_IMPACTS: usize = 20_000;

/// What [`match_impacts_bounded`] found, and where it stopped short.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchedImpacts {
    /// As [`match_impacts`] returns them: sorted by position, without repeats.
    pub impacts: Vec<Impact>,
    /// Files whose usages had more than [`MAX_FILE_IMPACTS`] impacts: their
    /// first impacts are kept and the rest left out. Sorted.
    pub capped_files: Vec<String>,
    /// The usages had more than [`MAX_SCAN_IMPACTS`] impacts in all:
    /// matching stopped there, so later usages may have more.
    pub scan_capped: bool,
}

impl MatchedImpacts {
    /// Whether every impact is listed: no cap was reached.
    pub fn is_complete(&self) -> bool {
        self.capped_files.is_empty() && !self.scan_capped
    }
}

/// [`match_impacts`] with at most [`MAX_FILE_IMPACTS`] impacts per file and
/// [`MAX_SCAN_IMPACTS`] in all. A result past either is not complete
/// ([`MatchedImpacts::is_complete`]) and names the files cut short.
pub fn match_impacts_bounded(
    schema: &Schema,
    diff: &SpecDiff,
    usages: &[ApiUsage],
) -> MatchedImpacts {
    let limits = Limits {
        file: MAX_FILE_IMPACTS,
        scan: MAX_SCAN_IMPACTS,
    };
    match_within(schema, diff, usages, limits)
}

/// Impacts kept per file and in all.
#[derive(Debug, Clone, Copy)]
struct Limits {
    file: usize,
    scan: usize,
}

/// Which limit an impact would have passed.
enum Over {
    File,
    Scan,
}

fn match_within(
    schema: &Schema,
    diff: &SpecDiff,
    usages: &[ApiUsage],
    limits: Limits,
) -> MatchedImpacts {
    let index = Index::new(schema, diff);
    let mut out = Vec::new();
    let mut per_file: HashMap<&str, usize> = HashMap::new();
    let mut capped_files: BTreeSet<&str> = BTreeSet::new();
    let mut scan_capped = false;
    'usages: for usage in usages {
        let file = usage.span.file.as_str();
        if capped_files.contains(file) {
            continue;
        }
        let uses: Vec<&FieldUse> = usage
            .response_fields
            .iter()
            .chain(&usage.arguments)
            .filter(|u| is_graphql_path(&u.path))
            .collect();
        if uses.is_empty() {
            continue;
        }
        let present = Present::new(uses.iter().map(|u| &u.path).collect());
        let selections = Selections::new(&uses);
        let copy = impact_usage(usage);
        let mut by_start: Option<ByStart<'_>> = None;
        for field in uses.iter().copied() {
            let Some(target) = resolve(schema, field.path.segments()) else {
                continue;
            };
            // Items of a list variable share their paths (`<$Part>[].title`):
            // each item is checked against the uses inside its own span.
            let item: Present<'_>;
            let present = if is_list_item(&field.path) {
                item = Present::new(
                    by_start
                        .get_or_insert_with(|| ByStart::new(&uses))
                        .paths_within(field.span.bytes),
                );
                &item
            } else {
                &present
            };
            let mut over = None;
            let kept = per_file.entry(file).or_insert(0);
            index.hits(
                &target,
                field,
                present,
                &selections,
                &mut |change, confidence| {
                    if *kept >= limits.file {
                        over = Some(Over::File);
                    } else if out.len() >= limits.scan {
                        over = Some(Over::Scan);
                    } else {
                        *kept += 1;
                        out.push(Impact {
                            change: change.clone(),
                            usage: ApiUsage::clone(&copy),
                            field: Some(field.clone()),
                            confidence,
                        });
                    }
                    over.is_none()
                },
            );
            match over {
                Some(Over::Scan) => {
                    scan_capped = true;
                    break 'usages;
                }
                Some(Over::File) => {
                    capped_files.insert(file);
                    continue 'usages;
                }
                None => {}
            }
        }
    }
    out.sort_by(|a, b| {
        let (fa, fb) = (a.focus(), b.focus());
        (&fa.file, fa.bytes, a.change.rule_id(), &a.change.message)
            .cmp(&(&fb.file, fb.bytes, b.change.rule_id(), &b.change.message))
            .then(b.confidence.cmp(&a.confidence))
    });
    out.dedup_by(|a, b| {
        a.focus() == b.focus() && a.change == b.change && a.usage.span == b.usage.span
    });
    MatchedImpacts {
        impacts: out,
        capped_files: capped_files.into_iter().map(str::to_owned).collect(),
        scan_capped,
    }
}

/// Reports a hit; answers whether to look for more.
type Hit<'h> = dyn FnMut(&SemanticChange, MatchConfidence) -> bool + 'h;

/// What a use's path names, resolved against the schema.
#[derive(Debug)]
pub(crate) enum Target<'s> {
    Field {
        parent: &'s str,
        name: &'s str,
        def: &'s Field,
    },
    TypeCondition {
        parent: Option<&'s str>,
        ty: &'s str,
    },
    Argument {
        parent: &'s str,
        field: &'s str,
        name: &'s str,
    },
    InputField {
        owner: &'s str,
        name: &'s str,
        /// The named type of the field's value.
        value: &'s str,
    },
    /// An object literal or a variable object of input type `ty`; `prefix`
    /// is the path its fields hang off.
    Object {
        ty: &'s str,
        prefix: FieldPath,
    },
    EnumLiteral {
        ty: &'s str,
        value: &'s str,
    },
}

enum State<'s> {
    /// Selecting fields of an object, interface or union.
    Output(&'s str),
    /// After `<@arg>`: the arguments of `parent.field`.
    Arguments(&'s str, &'s str, &'s Field),
    /// Inside an input value of named type.
    Input(&'s str),
}

pub(crate) fn resolve<'s>(schema: &'s Schema, segments: &[FieldSegment]) -> Option<Target<'s>> {
    let (first, rest) = segments.split_first()?;
    let FieldSegment::Variant(first) = first else {
        return None;
    };
    let (mut state, rest) = if let Some(kind) = OpKind::parse(first) {
        (State::Output(schema.root(kind)?), rest)
    } else if first == FRAGMENT {
        let (FieldSegment::Variant(on), rest) = rest.split_first()? else {
            return None;
        };
        let ty = schema.types().get_key_value(on.as_str())?.0.as_str();
        if rest.is_empty() {
            return Some(Target::TypeCondition { parent: None, ty });
        }
        (State::Output(ty), rest)
    } else {
        let name = first.strip_prefix(VARIABLE_PREFIX)?;
        let ty = schema.types().get_key_value(name)?.0.as_str();
        if rest.is_empty() {
            return Some(Target::Object {
                ty,
                prefix: FieldPath::root().child(FieldSegment::Variant(first.clone())),
            });
        }
        (State::Input(ty), rest)
    };
    let mut last_field: Option<(&str, &str, &Field)> = None;
    for (i, segment) in rest.iter().enumerate() {
        let last = i + 1 == rest.len();
        state = match (state, segment) {
            (State::Output(parent), FieldSegment::Property(name)) => {
                let (name, def) = schema.get(parent)?.fields.get_key_value(name.as_str())?;
                if last {
                    return Some(Target::Field { parent, name, def });
                }
                last_field = Some((parent, name, def));
                State::Output(def.ty.named())
            }
            (State::Output(_), FieldSegment::Variant(v)) if v == ARGUMENTS => {
                let (owner, field, def) = last_field?;
                State::Arguments(owner, field, def)
            }
            (State::Output(parent), FieldSegment::Variant(on)) => {
                let ty = schema.types().get_key_value(on.as_str())?.0.as_str();
                if last {
                    return Some(Target::TypeCondition {
                        parent: Some(parent),
                        ty,
                    });
                }
                last_field = None;
                State::Output(ty)
            }
            (State::Arguments(parent, field, def), FieldSegment::Property(name)) => {
                let (name, arg) = def.args.get_key_value(name.as_str())?;
                if last {
                    return Some(Target::Argument {
                        parent,
                        field,
                        name,
                    });
                }
                State::Input(arg.ty.named())
            }
            (State::Input(owner), FieldSegment::Property(name)) => {
                let (name, value): (&String, &InputValue) = schema
                    .get(owner)?
                    .input_fields
                    .get_key_value(name.as_str())?;
                if last {
                    return Some(Target::InputField {
                        owner,
                        name,
                        value: value.ty.named(),
                    });
                }
                State::Input(value.ty.named())
            }
            // `<$Type>[]`: the items of a list the calling code passes.
            (State::Input(ty), FieldSegment::Items) if last => {
                return Some(Target::Object {
                    ty,
                    prefix: segments.iter().cloned().collect(),
                });
            }
            (State::Input(ty), FieldSegment::Items) => State::Input(ty),
            (State::Input(ty), FieldSegment::Variant(v)) if last && v == OBJECT => {
                let prefix: FieldPath = segments[..segments.len() - 1].iter().cloned().collect();
                return Some(Target::Object { ty, prefix });
            }
            (State::Input(ty), FieldSegment::Variant(v)) if last => {
                let value = v.strip_prefix(ENUM_PREFIX)?;
                let (value, _) = schema.get(ty)?.values.get_key_value(value)?;
                return Some(Target::EnumLiteral { ty, value });
            }
            _ => return None,
        };
    }
    None
}

/// The changes of one diff, by the coordinate they are about.
#[derive(Default)]
struct Index<'d> {
    /// `(type, field)`: output and root field changes.
    fields: HashMap<(&'d str, &'d str), Vec<&'d SemanticChange>>,
    /// `(type, field, argument)`.
    arguments: HashMap<(&'d str, &'d str, &'d str), Vec<&'d SemanticChange>>,
    /// `(type, field)` -> arguments that are new and required, or now
    /// required without a default.
    required_arguments: HashMap<(&'d str, &'d str), Vec<(&'d str, &'d SemanticChange)>>,
    /// `(input type, field)`.
    input_fields: HashMap<(&'d str, &'d str), Vec<&'d SemanticChange>>,
    /// input type -> fields that are new and required, or now required
    /// without a default.
    required_inputs: HashMap<&'d str, Vec<(&'d str, &'d SemanticChange)>>,
    /// `(enum, value)`: removed or deprecated values.
    enum_values: HashMap<(&'d str, String), Vec<&'d SemanticChange>>,
    /// Risky additions to a type a field may return: enum values, union and
    /// interface members.
    additions: HashMap<&'d str, Vec<&'d SemanticChange>>,
    /// `(abstract type, member)`: members that were dropped.
    removed_members: HashMap<(&'d str, &'d str), Vec<&'d SemanticChange>>,
    /// Whole-type changes: removed, or a different kind.
    types: HashMap<&'d str, Vec<&'d SemanticChange>>,
}

impl<'d> Index<'d> {
    fn new(schema: &Schema, diff: &'d SpecDiff) -> Self {
        let mut index = Self::default();
        for change in &diff.changes {
            let Some(owner) = change.location.schema.as_deref() else {
                continue;
            };
            let path: Vec<&str> = change.location.field_path.property_chain().collect();
            let owner_kind = schema.get(owner).map(|t| t.kind);
            match (&change.location.part, &change.kind, path.as_slice()) {
                (ContractPart::Operation, ChangeKind::OperationAdded, _) => {}
                (ContractPart::Operation, _, []) => {
                    index.types.entry(owner).or_default().push(change);
                }
                (_, ChangeKind::VariantRemoved { variant }, []) => {
                    index
                        .removed_members
                        .entry((owner, variant.as_str()))
                        .or_default()
                        .push(change);
                }
                (_, ChangeKind::VariantAdded { .. }, []) => {
                    index.additions.entry(owner).or_default().push(change);
                }
                (_, ChangeKind::EnumValueRemoved { value }, []) => {
                    if let Some(value) = value.as_str() {
                        index
                            .enum_values
                            .entry((owner, value.to_owned()))
                            .or_default()
                            .push(change);
                    }
                }
                (_, ChangeKind::EnumValueAdded { .. }, []) => {
                    if change.severity >= Severity::Risky {
                        index.additions.entry(owner).or_default().push(change);
                    }
                }
                (_, _, [value]) if owner_kind == Some(TypeKind::Enum) => {
                    index
                        .enum_values
                        .entry((owner, (*value).to_owned()))
                        .or_default()
                        .push(change);
                }
                (ContractPart::Operation | ContractPart::Response { .. }, _, [field]) => {
                    index.fields.entry((owner, field)).or_default().push(change);
                }
                (ContractPart::RequestBody { .. }, kind, [field, argument]) => {
                    if must_send(kind) {
                        index
                            .required_arguments
                            .entry((owner, field))
                            .or_default()
                            .push((argument, change));
                    } else {
                        index
                            .arguments
                            .entry((owner, field, argument))
                            .or_default()
                            .push(change);
                    }
                }
                (ContractPart::RequestBody { .. }, kind, [field]) => {
                    if must_send(kind) {
                        index
                            .required_inputs
                            .entry(owner)
                            .or_default()
                            .push((field, change));
                    } else {
                        index
                            .input_fields
                            .entry((owner, field))
                            .or_default()
                            .push(change);
                    }
                }
                _ => {}
            }
        }
        index
    }

    fn hits(
        &self,
        target: &Target<'_>,
        field: &FieldUse,
        present: &Present<'_>,
        selections: &Selections<'_>,
        hit: &mut Hit<'_>,
    ) {
        match target {
            Target::Field { parent, name, def } => {
                if !exact(self.fields.get(&(*parent, *name)), hit) {
                    return;
                }
                let args = field
                    .path
                    .child(FieldSegment::Variant(ARGUMENTS.to_owned()));
                for (argument, change) in self
                    .required_arguments
                    .get(&(*parent, *name))
                    .into_iter()
                    .flatten()
                {
                    let sent = args.child(FieldSegment::Property((*argument).to_owned()));
                    if present.contains(&sent) && selections.passes(field, &sent) {
                        continue;
                    }
                    if !hit(change, MatchConfidence::Operation) {
                        return;
                    }
                }
                for change in self.additions.get(def.ty.named()).into_iter().flatten() {
                    if !hit(change, MatchConfidence::Operation) {
                        return;
                    }
                }
            }
            Target::TypeCondition { parent, ty } => {
                if exact(self.types.get(ty), hit)
                    && let Some(parent) = parent
                {
                    exact(self.removed_members.get(&(*parent, *ty)), hit);
                }
            }
            Target::Argument {
                parent,
                field: owner_field,
                name,
            } => {
                exact(self.arguments.get(&(*parent, *owner_field, *name)), hit);
            }
            Target::InputField { owner, name, value } => {
                if !exact(self.types.get(owner), hit) {
                    return;
                }
                if !exact(self.input_fields.get(&(*owner, *name)), hit) {
                    return;
                }
                // Inside a variable value the calling code builds, nested
                // objects carry no `<{}>` marker: an input object field with
                // fields of its own under it (or under `[]`) is one.
                if is_variable_value(&field.path) {
                    for prefix in [field.path.clone(), field.path.child(FieldSegment::Items)] {
                        if present.has_fields(&prefix)
                            && !self.missing_inputs(value, &prefix, present, hit)
                        {
                            return;
                        }
                    }
                }
            }
            Target::Object { ty, prefix } => {
                if !exact(self.types.get(ty), hit) {
                    return;
                }
                self.missing_inputs(ty, prefix, present, hit);
            }
            Target::EnumLiteral { ty, value } => {
                if !exact(self.types.get(ty), hit) {
                    return;
                }
                exact(self.enum_values.get(&(*ty, (*value).to_owned())), hit);
            }
        }
    }
}

impl Index<'_> {
    /// The required fields of input type `ty` that an object at `prefix`
    /// leaves out. Nothing for an object with members that cannot be seen.
    /// False once `hit` asks to stop.
    fn missing_inputs(
        &self,
        ty: &str,
        prefix: &FieldPath,
        present: &Present<'_>,
        hit: &mut Hit<'_>,
    ) -> bool {
        if present.contains(&prefix.child(FieldSegment::Variant(OPEN_OBJECT.to_owned()))) {
            return true;
        }
        for (name, change) in self.required_inputs.get(ty).into_iter().flatten() {
            let sent = prefix.child(FieldSegment::Property((*name).to_owned()));
            if !present.contains(&sent) && !hit(change, MatchConfidence::Operation) {
                return false;
            }
        }
        true
    }
}

/// True for `<$Type>[]`: one item of a list variable from the calling code.
fn is_list_item(path: &FieldPath) -> bool {
    matches!(
        path.segments(),
        [FieldSegment::Variant(v), FieldSegment::Items] if v.starts_with(VARIABLE_PREFIX)
    )
}

fn within(inner: ByteRange, outer: ByteRange) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// The uses of one usage by where they start, so the uses inside one list
/// item are found without scanning every use for every item: a variable
/// holding thousands of items made that scan quadratic.
struct ByStart<'u> {
    /// Uses with `start <= end`, sorted by `start`.
    sorted: Vec<&'u FieldUse>,
    /// Uses with `end < start`, which no scanner makes: checked one by one.
    reversed: Vec<&'u FieldUse>,
}

impl<'u> ByStart<'u> {
    fn new(uses: &[&'u FieldUse]) -> Self {
        let (mut sorted, reversed): (Vec<&FieldUse>, Vec<&FieldUse>) = uses
            .iter()
            .copied()
            .partition(|u| u.span.bytes.start <= u.span.bytes.end);
        sorted.sort_by_key(|u| u.span.bytes.start);
        Self { sorted, reversed }
    }

    /// The paths of the uses [`within`] `outer`. A use inside starts inside
    /// too, so only the run of uses starting in `outer` is checked.
    fn paths_within(&self, outer: ByteRange) -> HashSet<&'u FieldPath> {
        let from = self
            .sorted
            .partition_point(|u| u.span.bytes.start < outer.start);
        self.sorted[from..]
            .iter()
            .take_while(|u| u.span.bytes.start <= outer.end)
            .chain(&self.reversed)
            .filter(|u| within(u.span.bytes, outer))
            .map(|&u| &u.path)
            .collect()
    }
}

/// The most field uses (arguments and response reads together) a usage may
/// have and still be copied whole into each of its impacts. Every impact
/// carries its own copy of the usage, and a usage with n uses of a changed
/// field has n impacts, so whole copies cost n²: a document reading a field
/// 20,000 times needed 400 million field copies. Past this, each impact's
/// copy leaves the two lists empty. The impact's `field` still names the
/// use it hits, and the report's usage list keeps every use.
const MAX_FIELDS_PER_IMPACT_USAGE: usize = 64;

/// The copy of `usage` its impacts carry: whole, or past
/// [`MAX_FIELDS_PER_IMPACT_USAGE`] without its field lists. Made once per
/// usage.
fn impact_usage(usage: &ApiUsage) -> Cow<'_, ApiUsage> {
    if usage.arguments.len() + usage.response_fields.len() <= MAX_FIELDS_PER_IMPACT_USAGE {
        Cow::Borrowed(usage)
    } else {
        Cow::Owned(ApiUsage {
            vendor: usage.vendor.clone(),
            kind: usage.kind,
            language: usage.language,
            span: usage.span.clone(),
            sdk_path: usage.sdk_path.clone(),
            operation: usage.operation.clone(),
            method: usage.method,
            arguments: Vec::new(),
            response_fields: Vec::new(),
        })
    }
}

/// Where each path is used in one usage, to tell apart selections of the same
/// field: aliases are dropped from paths, so `a: orders(first: 10)` and
/// `b: orders` are both `$<query>.orders`, and the argument the first passes
/// must not count for the second.
struct Selections<'u> {
    uses: &'u [&'u FieldUse],
    /// Path -> the distinct starts of its uses, sorted. Made on first use.
    starts: OnceCell<HashMap<&'u FieldPath, Vec<usize>>>,
}

impl<'u> Selections<'u> {
    fn new(uses: &'u [&'u FieldUse]) -> Self {
        Self {
            uses,
            starts: OnceCell::new(),
        }
    }

    fn starts(&self, path: &FieldPath) -> &[usize] {
        let starts = self.starts.get_or_init(|| {
            let mut starts: HashMap<&FieldPath, Vec<usize>> = HashMap::new();
            for u in self.uses {
                starts.entry(&u.path).or_default().push(u.span.bytes.start);
            }
            for list in starts.values_mut() {
                list.sort_unstable();
                list.dedup();
            }
            starts
        });
        starts.get(path).map_or(&[][..], Vec::as_slice)
    }

    /// True when `argument` (a path the usage has) is passed at the
    /// selection `field`. A document writes a field's arguments right after
    /// its name, so they are the uses of `argument` from `field` up to the
    /// next selection with the same path; the first selection also takes any
    /// before it. A path selected at one place keeps every use of the
    /// argument, as before.
    fn passes(&self, field: &FieldUse, argument: &FieldPath) -> bool {
        let selections = self.starts(&field.path);
        if selections.len() < 2 {
            return true;
        }
        let start = field.span.bytes.start;
        let next = selections.partition_point(|&s| s <= start);
        let from = if next <= 1 { 0 } else { start };
        let to = selections.get(next).copied().unwrap_or(usize::MAX);
        let sent = self.starts(argument);
        let first = sent.partition_point(|&s| s < from);
        sent.get(first).is_some_and(|&s| s < to)
    }
}

/// True for a path under `<$Type>`: a variable value from the calling code.
fn is_variable_value(path: &FieldPath) -> bool {
    matches!(
        path.segments().first(),
        Some(FieldSegment::Variant(v)) if v.starts_with(VARIABLE_PREFIX)
    )
}

/// The paths a usage (or one list item of it) uses.
struct Present<'u> {
    paths: HashSet<&'u FieldPath>,
    /// Each path that has a field directly under it in `paths`, made on
    /// first use. Asking `paths` instead walked the whole set, and its
    /// capacity grows with the uses even when few paths differ, so a
    /// variable with thousands of items took time with the square of them.
    with_fields: OnceCell<HashSet<&'u [FieldSegment]>>,
}

impl<'u> Present<'u> {
    fn new(paths: HashSet<&'u FieldPath>) -> Self {
        Self {
            paths,
            with_fields: OnceCell::new(),
        }
    }

    fn contains(&self, path: &FieldPath) -> bool {
        self.paths.contains(path)
    }

    /// True when some path names a field directly under `prefix`.
    fn has_fields(&self, prefix: &FieldPath) -> bool {
        self.with_fields
            .get_or_init(|| {
                self.paths
                    .iter()
                    .filter_map(|&p| match p.segments().split_last() {
                        Some((FieldSegment::Property(_), parent)) => Some(parent),
                        _ => None,
                    })
                    .collect()
            })
            .contains(prefix.segments())
    }
}

/// True for a change that breaks the code that leaves the value out: a new
/// required argument or input field, or one now required with no default.
/// A value that only stopped accepting null (it has a default) is not one:
/// leaving it out still works.
fn must_send(kind: &ChangeKind) -> bool {
    match kind {
        ChangeKind::PropertyAdded { required } => *required,
        ChangeKind::PropertyBecameRequired => true,
        _ => false,
    }
}

/// Every change in `list`, at [`MatchConfidence::Exact`]. False once `hit`
/// asks to stop.
fn exact(list: Option<&Vec<&SemanticChange>>, hit: &mut Hit<'_>) -> bool {
    list.into_iter()
        .flatten()
        .all(|change| hit(change, MatchConfidence::Exact))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::differ::{DiffOptions, diff_schemas};
    use crate::document::{document_uses, variable_root};
    use gitgo_core::{ByteRange, Language, Point, Span, UsageKind};
    use pretty_assertions::assert_eq;

    const OLD: &str = r"
        type Query { orders(first: Int, query: String): [Order!]! node(id: ID!): Node }
        type Mutation { productCreate(input: ProductInput!): Product }
        interface Node { id: ID! }
        type Order implements Node { id: ID! status: Status legacyNote: String total: Float }
        type Product implements Node { id: ID! title: String }
        enum Status { OPEN CLOSED }
        enum Kind { A B }
        input ProductInput { title: String kind: Kind tags: [String] }
    ";
    const NEW: &str = r"
        type Query { orders(first: Int!, sortKey: String!): [Order!]! node(id: ID!): Node }
        type Mutation { productCreate(input: ProductInput!): Product }
        interface Node { id: ID! }
        type Order implements Node { id: ID! status: Status total: String }
        type Product { id: ID! title: String }
        enum Status { OPEN CLOSED HELD }
        enum Kind { A }
        input ProductInput { title: String! kind: Kind handle: String! }
    ";

    fn usage(text: &str, extra: Vec<FieldUse>) -> ApiUsage {
        let span = |range: ByteRange| Span {
            file: "app/orders.ts".into(),
            bytes: range,
            start: Point::default(),
            end: Point::default(),
        };
        let uses = document_uses(text).unwrap();
        let (mut response_fields, mut arguments) = (Vec::new(), Vec::new());
        for u in uses.uses {
            let field = FieldUse {
                path: u.path,
                span: span(u.range),
            };
            if u.role.is_response() {
                response_fields.push(field);
            } else {
                arguments.push(field);
            }
        }
        arguments.extend(extra);
        ApiUsage {
            vendor: "shopify".into(),
            kind: UsageKind::Call,
            language: Language::TypeScript,
            span: span(ByteRange {
                start: 0,
                end: text.len(),
            }),
            sdk_path: "admin.graphql".into(),
            operation: None,
            method: None,
            arguments,
            response_fields,
        }
    }

    fn matched(text: &str, extra: Vec<FieldUse>) -> Vec<String> {
        let old = Schema::parse(OLD).unwrap();
        let new = Schema::parse(NEW).unwrap();
        let diff = diff_schemas(&old, &new, &DiffOptions::default());
        match_impacts(&old, &diff, &[usage(text, extra)])
            .iter()
            .map(|i| {
                let at = i
                    .focus()
                    .bytes
                    .slice(text)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("<var>");
                format!("{at} {:?} {}", i.confidence, i.change.message)
            })
            .collect()
    }

    #[test]
    fn selections_arguments_and_literals_hit_their_coordinates() {
        let text = r"
          query { orders(first: 5, query: $q) { id legacyNote total status } }
          mutation { productCreate(input: {title: $t, kind: B, tags: []}) { id } }
        ";
        assert_eq!(
            matched(text, Vec::new()),
            [
                "orders Operation new required argument `sortKey: String!` on `Query.orders`",
                "query Exact argument `query` of `Query.orders` was removed",
                "legacyNote Exact field `Order.legacyNote` was removed",
                "total Exact field `Order.total` changed type from `Float` to `String`",
                "status Operation enum `Status` has a new value `HELD`",
                "{ Operation new required input field `ProductInput.handle: String!`",
                "B Exact enum `Kind` value `B` was removed",
                "tags Exact input field `ProductInput.tags` was removed",
            ]
        );
    }

    #[test]
    fn type_conditions_and_variables() {
        let text = r"
          query { node(id: 1) { id ... on Product { title } ... on Order { id } } }
          fragment P on Product { title }
          mutation($input: ProductInput!) { productCreate(input: $input) { id } }
        ";
        let span = Span {
            file: "app/orders.ts".into(),
            bytes: ByteRange { start: 0, end: 0 },
            start: Point::default(),
            end: Point::default(),
        };
        let root = variable_root("ProductInput");
        let extra = vec![
            FieldUse {
                path: root.clone(),
                span: span.clone(),
            },
            FieldUse {
                path: root.child(FieldSegment::Property("title".into())),
                span: span.clone(),
            },
            FieldUse {
                path: root.child(FieldSegment::Property("tags".into())),
                span,
            },
        ];
        let got = matched(text, extra);
        assert_eq!(
            got,
            [
                "<var> Exact input field `ProductInput.tags` was removed",
                "<var> Operation new required input field `ProductInput.handle: String!`",
                "Product Exact `Product` no longer implements interface `Node`",
            ]
        );
    }

    #[test]
    fn values_now_required_hit_only_where_left_out() {
        // `first` and `title` became required; the first test passes both.
        let text = "query { orders { id } } mutation { productCreate(input: {kind: A}) { id } }";
        assert_eq!(
            matched(text, Vec::new()),
            [
                "orders Operation argument `first` of `Query.orders` is now required (`Int` to `Int!`)",
                "orders Operation new required argument `sortKey: String!` on `Query.orders`",
                "{ Operation input field `ProductInput.title` is now required (`String` to `String!`)",
                "{ Operation new required input field `ProductInput.handle: String!`",
            ]
        );
    }

    #[test]
    fn an_argument_passed_at_one_selection_does_not_cover_another() {
        // Aliases give both selections the path `$<query>.orders`.
        let text = "query { a: orders(first: 10) { id } b: orders { id } }";
        let old = Schema::parse(OLD).unwrap();
        let diff = diff_schemas(&old, &Schema::parse(NEW).unwrap(), &DiffOptions::default());
        let impacts = match_impacts(&old, &diff, &[usage(text, Vec::new())]);
        let got: Vec<(usize, &ChangeKind, Severity, MatchConfidence)> = impacts
            .iter()
            .map(|i| {
                (
                    i.focus().bytes.start,
                    &i.change.kind,
                    i.change.severity,
                    i.confidence,
                )
            })
            .collect();
        let (a, b) = (text.find("orders").unwrap(), text.rfind("orders").unwrap());
        let required = ChangeKind::PropertyAdded { required: true };
        assert_eq!(
            got,
            [
                (a, &required, Severity::Breaking, MatchConfidence::Operation),
                (
                    b,
                    &ChangeKind::PropertyBecameRequired,
                    Severity::Breaking,
                    MatchConfidence::Operation
                ),
                (b, &required, Severity::Breaking, MatchConfidence::Operation),
            ],
            "{:#?}",
            impacts
                .iter()
                .map(|i| &i.change.message)
                .collect::<Vec<_>>()
        );
        // Passed at every selection: nothing to report about `first`.
        let text = "query { a: orders(first: 10) { id } b: orders(first: 5) { id } }";
        let impacts = match_impacts(&old, &diff, &[usage(text, Vec::new())]);
        assert!(
            impacts
                .iter()
                .all(|i| i.change.kind != ChangeKind::PropertyBecameRequired),
            "{impacts:#?}"
        );
    }

    #[test]
    fn nested_objects_in_a_variable_value() {
        // `{ input: { title: "x", parts: [{ title: "y" }] } }` from the calling
        // code: nested objects have no `<{}>` marker.
        const OLD: &str = "type Query { a: Int } type Mutation { m(input: In!): Int } \
                           input In { title: String parts: [Part!] } input Part { title: String }";
        const NEW: &str = "type Query { a: Int } type Mutation { m(input: In!): Int } \
                           input In { title: String parts: [Part!] } input Part { title: String sku: String! }";
        let old = Schema::parse(OLD).unwrap();
        let diff = diff_schemas(&old, &Schema::parse(NEW).unwrap(), &DiffOptions::default());
        let text = "mutation($input: In!) { m(input: $input) }";
        let span = Span {
            file: "app/orders.ts".into(),
            bytes: ByteRange { start: 0, end: 0 },
            start: Point::default(),
            end: Point::default(),
        };
        let root = variable_root("In");
        let parts = root.child(FieldSegment::Property("parts".into()));
        let extra: Vec<FieldUse> = [
            root.clone(),
            root.child(FieldSegment::Property("title".into())),
            parts.clone(),
            parts
                .child(FieldSegment::Items)
                .child(FieldSegment::Property("title".into())),
        ]
        .into_iter()
        .map(|path| FieldUse {
            path,
            span: span.clone(),
        })
        .collect();
        let got: Vec<String> = match_impacts(&old, &diff, &[usage(text, extra)])
            .iter()
            .map(|i| format!("{:?} {}", i.confidence, i.change.message))
            .collect();
        assert_eq!(
            got,
            ["Operation new required input field `Part.sku: String!`"]
        );
    }

    #[test]
    fn list_variables_and_open_objects() {
        // `$parts: [Part!]!` given `[{ title }]`; `$input: In` given
        // `{ ...rest, title }` with `rest` unknown.
        let old = "type Query { a: Int } type Mutation { m(parts: [Part!]!, input: In): Int } \
                   input Part { title: String } input In { title: String }";
        let new = "type Query { a: Int } type Mutation { m(parts: [Part!]!, input: In): Int } \
                   input Part { title: String sku: String! } input In { title: String code: String! }";
        let old = Schema::parse(old).unwrap();
        let diff = diff_schemas(&old, &Schema::parse(new).unwrap(), &DiffOptions::default());
        let text = "mutation($parts: [Part!]!, $input: In) { m(parts: $parts, input: $input) }";
        let span = Span {
            file: "app/orders.ts".into(),
            bytes: ByteRange { start: 0, end: 0 },
            start: Point::default(),
            end: Point::default(),
        };
        let parts = variable_root("Part").child(FieldSegment::Items);
        let input = variable_root("In");
        let extra: Vec<FieldUse> = [
            parts.clone(),
            parts.child(FieldSegment::Property("title".into())),
            input.clone(),
            input.child(FieldSegment::Property("title".into())),
            input.child(FieldSegment::Variant(OPEN_OBJECT.into())),
        ]
        .into_iter()
        .map(|path| FieldUse {
            path,
            span: span.clone(),
        })
        .collect();
        let got: Vec<String> = match_impacts(&old, &diff, &[usage(text, extra)])
            .iter()
            .map(|i| format!("{:?} {}", i.confidence, i.change.message))
            .collect();
        assert_eq!(
            got,
            ["Operation new required input field `Part.sku: String!`"]
        );
    }

    /// The scan of every use that [`ByStart::paths_within`] replaced.
    fn paths_within_scan<'u>(uses: &[&'u FieldUse], outer: ByteRange) -> HashSet<&'u FieldPath> {
        uses.iter()
            .filter(|u| within(u.span.bytes, outer))
            .map(|u| &u.path)
            .collect()
    }

    /// Field uses with nested, overlapping, repeated, equal and reversed
    /// (`end < start`) ranges and repeated paths, from a fixed pseudo-random
    /// sequence; then as many outer ranges, reversed ones among them.
    fn sample(seed: u64, count: usize) -> (Vec<FieldUse>, Vec<ByteRange>) {
        let mut state = seed;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((state >> 33) % bound).expect("small")
        };
        let range = |next: &mut dyn FnMut(u64) -> usize| {
            let start = next(16);
            let end = if next(8) == 0 {
                start.saturating_sub(next(4) + 1)
            } else {
                start + next(6)
            };
            ByteRange { start, end }
        };
        let uses = (0..count)
            .map(|_| {
                let bytes = range(&mut next);
                let mut path = variable_root("Part").child(FieldSegment::Items);
                for _ in 0..next(3) {
                    let name = ["a", "b", "c"][next(3)];
                    path = path.child(FieldSegment::Property(name.to_owned()));
                }
                FieldUse {
                    path,
                    span: Span {
                        file: "a.ts".into(),
                        bytes,
                        start: Point::default(),
                        end: Point::default(),
                    },
                }
            })
            .collect();
        let outers = (0..count).map(|_| range(&mut next)).collect();
        (uses, outers)
    }

    #[test]
    fn list_item_lookup_finds_what_the_scan_did() {
        for seed in 0..300_u64 {
            let count = usize::try_from(seed % 40).expect("small") + 1;
            let (fields, outers) = sample(seed, count);
            let uses: Vec<&FieldUse> = fields.iter().collect();
            let by_start = ByStart::new(&uses);
            let own = uses.iter().map(|u| u.span.bytes);
            for outer in own.chain(outers) {
                assert_eq!(
                    by_start.paths_within(outer),
                    paths_within_scan(&uses, outer),
                    "seed {seed}, outer {outer:?}"
                );
            }
        }
    }

    /// The walk over every path that [`Present::has_fields`] replaced.
    fn has_fields_scan(present: &HashSet<&FieldPath>, prefix: &FieldPath) -> bool {
        let prefix = prefix.segments();
        present.iter().any(|p| {
            let s = p.segments();
            s.len() == prefix.len() + 1
                && s.starts_with(prefix)
                && matches!(s.last(), Some(FieldSegment::Property(_)))
        })
    }

    #[test]
    fn field_lookup_finds_what_the_walk_did() {
        let mut state = 7_u64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((state >> 33) % bound).expect("small")
        };
        let mut path = || {
            let mut path = FieldPath::root();
            for _ in 0..next(5) {
                path = path.child(match next(5) {
                    0 => FieldSegment::Items,
                    1 => FieldSegment::Variant("$Part".into()),
                    2 => FieldSegment::Variant(OPEN_OBJECT.into()),
                    3 => FieldSegment::Property("a".into()),
                    _ => FieldSegment::Property("b".into()),
                });
            }
            path
        };
        for round in 0..300 {
            let paths: Vec<FieldPath> = (0..round % 30).map(|_| path()).collect();
            let set: HashSet<&FieldPath> = paths.iter().collect();
            let present = Present::new(set.clone());
            // Every prefix of every path, and as many other paths.
            let mut prefixes: Vec<FieldPath> = paths
                .iter()
                .flat_map(|p| {
                    (0..=p.segments().len()).map(|n| p.segments()[..n].iter().cloned().collect())
                })
                .collect();
            prefixes.extend((0..round % 30).map(|_| path()));
            for prefix in &prefixes {
                assert_eq!(
                    present.has_fields(prefix),
                    has_fields_scan(&set, prefix),
                    "round {round}, prefix {prefix}"
                );
            }
        }
    }

    #[test]
    fn unknown_paths_and_other_usages_are_ignored() {
        let old = Schema::parse(OLD).unwrap();
        let new = Schema::parse(NEW).unwrap();
        let diff = diff_schemas(&old, &new, &DiffOptions::default());
        let mut plain = usage("query { orders { id } }", Vec::new());
        for f in plain
            .response_fields
            .iter_mut()
            .chain(plain.arguments.iter_mut())
        {
            f.path = FieldPath::root().child(FieldSegment::Property("orders".into()));
        }
        assert_eq!(match_impacts(&old, &diff, &[plain]), []);
        let unknown = usage("query { nope { id } __typename }", Vec::new());
        assert_eq!(match_impacts(&old, &diff, &[unknown]), []);
    }
}
