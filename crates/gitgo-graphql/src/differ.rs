//! Compares two schemas and lowers every contract change into
//! [`gitgo_core::SpecDiff`].
//!
//! Every change sits on the surface `POST <endpoint>`, with the type that
//! owns it as `operation_id` and `schema`, so changes group by type. Output
//! fields are [`ContractPart::Response`] changes ([`Direction::Inbound`]);
//! arguments and input object fields are [`ContractPart::RequestBody`]
//! changes ([`Direction::Outbound`]); whole types, and fields of the root
//! operation types, are [`ContractPart::Operation`] changes. The field path
//! is the field (`$.createdAt`), the argument under its field
//! (`$.orders.first`) or the input field (`$.title`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gitgo_core::{
    ApiLocation, ChangeKind, ContractPart, Direction, FieldPath, FieldSegment, HttpMethod,
    SemanticChange, Severity, SpecDiff, Surface,
};
use serde_json::Value;

use crate::parser::OpKind;
use crate::schema::{
    Field, InputValue, NamedType, Schema, TypeKind, TypeRef, sanitize_display_text,
};

/// The path documents are posted to when nothing else is known.
pub const DEFAULT_ENDPOINT: &str = "/graphql";
/// Shopify's Admin API endpoint, as `gitgo-ast` writes Shopify paths.
pub const SHOPIFY_ADMIN_ENDPOINT: &str = "/admin/api/{api_version}/graphql.json";

/// Labels for a diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffOptions {
    pub title: Option<String>,
    pub from_version: String,
    pub to_version: String,
    /// The HTTP path of the GraphQL endpoint; every change's surface is
    /// `POST <endpoint>`.
    pub endpoint: String,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            title: None,
            from_version: "old".to_owned(),
            to_version: "new".to_owned(),
            endpoint: DEFAULT_ENDPOINT.to_owned(),
        }
    }
}

/// Compare `old` with `new`. Changes come out sorted by type, then member.
pub fn diff_schemas(old: &Schema, new: &Schema, options: &DiffOptions) -> SpecDiff {
    let mut differ = Differ {
        old,
        new,
        endpoint: &options.endpoint,
        changes: Vec::new(),
        input_enums: referenced(old, new, Usage::Input),
        output_enums: referenced(old, new, Usage::Output),
    };
    differ.run();
    SpecDiff {
        title: options.title.clone(),
        from_version: options.from_version.clone(),
        to_version: options.to_version.clone(),
        changes: differ.changes,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Usage {
    Input,
    Output,
}

/// Named types referenced from input positions (arguments, input fields) or
/// output positions (fields) in either schema.
fn referenced(old: &Schema, new: &Schema, usage: Usage) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for schema in [old, new] {
        for ty in schema.types().values() {
            for field in ty.fields.values() {
                match usage {
                    Usage::Output => {
                        out.insert(field.ty.named().to_owned());
                    }
                    Usage::Input => {
                        out.extend(field.args.values().map(|a| a.ty.named().to_owned()));
                    }
                }
            }
            if usage == Usage::Input {
                out.extend(ty.input_fields.values().map(|f| f.ty.named().to_owned()));
            }
        }
    }
    out
}

/// Where in the contract a change sits.
#[derive(Clone, Copy)]
enum Part {
    Type,
    Output,
    Input,
}

struct Differ<'a> {
    old: &'a Schema,
    new: &'a Schema,
    endpoint: &'a str,
    changes: Vec<SemanticChange>,
    input_enums: BTreeSet<String>,
    output_enums: BTreeSet<String>,
}

/// How a type reference changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Same,
    /// Same structure; some positions became non-null and none nullable.
    Tightened {
        outer_only: bool,
    },
    /// Same structure; some position became nullable and none non-null.
    Loosened {
        outer_only: bool,
    },
    /// Same structure; some positions became nullable and others non-null.
    /// Each side treats it as its strictest part: a reader as loosened, a
    /// writer as tightened.
    Mixed {
        /// A position under the outer one became non-null (`[String]!` to
        /// `[String!]`), not only the outer one (`[Int!]` to `[Int]!`).
        inner_tightened: bool,
    },
    /// A different named type or list structure.
    Changed,
}

fn shape(old: &TypeRef, new: &TypeRef) -> Shape {
    if old == new {
        return Shape::Same;
    }
    let Some((tightened, loosened)) = nullability(old, new) else {
        return Shape::Changed;
    };
    let outer_only = old.nullable() == new.nullable();
    if tightened && loosened {
        let inner_tightened =
            nullability(old.nullable(), new.nullable()).is_some_and(|(inner, _)| inner);
        Shape::Mixed { inner_tightened }
    } else if loosened {
        Shape::Loosened { outer_only }
    } else if tightened {
        Shape::Tightened { outer_only }
    } else {
        Shape::Same
    }
}

/// `(tightened, loosened)` when the two references differ only in `!`s.
fn nullability(old: &TypeRef, new: &TypeRef) -> Option<(bool, bool)> {
    match (old, new) {
        (TypeRef::NonNull(a), TypeRef::NonNull(b)) | (TypeRef::List(a), TypeRef::List(b)) => {
            nullability(a, b)
        }
        (TypeRef::NonNull(a), b) => nullability(a, b).map(|(t, _)| (t, true)),
        (a, TypeRef::NonNull(b)) => nullability(a, b).map(|(_, l)| (true, l)),
        (TypeRef::Named(a), TypeRef::Named(b)) => (a == b).then_some((false, false)),
        _ => None,
    }
}

impl Differ<'_> {
    fn run(&mut self) {
        // A root type renamed between versions (`QueryRoot` -> `Query`) is the
        // same type: compare it under its old name.
        let mut renamed: HashMap<&str, &str> = HashMap::new();
        for kind in OpKind::ALL {
            if let (Some(a), Some(b)) = (self.old.root(kind), self.new.root(kind))
                && a != b
            {
                renamed.insert(a, b);
            }
        }
        let renamed_to: BTreeSet<&str> = renamed.values().copied().collect();
        let all: BTreeSet<&str> = self
            .old
            .types()
            .keys()
            .chain(self.new.types().keys())
            .map(String::as_str)
            .collect();
        for name in all {
            let old = self.old.get(name);
            let new_name = renamed.get(name).copied().unwrap_or(name);
            match (old, self.new.get(new_name)) {
                (Some(a), Some(b)) => self.compare_type(name, a, b),
                (Some(a), None) => self.push(
                    name,
                    Part::Type,
                    &[],
                    Severity::Breaking,
                    None,
                    ChangeKind::OperationRemoved,
                    format!("{} `{name}` was removed", a.kind.describe()),
                ),
                (None, Some(b)) if !renamed_to.contains(name) => {
                    self.push(
                        name,
                        Part::Type,
                        &[],
                        Severity::Info,
                        None,
                        ChangeKind::OperationAdded,
                        format!("{} `{name}` was added", b.kind.describe()),
                    );
                    // A new implementation is something a field returning
                    // the interface may now return.
                    for interface in &b.interfaces {
                        if self.old.get(interface).is_some() {
                            self.push(
                                interface,
                                Part::Output,
                                &[],
                                Severity::Risky,
                                Some(Direction::Inbound),
                                ChangeKind::VariantAdded {
                                    variant: name.to_owned(),
                                },
                                format!("`{name}` now implements interface `{interface}`"),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments, reason = "one call per recorded change")]
    fn push(
        &mut self,
        owner: &str,
        part: Part,
        path: &[&str],
        severity: Severity,
        direction: Option<Direction>,
        kind: ChangeKind,
        message: String,
    ) {
        let part = match part {
            Part::Type => ContractPart::Operation,
            Part::Output => ContractPart::Response {
                status: "200".to_owned(),
                media_type: Some("application/json".to_owned()),
            },
            Part::Input => ContractPart::RequestBody {
                media_type: Some("application/json".to_owned()),
            },
        };
        let field_path = path
            .iter()
            .map(|p| FieldSegment::Property((*p).to_owned()))
            .collect::<FieldPath>();
        self.changes.push(SemanticChange {
            severity,
            direction,
            kind,
            location: ApiLocation {
                surface: Surface::Operation {
                    method: HttpMethod::Post,
                    path: self.endpoint.to_owned(),
                    operation_id: Some(owner.to_owned()),
                },
                part,
                field_path,
                schema: Some(owner.to_owned()),
            },
            message,
        });
    }

    fn compare_type(&mut self, name: &str, old: &NamedType, new: &NamedType) {
        if old.kind != new.kind {
            self.push(
                name,
                Part::Type,
                &[],
                Severity::Breaking,
                None,
                ChangeKind::TypeChanged {
                    from: vec![old.kind.describe().to_owned()],
                    to: vec![new.kind.describe().to_owned()],
                },
                format!(
                    "`{name}` changed from {} {} to {} {}",
                    article(old.kind),
                    old.kind.describe(),
                    article(new.kind),
                    new.kind.describe()
                ),
            );
            return;
        }
        match old.kind {
            TypeKind::Object | TypeKind::Interface => {
                self.compare_fields(name, old, new);
                self.compare_interfaces(name, old, new);
            }
            TypeKind::Union => self.compare_members(name, old, new),
            TypeKind::Enum => self.compare_values(name, old, new),
            TypeKind::InputObject => {
                self.compare_inputs(name, None, &old.input_fields, &new.input_fields);
            }
            TypeKind::Scalar => {}
        }
    }

    fn compare_fields(&mut self, owner: &str, old: &NamedType, new: &NamedType) {
        let root = self.old.root_kind(owner);
        let label = |field: &str| match root {
            Some(kind) => format!("{} field `{field}`", kind.as_str()),
            None => format!("field `{owner}.{field}`"),
        };
        let (part, direction) = if root.is_some() {
            (Part::Type, None)
        } else {
            (Part::Output, Some(Direction::Inbound))
        };
        for (name, field) in &old.fields {
            let Some(next) = new.fields.get(name) else {
                let note = field
                    .deprecated
                    .as_deref()
                    .map(sanitize_display_text)
                    .filter(|r| !r.is_empty())
                    .map(|r| format!(" (it was deprecated: {r})"))
                    .unwrap_or_default();
                let kind = if root.is_some() {
                    ChangeKind::OperationRemoved
                } else {
                    ChangeKind::PropertyRemoved
                };
                self.push(
                    owner,
                    part,
                    &[name],
                    Severity::Breaking,
                    direction,
                    kind,
                    format!("{} was removed{note}", label(name)),
                );
                continue;
            };
            self.compare_field(owner, name, field, next, &label(name));
        }
        for (name, field) in &new.fields {
            if old.fields.contains_key(name) {
                continue;
            }
            let kind = if root.is_some() {
                ChangeKind::OperationAdded
            } else {
                ChangeKind::PropertyAdded {
                    required: field.ty.is_non_null(),
                }
            };
            self.push(
                owner,
                part,
                &[name],
                Severity::Info,
                direction,
                kind,
                format!("{} was added", label(name)),
            );
        }
    }

    fn compare_field(&mut self, owner: &str, name: &str, old: &Field, new: &Field, label: &str) {
        let root = self.old.root_kind(owner).is_some();
        let (from, to) = (old.ty.to_string(), new.ty.to_string());
        let types = format!("`{from}` to `{to}`");
        let change = match shape(&old.ty, &new.ty) {
            Shape::Same => None,
            Shape::Changed => Some((
                Severity::Breaking,
                ChangeKind::TypeChanged {
                    from: vec![from],
                    to: vec![to],
                },
                format!("{label} changed type from {types}"),
            )),
            Shape::Mixed { .. } => Some((
                Severity::Breaking,
                ChangeKind::TypeChanged {
                    from: vec![from],
                    to: vec![to],
                },
                format!("{label} may now return null ({types})"),
            )),
            Shape::Loosened { outer_only } => Some((
                Severity::Breaking,
                if outer_only {
                    ChangeKind::NullabilityChanged { nullable: true }
                } else {
                    ChangeKind::TypeChanged {
                        from: vec![from],
                        to: vec![to],
                    }
                },
                format!("{label} may now return null ({types})"),
            )),
            Shape::Tightened { outer_only } => Some((
                Severity::Info,
                if outer_only {
                    ChangeKind::NullabilityChanged { nullable: false }
                } else {
                    ChangeKind::TypeChanged {
                        from: vec![from],
                        to: vec![to],
                    }
                },
                format!("{label} no longer returns null ({types})"),
            )),
        };
        if let Some((severity, kind, message)) = change {
            self.push(
                owner,
                Part::Output,
                &[name],
                severity,
                Some(Direction::Inbound),
                kind,
                message,
            );
        }
        if let (None, Some(reason)) = (&old.deprecated, &new.deprecated) {
            let (part, direction, kind) = if root {
                (Part::Type, None, ChangeKind::OperationDeprecated)
            } else {
                (
                    Part::Output,
                    Some(Direction::Inbound),
                    ChangeKind::PropertyDeprecated,
                )
            };
            let clean = sanitize_display_text(reason);
            let msg = if clean.is_empty() {
                format!("{label} is deprecated")
            } else {
                format!("{label} is deprecated: {clean}")
            };
            self.push(owner, part, &[name], Severity::Risky, direction, kind, msg);
        }
        self.compare_inputs(owner, Some(name), &old.args, &new.args);
    }

    /// Arguments of `owner.field`, or the fields of input object `owner`.
    fn compare_inputs(
        &mut self,
        owner: &str,
        field: Option<&str>,
        old: &BTreeMap<String, InputValue>,
        new: &BTreeMap<String, InputValue>,
    ) {
        let label = |name: &str| match field {
            Some(field) => format!("argument `{name}` of `{owner}.{field}`"),
            None => format!("input field `{owner}.{name}`"),
        };
        let path = |name: &'_ str| -> Vec<String> {
            field
                .map(str::to_owned)
                .into_iter()
                .chain(std::iter::once(name.to_owned()))
                .collect()
        };
        let outbound = Some(Direction::Outbound);
        for (name, value) in old {
            let segments = path(name);
            let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
            let Some(next) = new.get(name) else {
                self.push(
                    owner,
                    Part::Input,
                    &segments,
                    Severity::Breaking,
                    outbound,
                    ChangeKind::PropertyRemoved,
                    format!("{} was removed", label(name)),
                );
                continue;
            };
            self.compare_input(owner, &segments, value, next, &label(name));
        }
        for (name, value) in new {
            if old.contains_key(name) {
                continue;
            }
            let segments = path(name);
            let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
            let required = value.is_required();
            let what = match field {
                Some(field) => format!("argument `{name}: {}` on `{owner}.{field}`", value.ty),
                None => format!("input field `{owner}.{name}: {}`", value.ty),
            };
            self.push(
                owner,
                Part::Input,
                &segments,
                if required {
                    Severity::Breaking
                } else {
                    Severity::Info
                },
                outbound,
                ChangeKind::PropertyAdded { required },
                format!(
                    "new {} {what}",
                    if required { "required" } else { "optional" }
                ),
            );
        }
    }

    fn compare_input(
        &mut self,
        owner: &str,
        path: &[&str],
        old: &InputValue,
        new: &InputValue,
        label: &str,
    ) {
        let outbound = Some(Direction::Outbound);
        let (from, to) = (old.ty.to_string(), new.ty.to_string());
        let types = format!("`{from}` to `{to}`");
        // Required means non-null without a default, whatever else changed:
        // a dropped default or an outer `!` added next to an inner one
        // loosened breaks the code that leaves the value out.
        let became_required = !old.is_required() && new.is_required();
        if became_required {
            let why = match (&old.default, old.ty == new.ty) {
                (Some(default), true) => format!("its default `{default}` was removed"),
                _ => types.clone(),
            };
            self.push(
                owner,
                Part::Input,
                path,
                Severity::Breaking,
                outbound,
                ChangeKind::PropertyBecameRequired,
                format!("{label} is now required ({why})"),
            );
        }
        let change = input_change(shape(&old.ty, &new.ty), became_required, label, &types);
        if let Some((severity, kind, message)) = change {
            let kind = kind.unwrap_or_else(|| ChangeKind::TypeChanged {
                from: vec![from],
                to: vec![to],
            });
            self.push(owner, Part::Input, path, severity, outbound, kind, message);
        }
        // A removed default that made the value required is reported above.
        if old.default != new.default && !became_required {
            let show = |d: Option<&String>| d.map_or("none", String::as_str).to_owned();
            self.push(
                owner,
                Part::Input,
                path,
                Severity::Risky,
                outbound,
                ChangeKind::ConstraintTightened {
                    constraint: "default".to_owned(),
                    from: old.default.clone().map(Value::String),
                    to: new.default.clone().map(Value::String),
                },
                format!(
                    "default of {label} changed from `{}` to `{}`",
                    show(old.default.as_ref()),
                    show(new.default.as_ref())
                ),
            );
        }
        if let (None, Some(reason)) = (&old.deprecated, &new.deprecated) {
            let clean = sanitize_display_text(reason);
            let msg = if clean.is_empty() {
                format!("{label} is deprecated")
            } else {
                format!("{label} is deprecated: {clean}")
            };
            self.push(
                owner,
                Part::Input,
                path,
                Severity::Risky,
                outbound,
                ChangeKind::PropertyDeprecated,
                msg,
            );
        }
    }

    fn compare_interfaces(&mut self, name: &str, old: &NamedType, new: &NamedType) {
        let inbound = Some(Direction::Inbound);
        for interface in old.interfaces.difference(&new.interfaces) {
            if self.new.get(interface).is_none() {
                continue; // reported as a removed type
            }
            self.push(
                interface,
                Part::Output,
                &[],
                Severity::Breaking,
                inbound,
                ChangeKind::VariantRemoved {
                    variant: name.to_owned(),
                },
                format!("`{name}` no longer implements interface `{interface}`"),
            );
        }
        for interface in new.interfaces.difference(&old.interfaces) {
            if self.old.get(interface).is_none() {
                continue;
            }
            self.push(
                interface,
                Part::Output,
                &[],
                Severity::Risky,
                inbound,
                ChangeKind::VariantAdded {
                    variant: name.to_owned(),
                },
                format!("`{name}` now implements interface `{interface}`"),
            );
        }
    }

    fn compare_members(&mut self, name: &str, old: &NamedType, new: &NamedType) {
        let inbound = Some(Direction::Inbound);
        for member in old.members.difference(&new.members) {
            self.push(
                name,
                Part::Output,
                &[],
                Severity::Breaking,
                inbound,
                ChangeKind::VariantRemoved {
                    variant: member.clone(),
                },
                format!("union `{name}` no longer includes `{member}`"),
            );
        }
        for member in new.members.difference(&old.members) {
            self.push(
                name,
                Part::Output,
                &[],
                Severity::Risky,
                inbound,
                ChangeKind::VariantAdded {
                    variant: member.clone(),
                },
                format!("union `{name}` now includes `{member}`"),
            );
        }
    }

    fn compare_values(&mut self, name: &str, old: &NamedType, new: &NamedType) {
        let input = self.input_enums.contains(name);
        let output = self.output_enums.contains(name);
        let (part, direction) = if input {
            (Part::Input, Some(Direction::Outbound))
        } else {
            (Part::Output, Some(Direction::Inbound))
        };
        for (value, deprecated) in &old.values {
            match new.values.get(value) {
                None => self.push(
                    name,
                    part,
                    &[],
                    Severity::Breaking,
                    direction,
                    ChangeKind::EnumValueRemoved {
                        value: Value::String(value.clone()),
                    },
                    format!("enum `{name}` value `{value}` was removed"),
                ),
                Some(Some(reason)) if deprecated.is_none() => {
                    let clean = sanitize_display_text(reason);
                    let msg = if clean.is_empty() {
                        format!("enum value `{name}.{value}` is deprecated")
                    } else {
                        format!("enum value `{name}.{value}` is deprecated: {clean}")
                    };
                    self.push(
                        name,
                        part,
                        &[value],
                        Severity::Risky,
                        direction,
                        ChangeKind::PropertyDeprecated,
                        msg,
                    );
                }
                Some(_) => {}
            }
        }
        for value in new.values.keys() {
            if old.values.contains_key(value) {
                continue;
            }
            let (severity, part, direction) = if output {
                (Severity::Risky, Part::Output, Some(Direction::Inbound))
            } else {
                (Severity::Info, Part::Input, Some(Direction::Outbound))
            };
            self.push(
                name,
                part,
                &[],
                severity,
                direction,
                ChangeKind::EnumValueAdded {
                    value: Value::String(value.clone()),
                },
                format!("enum `{name}` has a new value `{value}`"),
            );
        }
    }
}

/// What a change of shape means for a value the caller writes: its severity,
/// its kind (`None` for [`ChangeKind::TypeChanged`]) and its message.
/// `became_required` says the value is now required, which the caller reports
/// on its own.
fn input_change(
    shape: Shape,
    became_required: bool,
    label: &str,
    types: &str,
) -> Option<(Severity, Option<ChangeKind>, String)> {
    let (severity, kind, what) = match shape {
        Shape::Same => return None,
        Shape::Changed => (Severity::Breaking, None, "changed type from"),
        // Reported by the caller when the value is now required. With a
        // default, leaving it out still works, but an explicit null that was
        // valid is now refused.
        Shape::Tightened { outer_only: true } if became_required => return None,
        Shape::Tightened { outer_only: true } => (
            Severity::Breaking,
            Some(ChangeKind::NullabilityChanged { nullable: false }),
            "no longer accepts null",
        ),
        // Mixed: the list may now be left out or null, but its items may not.
        Shape::Tightened { outer_only: false }
        | Shape::Mixed {
            inner_tightened: true,
        } => (
            Severity::Breaking,
            None,
            "no longer accepts null inside the list",
        ),
        Shape::Loosened { outer_only: true } => (
            Severity::Info,
            Some(ChangeKind::PropertyBecameOptional),
            "is now optional",
        ),
        // Mixed: only the outer position became non-null. With a default the
        // value is not required, and an explicit null is now refused.
        Shape::Mixed {
            inner_tightened: false,
        } if !became_required => (Severity::Breaking, None, "no longer accepts null"),
        Shape::Loosened { outer_only: false } | Shape::Mixed { .. } => {
            (Severity::Info, None, "now accepts null inside the list")
        }
    };
    let message = if matches!(shape, Shape::Changed) {
        format!("{label} {what} {types}")
    } else {
        format!("{label} {what} ({types})")
    };
    Some((severity, kind, message))
}

const fn article(kind: TypeKind) -> &'static str {
    match kind {
        TypeKind::Object | TypeKind::Interface | TypeKind::Enum | TypeKind::InputObject => "an",
        TypeKind::Scalar | TypeKind::Union => "a",
    }
}

/// Changes listed by severity, for tests and summaries.
#[cfg(test)]
pub(crate) fn rules(diff: &SpecDiff) -> Vec<String> {
    diff.changes
        .iter()
        .map(|c| format!("{} {} {}", c.severity, c.rule_id(), c.message))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn diff(old: &str, new: &str) -> Vec<String> {
        let old = Schema::parse(old).unwrap();
        let new = Schema::parse(new).unwrap();
        rules(&diff_schemas(&old, &new, &DiffOptions::default()))
    }

    #[test]
    fn output_fields_break_readers() {
        let old = "type Query { shop: Shop } type Shop { name: String! createdAt: Date! url: String plan: String legacy: Int }
                   scalar Date scalar DateTime";
        let new = "type Query { shop: Shop } type Shop { name: String createdAt: DateTime! url: String! plan: String @deprecated(reason: \"Use plans\") extra: Int }
                   scalar Date scalar DateTime";
        assert_eq!(
            diff(old, new),
            [
                "breaking response-type-changed field `Shop.createdAt` changed type from `Date!` to `DateTime!`",
                "breaking response-property-removed field `Shop.legacy` was removed",
                "breaking response-became-nullable field `Shop.name` may now return null (`String!` to `String`)",
                "risky response-property-deprecated field `Shop.plan` is deprecated: Use plans",
                "info response-became-non-nullable field `Shop.url` no longer returns null (`String` to `String!`)",
                "info response-optional-property-added field `Shop.extra` was added",
            ]
        );
    }

    #[test]
    fn root_fields_are_operations() {
        let old = "schema { query: QueryRoot mutation: Mutation }
                   type QueryRoot { a: Int b: Int @deprecated(reason: \"gone soon\") }
                   type Mutation { m(x: Int): Int }";
        let new = "schema { query: Query mutation: Mutation }
                   type Query { a: Int @deprecated c: Int }
                   type Mutation { m(x: Int, y: ID!): Int }";
        assert_eq!(
            diff(old, new),
            [
                "breaking request-required-property-added new required argument `y: ID!` on `Mutation.m`",
                "risky operation-deprecated query field `a` is deprecated: No longer supported",
                "breaking operation-removed query field `b` was removed (it was deprecated: gone soon)",
                "info operation-added query field `c` was added",
            ]
        );
    }

    #[test]
    fn inputs_break_writers_and_loosening_is_safe() {
        let old = "type Query { f(a: String, b: Int!, c: [Int]!, d: Int = 1, gone: Int): Int }
                   input In { x: String y: String! z: Int }";
        let new = "type Query { f(a: String!, b: Int, c: [Int!]!, d: Int = 2, opt: Int): Int }
                   input In { x: String! y: String z: Int w: Int! = 0 v: Int! }";
        assert_eq!(
            diff(old, new),
            [
                "breaking request-property-became-required input field `In.x` is now required (`String` to `String!`)",
                "info request-property-became-optional input field `In.y` is now optional (`String!` to `String`)",
                "breaking request-required-property-added new required input field `In.v: Int!`",
                "info request-optional-property-added new optional input field `In.w: Int!`",
                "breaking request-property-became-required argument `a` of `Query.f` is now required (`String` to `String!`)",
                "info request-property-became-optional argument `b` of `Query.f` is now optional (`Int!` to `Int`)",
                "breaking request-type-changed argument `c` of `Query.f` no longer accepts null inside the list (`[Int]!` to `[Int!]!`)",
                "risky request-constraint-tightened default of argument `d` of `Query.f` changed from `1` to `2`",
                "breaking request-property-removed argument `gone` of `Query.f` was removed",
                "info request-optional-property-added new optional argument `opt: Int` on `Query.f`",
            ]
        );
    }

    #[test]
    fn values_that_become_required_break_whoever_leaves_them_out() {
        let old = "type Query { f(d: Int! = 1, g: [Int!], h: [Int], k: Int): Int n: Node }
                   interface Node { id: ID } type A implements Node { id: ID }";
        let new = "type Query { f(d: Int!, g: [Int]!, h: [Int!]!, k: Int! = 0): Int n: Node }
                   interface Node { id: ID } type A implements Node { id: ID }
                   type B implements Node { id: ID }";
        assert_eq!(
            diff(old, new),
            [
                "info operation-added object `B` was added",
                "risky response-variant-added `B` now implements interface `Node`",
                "breaking request-property-became-required argument `d` of `Query.f` is now required (its default `1` was removed)",
                "breaking request-property-became-required argument `g` of `Query.f` is now required (`[Int!]` to `[Int]!`)",
                "info request-type-changed argument `g` of `Query.f` now accepts null inside the list (`[Int!]` to `[Int]!`)",
                "breaking request-property-became-required argument `h` of `Query.f` is now required (`[Int]` to `[Int!]!`)",
                "breaking request-type-changed argument `h` of `Query.f` no longer accepts null inside the list (`[Int]` to `[Int!]!`)",
                "breaking request-became-non-nullable argument `k` of `Query.f` no longer accepts null (`Int` to `Int!`)",
                "risky request-constraint-tightened default of argument `k` of `Query.f` changed from `none` to `0`",
            ]
        );
    }

    #[test]
    fn an_argument_whose_items_became_non_null_breaks_writers() {
        // The list itself may now be left out, but a null item is refused:
        // the tightened part decides for a value the caller writes.
        let old = "type Query { f(a: [String]!, b: [Int!] = [], c: [[Int]!]): Int g: [String]! }";
        let new = "type Query { f(a: [String!], b: [Int]! = [], c: [[Int!]]!): Int g: [String!] }";
        let old = Schema::parse(old).unwrap();
        let new = Schema::parse(new).unwrap();
        let diff = diff_schemas(&old, &new, &DiffOptions::default());
        let got: Vec<(String, Severity, &ChangeKind)> = diff
            .changes
            .iter()
            .map(|c| (c.location.field_path.to_string(), c.severity, &c.kind))
            .collect();
        let changed = |from: &str, to: &str| ChangeKind::TypeChanged {
            from: vec![from.to_owned()],
            to: vec![to.to_owned()],
        };
        assert_eq!(
            got,
            [
                (
                    "$.f.a".to_owned(),
                    Severity::Breaking,
                    &changed("[String]!", "[String!]")
                ),
                // Only the outer `!` was added, but with a default the
                // argument is not required: an explicit null is refused.
                (
                    "$.f.b".to_owned(),
                    Severity::Breaking,
                    &changed("[Int!]", "[Int]!")
                ),
                (
                    "$.f.c".to_owned(),
                    Severity::Breaking,
                    &ChangeKind::PropertyBecameRequired
                ),
                (
                    "$.f.c".to_owned(),
                    Severity::Breaking,
                    &changed("[[Int]!]", "[[Int!]]!")
                ),
                // A reader still meets the null the list may now be.
                (
                    "$.g".to_owned(),
                    Severity::Breaking,
                    &changed("[String]!", "[String!]")
                ),
            ],
            "{:#?}",
            rules(&diff)
        );
    }

    #[test]
    fn enums_unions_interfaces_and_types() {
        let old = "type Query { s: Status u: U n: Node f(k: Key): Int }
                   enum Status { A B } enum Key { X Y } union U = A1 | B1
                   type A1 { id: ID } type B1 { id: ID } interface Node { id: ID }
                   type Impl implements Node { id: ID } type Gone { id: ID } input Kind { a: Int }";
        let new = "type Query { s: Status u: U n: Node f(k: Key): Int }
                   enum Status { A C } enum Key { X Z @deprecated } union U = A1 | C1
                   type A1 { id: ID } type C1 { id: ID } interface Node { id: ID }
                   type Impl { id: ID } interface Kind { a: Int } type B1 { id: ID }";
        assert_eq!(
            diff(old, new),
            [
                "info operation-added object `C1` was added",
                "breaking operation-removed object `Gone` was removed",
                "breaking response-variant-removed `Impl` no longer implements interface `Node`",
                "breaking request-enum-value-removed enum `Key` value `Y` was removed",
                "info request-enum-value-added enum `Key` has a new value `Z`",
                "breaking type-changed `Kind` changed from an input object to an interface",
                "breaking response-enum-value-removed enum `Status` value `B` was removed",
                "risky response-enum-value-added enum `Status` has a new value `C`",
                "breaking response-variant-removed union `U` no longer includes `B1`",
                "risky response-variant-added union `U` now includes `C1`",
            ]
        );
    }

    #[test]
    fn locations_name_the_owning_type() {
        let old = Schema::parse("type Query { a(first: Int): Int }").unwrap();
        let new = Schema::parse("type Query { a: Int }").unwrap();
        let options = DiffOptions {
            endpoint: SHOPIFY_ADMIN_ENDPOINT.to_owned(),
            ..DiffOptions::default()
        };
        let diff = diff_schemas(&old, &new, &options);
        let change = &diff.changes[0];
        assert_eq!(
            change.location.to_string(),
            "POST /admin/api/{api_version}/graphql.json · request body (application/json) · $.a.first"
        );
        assert_eq!(change.location.schema.as_deref(), Some("Query"));
        assert_eq!(change.location.surface.operation_id(), Some("Query"));
        assert_eq!(change.direction, Some(Direction::Outbound));
    }
}
