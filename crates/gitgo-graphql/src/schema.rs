//! The schema model both input formats load into: named types with their
//! fields, arguments, input fields, enum values, union members and
//! interfaces, plus the root operation types.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use serde::Deserialize;

use crate::error::GraphqlError;
use crate::parser::{
    Definition, Directive, InputValueNode, MAX_DEPTH, OpKind, TypeNode, Value, parse_document,
    parse_value, print_value,
};

/// The kind of a named type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeKind {
    Scalar,
    Object,
    Interface,
    Union,
    Enum,
    InputObject,
}

impl TypeKind {
    /// The SDL keyword (`type`, `input`, ...).
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::Object => "type",
            Self::Interface => "interface",
            Self::Union => "union",
            Self::Enum => "enum",
            Self::InputObject => "input",
        }
    }

    /// Plain words for messages (`object`, `input object`, ...).
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::Object => "object",
            Self::Interface => "interface",
            Self::Union => "union",
            Self::Enum => "enum",
            Self::InputObject => "input object",
        }
    }

    /// Types whose fields can be selected.
    pub const fn has_fields(self) -> bool {
        matches!(self, Self::Object | Self::Interface)
    }

    /// Types a selection may narrow with a type condition.
    pub const fn is_abstract(self) -> bool {
        matches!(self, Self::Interface | Self::Union)
    }
}

/// A type reference: `String`, `[Order!]!`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeRef {
    Named(String),
    List(Box<TypeRef>),
    NonNull(Box<TypeRef>),
}

impl TypeRef {
    /// The named type at the core of the reference.
    pub fn named(&self) -> &str {
        match self {
            Self::Named(name) => name,
            Self::List(inner) | Self::NonNull(inner) => inner.named(),
        }
    }

    pub const fn is_non_null(&self) -> bool {
        matches!(self, Self::NonNull(_))
    }

    /// The reference without an outer `!`.
    pub fn nullable(&self) -> &Self {
        match self {
            Self::NonNull(inner) => inner,
            other => other,
        }
    }
}

impl fmt::Display for TypeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Named(name) => f.write_str(name),
            Self::List(inner) => write!(f, "[{inner}]"),
            Self::NonNull(inner) => write!(f, "{inner}!"),
        }
    }
}

/// A field argument or an input object field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputValue {
    pub ty: TypeRef,
    /// The default value in canonical GraphQL syntax.
    pub default: Option<String>,
    /// The deprecation reason, when deprecated.
    pub deprecated: Option<String>,
}

impl InputValue {
    /// A value the caller must provide: non-null without a default.
    pub const fn is_required(&self) -> bool {
        self.ty.is_non_null() && self.default.is_none()
    }
}

/// A field of an object or interface type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub ty: TypeRef,
    pub args: BTreeMap<String, InputValue>,
    pub deprecated: Option<String>,
}

/// A named type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedType {
    pub kind: TypeKind,
    /// Object and interface fields.
    pub fields: BTreeMap<String, Field>,
    /// Interfaces an object or interface implements.
    pub interfaces: BTreeSet<String>,
    /// Union member types.
    pub members: BTreeSet<String>,
    /// Enum values and their deprecation reasons.
    pub values: BTreeMap<String, Option<String>>,
    /// Input object fields.
    pub input_fields: BTreeMap<String, InputValue>,
}

impl NamedType {
    const fn new(kind: TypeKind) -> Self {
        Self {
            kind,
            fields: BTreeMap::new(),
            interfaces: BTreeSet::new(),
            members: BTreeSet::new(),
            values: BTreeMap::new(),
            input_fields: BTreeMap::new(),
        }
    }
}

/// A GraphQL schema, loaded from SDL or from an introspection result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    types: BTreeMap<String, NamedType>,
    roots: BTreeMap<OpKind, String>,
}

const BUILT_IN_SCALARS: [&str; 5] = ["Int", "Float", "String", "Boolean", "ID"];
const DEFAULT_DEPRECATION: &str = "No longer supported";

impl Schema {
    /// Load SDL text, or an introspection result when the text is a JSON
    /// object (`{` followed by `"` or `}`; a GraphQL selection set such as
    /// `{ shop { name } }` is read as GraphQL and refused as an operation).
    pub fn parse(text: &str) -> Result<Self, GraphqlError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let json = text
            .trim_start()
            .strip_prefix('{')
            .is_some_and(|rest| matches!(rest.trim_start().chars().next(), None | Some('"' | '}')));
        if json {
            Self::from_introspection(text)
        } else {
            Self::from_sdl(text)
        }
    }

    /// [`Schema::parse`] for raw bytes, which must be UTF-8.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, GraphqlError> {
        let text = std::str::from_utf8(bytes).map_err(|e| GraphqlError::Syntax {
            line: 1,
            column: 1,
            message: format!("input is not UTF-8: {e}"),
        })?;
        Self::parse(text)
    }

    /// Load schema definition language. Executable definitions are not
    /// allowed, and a document with no type definitions is not a schema.
    pub fn from_sdl(text: &str) -> Result<Self, GraphqlError> {
        let mut types: BTreeMap<String, NamedType> = BTreeMap::new();
        let mut roots = BTreeMap::new();
        let mut extensions = Vec::new();
        for definition in parse_document(text)? {
            match definition {
                Definition::Type(node) if node.extend => extensions.push(node),
                Definition::Type(node) => {
                    if types.contains_key(&node.name.text) {
                        return Err(GraphqlError::schema(format!(
                            "type `{}` is defined twice",
                            node.name.text
                        )));
                    }
                    let mut ty = NamedType::new(node.kind);
                    let name = node.name.text.clone();
                    apply(&mut ty, node)?;
                    types.insert(name, ty);
                }
                Definition::Schema(list) => {
                    for (kind, name) in list {
                        roots.insert(kind, name.text);
                    }
                }
                Definition::DirectiveDef => {}
                Definition::Operation(_) | Definition::Fragment(_) => {
                    return Err(GraphqlError::schema(
                        "expected type definitions, found an operation or fragment",
                    ));
                }
            }
        }
        if types.is_empty() && extensions.is_empty() {
            return Err(GraphqlError::schema("the document defines no types"));
        }
        for node in extensions {
            let ty = types.get_mut(&node.name.text).ok_or_else(|| {
                GraphqlError::schema(format!(
                    "`extend {} {}` has no type to extend",
                    node.kind.keyword(),
                    node.name.text
                ))
            })?;
            if ty.kind != node.kind {
                return Err(GraphqlError::schema(format!(
                    "`extend {} {}` extends a {}",
                    node.kind.keyword(),
                    node.name.text,
                    ty.kind.describe()
                )));
            }
            apply(ty, node)?;
        }
        if roots.is_empty() {
            for (kind, name) in [
                (OpKind::Query, "Query"),
                (OpKind::Mutation, "Mutation"),
                (OpKind::Subscription, "Subscription"),
            ] {
                if types.contains_key(name) {
                    roots.insert(kind, name.to_owned());
                }
            }
        }
        Self::finish(types, roots)
    }

    /// Load an introspection result: `{"data": {"__schema": ...}}` or
    /// `{"__schema": ...}`.
    pub fn from_introspection(text: &str) -> Result<Self, GraphqlError> {
        let root: IntroRoot =
            serde_json::from_str(text).map_err(|e| GraphqlError::Json(e.to_string()))?;
        let errors = root.errors;
        let schema = root
            .schema
            .or_else(|| root.data.and_then(|d| d.schema))
            .ok_or_else(|| match errors.as_ref().and_then(server_messages) {
                Some(messages) => GraphqlError::Server(messages),
                None => GraphqlError::NotIntrospection,
            })?;
        let mut types = BTreeMap::new();
        for t in schema.types {
            if t.name.starts_with("__") {
                continue;
            }
            check_name(&t.name, "type")?;
            let kind = match t.kind.as_str() {
                "SCALAR" => TypeKind::Scalar,
                "OBJECT" => TypeKind::Object,
                "INTERFACE" => TypeKind::Interface,
                "UNION" => TypeKind::Union,
                "ENUM" => TypeKind::Enum,
                "INPUT_OBJECT" => TypeKind::InputObject,
                other => {
                    return Err(GraphqlError::schema(format!(
                        "type `{}` has unknown kind `{}`",
                        t.name,
                        shown(other)
                    )));
                }
            };
            let mut ty = NamedType::new(kind);
            for f in t.fields.unwrap_or_default() {
                check_name(&f.name, "field")?;
                let mut args = BTreeMap::new();
                for a in f.args {
                    check_name(&a.name, "argument")?;
                    args.insert(a.name.clone(), a.into_input_value()?);
                }
                ty.fields.insert(
                    f.name,
                    Field {
                        ty: f.ty.to_type_ref(0)?,
                        args,
                        deprecated: deprecation(f.is_deprecated, f.deprecation_reason),
                    },
                );
            }
            for i in t.input_fields.unwrap_or_default() {
                check_name(&i.name, "input field")?;
                ty.input_fields
                    .insert(i.name.clone(), i.into_input_value()?);
            }
            for i in t.interfaces.unwrap_or_default() {
                ty.interfaces.insert(i.named_type()?);
            }
            if kind == TypeKind::Union {
                for p in t.possible_types.unwrap_or_default() {
                    ty.members.insert(p.named_type()?);
                }
            }
            for v in t.enum_values.unwrap_or_default() {
                check_name(&v.name, "enum value")?;
                ty.values
                    .insert(v.name, deprecation(v.is_deprecated, v.deprecation_reason));
            }
            if types.insert(t.name.clone(), ty).is_some() {
                return Err(GraphqlError::schema(format!(
                    "type `{}` is listed twice",
                    t.name
                )));
            }
        }
        let mut roots = BTreeMap::new();
        for (kind, root) in [
            (OpKind::Query, schema.query_type),
            (OpKind::Mutation, schema.mutation_type),
            (OpKind::Subscription, schema.subscription_type),
        ] {
            if let Some(root) = root {
                check_name(&root.name, "root type")?;
                roots.insert(kind, root.name);
            }
        }
        if types
            .keys()
            .all(|name| BUILT_IN_SCALARS.contains(&name.as_str()))
        {
            return Err(GraphqlError::schema(
                "the introspection result defines no types",
            ));
        }
        Self::finish(types, roots)
    }

    fn finish(
        mut types: BTreeMap<String, NamedType>,
        roots: BTreeMap<OpKind, String>,
    ) -> Result<Self, GraphqlError> {
        for scalar in BUILT_IN_SCALARS {
            types
                .entry(scalar.to_owned())
                .or_insert_with(|| NamedType::new(TypeKind::Scalar));
        }
        for (kind, name) in &roots {
            match types.get(name) {
                Some(t) if t.kind == TypeKind::Object => {}
                Some(t) => {
                    return Err(GraphqlError::schema(format!(
                        "the {} root type `{name}` is a {}, not an object",
                        kind.as_str(),
                        t.kind.describe()
                    )));
                }
                None => {
                    return Err(GraphqlError::schema(format!(
                        "the {} root type `{name}` is not defined",
                        kind.as_str()
                    )));
                }
            }
        }
        Ok(Self { types, roots })
    }

    /// Every named type, by name.
    pub const fn types(&self) -> &BTreeMap<String, NamedType> {
        &self.types
    }

    pub fn get(&self, name: &str) -> Option<&NamedType> {
        self.types.get(name)
    }

    pub(crate) fn root(&self, kind: OpKind) -> Option<&str> {
        self.roots.get(&kind).map(String::as_str)
    }

    /// The root query type name (`Query`, `QueryRoot`).
    pub fn query_type(&self) -> Option<&str> {
        self.root(OpKind::Query)
    }

    pub fn mutation_type(&self) -> Option<&str> {
        self.root(OpKind::Mutation)
    }

    pub fn subscription_type(&self) -> Option<&str> {
        self.root(OpKind::Subscription)
    }

    /// The operation kind whose root type is `name`.
    pub(crate) fn root_kind(&self, name: &str) -> Option<OpKind> {
        self.roots
            .iter()
            .find(|(_, root)| root.as_str() == name)
            .map(|(kind, _)| *kind)
    }

    /// The field `field` of object or interface `ty`.
    pub fn field(&self, ty: &str, field: &str) -> Option<&Field> {
        self.types.get(ty)?.fields.get(field)
    }

    /// The schema as canonical schema definition language: types and their
    /// members sorted by name, without descriptions, built-in scalars or
    /// directives other than `@deprecated`. [`Schema::parse`] reads it back
    /// into an equal schema, so it is a stable form to store and hash.
    pub fn to_sdl(&self) -> String {
        let mut out = String::new();
        if !self.roots.is_empty() {
            out.push_str("schema {");
            for (kind, name) in &self.roots {
                let _ = write!(out, " {}: {name}", kind.as_str());
            }
            out.push_str(" }\n");
        }
        for (name, ty) in &self.types {
            if ty.kind == TypeKind::Scalar && BUILT_IN_SCALARS.contains(&name.as_str()) {
                continue;
            }
            let _ = write!(out, "\n{} {name}", ty.kind.keyword());
            match ty.kind {
                TypeKind::Scalar => {}
                TypeKind::Object | TypeKind::Interface => {
                    write_list(&mut out, " implements ", " & ", &ty.interfaces);
                    write_block(&mut out, &ty.fields, |out, name, field| {
                        out.push_str(name);
                        if !field.args.is_empty() {
                            out.push('(');
                            for (i, (arg, value)) in field.args.iter().enumerate() {
                                if i > 0 {
                                    out.push_str(", ");
                                }
                                write_input(out, arg, value);
                            }
                            out.push(')');
                        }
                        let _ = write!(out, ": {}", field.ty);
                        write_deprecated(out, field.deprecated.as_deref());
                    });
                }
                TypeKind::Union => write_list(&mut out, " = ", " | ", &ty.members),
                TypeKind::Enum => write_block(&mut out, &ty.values, |out, value, deprecated| {
                    out.push_str(value);
                    write_deprecated(out, deprecated.as_deref());
                }),
                TypeKind::InputObject => write_block(&mut out, &ty.input_fields, write_input),
            }
            out.push('\n');
        }
        out
    }
}

fn write_list(out: &mut String, first: &str, sep: &str, names: &BTreeSet<String>) {
    for (i, name) in names.iter().enumerate() {
        out.push_str(if i == 0 { first } else { sep });
        out.push_str(name);
    }
}

/// ` {`, one line per member, `}`; nothing for no members.
fn write_block<T>(
    out: &mut String,
    members: &BTreeMap<String, T>,
    mut write: impl FnMut(&mut String, &str, &T),
) {
    if members.is_empty() {
        return;
    }
    out.push_str(" {\n");
    for (name, member) in members {
        out.push_str("  ");
        write(out, name, member);
        out.push('\n');
    }
    out.push('}');
}

fn write_input(out: &mut String, name: &str, value: &InputValue) {
    let _ = write!(out, "{name}: {}", value.ty);
    if let Some(default) = &value.default {
        let _ = write!(out, " = {default}");
    }
    write_deprecated(out, value.deprecated.as_deref());
}

pub(crate) fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{061C}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Strips ANSI/control characters and Unicode `BiDi` / invisible formatting
/// characters from untrusted schema text (such as `@deprecated(reason: ...)`)
/// before embedding it in one-line human reports or LLM prompts, collapsing
/// embedded line breaks/tabs into spaces.
pub(crate) fn sanitize_display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !c.is_control() && !is_bidi_or_invisible(c) {
            out.push(c);
        }
    }
    out.trim().to_owned()
}

fn write_deprecated(out: &mut String, reason: Option<&str>) {
    let Some(reason) = reason else {
        return;
    };
    out.push_str(" @deprecated(reason: \"");
    for c in reason.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() || is_bidi_or_invisible(c) => {
                let code = u32::from(c);
                if code <= 0xFFFF {
                    let _ = write!(out, "\\u{code:04X}");
                } else {
                    let _ = write!(out, "\\u{{{code:X}}}");
                }
            }
            c => out.push(c),
        }
    }
    out.push_str("\")");
}

fn deprecation(is_deprecated: bool, reason: Option<String>) -> Option<String> {
    is_deprecated.then(|| reason.unwrap_or_else(|| DEFAULT_DEPRECATION.to_owned()))
}

/// `@deprecated` among `directives`, with its reason.
fn deprecated_directive(directives: &[Directive]) -> Option<String> {
    let directive = directives.iter().find(|d| d.name.text == "deprecated")?;
    let reason = directive
        .args
        .iter()
        .find(|(name, _)| name.text == "reason")
        .and_then(|(_, value)| match value {
            Value::String(s) => Some(s.clone()),
            _ => None,
        });
    Some(reason.unwrap_or_else(|| DEFAULT_DEPRECATION.to_owned()))
}

fn input_value(node: InputValueNode) -> InputValue {
    InputValue {
        ty: node.ty,
        default: node.default.as_ref().map(print_value),
        deprecated: deprecated_directive(&node.directives),
    }
}

/// Add a definition's or extension's members to `ty`.
fn apply(ty: &mut NamedType, node: TypeNode) -> Result<(), GraphqlError> {
    let owner = node.name.text;
    let duplicate = |what: &str, name: &str| {
        GraphqlError::schema(format!("{what} `{owner}.{name}` is defined twice"))
    };
    for field in node.fields {
        let mut args = BTreeMap::new();
        for arg in field.args {
            let name = arg.name.text.clone();
            if args.insert(name.clone(), input_value(arg)).is_some() {
                return Err(duplicate(
                    "argument",
                    &format!("{}({name}:)", field.name.text),
                ));
            }
        }
        let deprecated = deprecated_directive(&field.directives);
        let name = field.name.text;
        if ty
            .fields
            .insert(
                name.clone(),
                Field {
                    ty: field.ty,
                    args,
                    deprecated,
                },
            )
            .is_some()
        {
            return Err(duplicate("field", &name));
        }
    }
    for value in node.input_fields {
        let name = value.name.text.clone();
        if ty
            .input_fields
            .insert(name.clone(), input_value(value))
            .is_some()
        {
            return Err(duplicate("input field", &name));
        }
    }
    for (value, directives) in node.values {
        if ty
            .values
            .insert(value.text.clone(), deprecated_directive(&directives))
            .is_some()
        {
            return Err(duplicate("enum value", &value.text));
        }
    }
    ty.interfaces
        .extend(node.interfaces.into_iter().map(|n| n.text));
    ty.members.extend(node.members.into_iter().map(|n| n.text));
    Ok(())
}

// ---- introspection JSON ----------------------------------------------------

#[derive(Deserialize)]
struct IntroRoot {
    data: Option<IntroData>,
    #[serde(rename = "__schema")]
    schema: Option<IntroSchema>,
    errors: Option<serde_json::Value>,
}

/// Longest server error text kept: answers are stored and logged.
const MAX_SERVER_MESSAGE: usize = 1000;

/// The `message`s of a GraphQL `errors` list, joined; the list itself when
/// it holds none. `None` for an empty list or `null`.
fn server_messages(errors: &serde_json::Value) -> Option<String> {
    let text = match errors {
        serde_json::Value::Null => return None,
        serde_json::Value::Array(list) if list.is_empty() => return None,
        serde_json::Value::Array(list) => {
            let messages: Vec<&str> = list
                .iter()
                .filter_map(|e| e.get("message").and_then(serde_json::Value::as_str))
                .collect();
            if messages.is_empty() {
                errors.to_string()
            } else {
                messages.join("; ")
            }
        }
        other => other.to_string(),
    };
    let mut end = text.len().min(MAX_SERVER_MESSAGE);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_owned())
}

#[derive(Deserialize)]
struct IntroData {
    #[serde(rename = "__schema")]
    schema: Option<IntroSchema>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroSchema {
    query_type: Option<IntroName>,
    mutation_type: Option<IntroName>,
    subscription_type: Option<IntroName>,
    types: Vec<IntroType>,
}

#[derive(Deserialize)]
struct IntroName {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroType {
    kind: String,
    name: String,
    fields: Option<Vec<IntroField>>,
    input_fields: Option<Vec<IntroInputValue>>,
    interfaces: Option<Vec<IntroTypeRef>>,
    enum_values: Option<Vec<IntroEnumValue>>,
    possible_types: Option<Vec<IntroTypeRef>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroField {
    name: String,
    #[serde(default)]
    args: Vec<IntroInputValue>,
    #[serde(rename = "type")]
    ty: IntroTypeRef,
    #[serde(default)]
    is_deprecated: bool,
    deprecation_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroInputValue {
    name: String,
    #[serde(rename = "type")]
    ty: IntroTypeRef,
    default_value: Option<String>,
    #[serde(default)]
    is_deprecated: bool,
    deprecation_reason: Option<String>,
}

impl IntroInputValue {
    fn into_input_value(self) -> Result<InputValue, GraphqlError> {
        let default = match self.default_value {
            Some(text) => Some(print_value(&parse_value(&text).map_err(|e| {
                GraphqlError::schema(format!(
                    "default value `{}` of `{}` does not parse: {e}",
                    shown(&text),
                    self.name
                ))
            })?)),
            None => None,
        };
        Ok(InputValue {
            ty: self.ty.to_type_ref(0)?,
            default,
            deprecated: deprecation(self.is_deprecated, self.deprecation_reason),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroEnumValue {
    name: String,
    #[serde(default)]
    is_deprecated: bool,
    deprecation_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntroTypeRef {
    kind: String,
    name: Option<String>,
    of_type: Option<Box<IntroTypeRef>>,
}

impl IntroTypeRef {
    fn to_type_ref(&self, depth: usize) -> Result<TypeRef, GraphqlError> {
        if depth > MAX_DEPTH {
            return Err(GraphqlError::schema("type reference nested too deeply"));
        }
        let inner = || {
            self.of_type.as_deref().ok_or_else(|| {
                GraphqlError::schema(format!("`{}` without `ofType`", shown(&self.kind)))
            })
        };
        Ok(match self.kind.as_str() {
            "NON_NULL" => TypeRef::NonNull(Box::new(inner()?.to_type_ref(depth + 1)?)),
            "LIST" => TypeRef::List(Box::new(inner()?.to_type_ref(depth + 1)?)),
            _ => TypeRef::Named(self.named_type()?),
        })
    }

    fn named_type(&self) -> Result<String, GraphqlError> {
        let name = self.name.as_deref().ok_or_else(|| {
            GraphqlError::schema(format!("a `{}` type without a name", shown(&self.kind)))
        })?;
        Ok(check_name(name, "type")?.to_owned())
    }
}

/// `name` when it is a GraphQL `Name` (`[_A-Za-z][_0-9A-Za-z]*`). Schema
/// language cannot spell anything else, but an introspection result is
/// JSON: without this check a name could carry a line break or a
/// bidirectional control into every message and report that shows it.
fn check_name<'n>(name: &'n str, what: &str) -> Result<&'n str, GraphqlError> {
    let mut bytes = name.bytes();
    let valid = bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        && bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric());
    if valid {
        Ok(name)
    } else {
        Err(GraphqlError::schema(format!(
            "{what} `{}` is not a GraphQL name",
            shown(name)
        )))
    }
}

/// Text from an introspection result as an error message may quote it: the
/// first 64 characters, with control and other unprintable characters
/// escaped (`\n`, `\u{202e}`).
fn shown(text: &str) -> String {
    let mut out: String = text.chars().take(64).flat_map(char::escape_debug).collect();
    if text.chars().nth(64).is_some() {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_sdl_that_reads_back_the_same() {
        let schema = Schema::parse(
            r#"
            schema { query: Root }
            type Root {
              order(id: ID!, first: Int = 10, sort: [Key!] = [ID, NAME] @deprecated(reason: "say \"no\"\n")): Order
              old: String @deprecated
            }
            interface Node { id: ID! }
            type Order implements Node @key(fields: "id") { id: ID! }
            union Result = Order | Root
            enum Key { ID NAME @deprecated(reason: "Use ID") }
            input Filter { ids: [ID!] = [], where: Filter, at: DateTime = "2026-01-01" }
            scalar DateTime
            type Empty
            "#,
        )
        .unwrap();
        let sdl = schema.to_sdl();
        assert_eq!(Schema::parse(&sdl).unwrap(), schema, "{sdl}");
        assert!(
            sdl.starts_with(
                "schema { query: Root }\n\nscalar DateTime\n\ntype Empty\n\ninput Filter {\n"
            ),
            "{sdl}"
        );
        assert!(
            sdl.contains(
                "  order(first: Int = 10, id: ID!, sort: [Key!] = [ID, NAME] \
                 @deprecated(reason: \"say \\\"no\\\"\\n\")): Order\n"
            ),
            "{sdl}"
        );
        assert!(sdl.contains("\nunion Result = Order | Root\n"), "{sdl}");
    }

    const SDL: &str = r#"
        schema { query: QueryRoot }
        type QueryRoot { order(id: ID!): Order, legacy: String @deprecated }
        type Order implements Node { id: ID! status: Status total(currency: String = "USD"): Float }
        interface Node { id: ID! }
        enum Status { OPEN CLOSED @deprecated(reason: "Use OPEN") }
        extend type Order { note: String }
    "#;

    #[test]
    fn loads_sdl_with_extensions_roots_and_deprecations() {
        let schema = Schema::parse(SDL).unwrap();
        assert_eq!(schema.query_type(), Some("QueryRoot"));
        assert_eq!(schema.mutation_type(), None);
        let order = schema.get("Order").unwrap();
        assert_eq!(order.kind, TypeKind::Object);
        assert!(order.fields.contains_key("note"));
        assert!(order.interfaces.contains("Node"));
        assert_eq!(
            order.fields["total"].args["currency"].default.as_deref(),
            Some("\"USD\"")
        );
        assert_eq!(
            schema
                .field("QueryRoot", "legacy")
                .unwrap()
                .deprecated
                .as_deref(),
            Some("No longer supported")
        );
        assert_eq!(
            schema.get("Status").unwrap().values["CLOSED"].as_deref(),
            Some("Use OPEN")
        );
        assert!(schema.get("ID").is_some(), "built-in scalars are present");
        assert_eq!(
            schema.field("QueryRoot", "order").unwrap().ty.to_string(),
            "Order"
        );
    }

    #[test]
    fn introspection_and_sdl_load_to_the_same_model() {
        let json = r#"{"data":{"__schema":{
          "queryType":{"name":"QueryRoot"},"mutationType":null,"subscriptionType":null,
          "types":[
            {"kind":"OBJECT","name":"QueryRoot","fields":[
              {"name":"order","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}},"defaultValue":null}],
               "type":{"kind":"OBJECT","name":"Order","ofType":null},"isDeprecated":false,"deprecationReason":null},
              {"name":"legacy","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null},"isDeprecated":true,"deprecationReason":null}],
             "inputFields":null,"interfaces":[],"enumValues":null,"possibleTypes":null},
            {"kind":"OBJECT","name":"Order","fields":[
              {"name":"id","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}},"isDeprecated":false},
              {"name":"status","args":[],"type":{"kind":"ENUM","name":"Status","ofType":null},"isDeprecated":false},
              {"name":"total","args":[{"name":"currency","type":{"kind":"SCALAR","name":"String","ofType":null},"defaultValue":"\"USD\""}],"type":{"kind":"SCALAR","name":"Float","ofType":null},"isDeprecated":false},
              {"name":"note","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null},"isDeprecated":false}],
             "interfaces":[{"kind":"INTERFACE","name":"Node","ofType":null}]},
            {"kind":"INTERFACE","name":"Node","fields":[{"name":"id","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}},"isDeprecated":false}],"interfaces":[],"possibleTypes":[{"kind":"OBJECT","name":"Order","ofType":null}]},
            {"kind":"ENUM","name":"Status","enumValues":[{"name":"OPEN","isDeprecated":false},{"name":"CLOSED","isDeprecated":true,"deprecationReason":"Use OPEN"}]},
            {"kind":"SCALAR","name":"ID"},{"kind":"SCALAR","name":"String"},{"kind":"SCALAR","name":"Float"},
            {"kind":"SCALAR","name":"Boolean"},{"kind":"SCALAR","name":"Int"},
            {"kind":"OBJECT","name":"__Schema","fields":[]}
          ]}}}"#;
        assert_eq!(Schema::parse(json).unwrap(), Schema::parse(SDL).unwrap());
    }

    /// An introspection result naming a query field, its argument, the
    /// enum it returns (by `returns`) and the enum's one value.
    fn introspection(ty: &str, field: &str, arg: &str, value: &str, returns: &str) -> String {
        serde_json::json!({"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {"kind": "OBJECT", "name": "Query", "fields": [{
                    "name": field,
                    "args": [{"name": arg, "type": {"kind": "SCALAR", "name": "Int", "ofType": null}}],
                    "type": {"kind": "ENUM", "name": returns, "ofType": null},
                    "isDeprecated": false
                }]},
                {"kind": "ENUM", "name": ty, "enumValues": [{"name": value, "isDeprecated": false}]}
            ]
        }}})
        .to_string()
    }

    #[test]
    fn introspection_names_must_be_graphql_names() {
        let good = ["Status", "status", "first", "OPEN", "Status"];
        let load = |names: [&str; 5]| {
            let [ty, field, arg, value, returns] = names;
            Schema::from_introspection(&introspection(ty, field, arg, value, returns))
        };
        assert!(load(good).is_ok());
        for bad in [
            "Sta\u{202e}tus",
            "a\nb",
            "a b",
            "1a",
            "",
            "\u{2066}x",
            "a-b",
        ] {
            for at in 0..good.len() {
                let mut names = good;
                names[at] = bad;
                let error = load(names)
                    .expect_err(&format!("{bad:?} at {at}"))
                    .to_string();
                assert!(error.contains("is not a GraphQL name"), "{error}");
                assert!(
                    !error
                        .chars()
                        .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{2066}'),
                    "{error:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_inconsistent_schemas() {
        let err = |text: &str| Schema::parse(text).unwrap_err().to_string();
        assert!(err("type A { x: Int } type A { y: Int }").contains("defined twice"));
        assert!(err("type A { x: Int x: Int }").contains("`A.x` is defined twice"));
        assert!(err("extend type B { x: Int }").contains("no type to extend"));
        assert!(err("schema { query: Q } type A { x: Int }").contains("not defined"));
        assert!(err("query { a }").contains("expected type definitions"));
        assert!(err(r#"{"data": {}}"#).contains("no `__schema`"));
        assert!(err(r#"{"not json"#).contains("not valid JSON"));
        // `{` and a name: a GraphQL selection set, refused as GraphQL.
        assert!(err("{not json").contains("syntax error"));
        assert!(
            err(r#"{"data":{"__schema":{"queryType":null,"types":[]}}}"#)
                .contains("defines no types")
        );
        assert!(err("# nothing").contains("defines no types"));
    }
}
