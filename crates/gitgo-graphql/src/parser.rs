//! A recursive-descent parser for GraphQL documents: executable definitions
//! (operations and fragments) and type system definitions and extensions.
//! Descriptions are skipped. Every name keeps its byte offset.

use crate::error::GraphqlError;
use crate::lexer::{Kind as Tok, Lexer, Token};
use crate::schema::{TypeKind, TypeRef};

/// Nesting allowed in selection sets, values and type references. Real
/// documents stay far below it; it keeps hostile input from exhausting the stack.
pub(crate) const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name {
    pub(crate) text: String,
    pub(crate) start: usize,
}

impl Name {
    pub(crate) fn end(&self) -> usize {
        self.start + self.text.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Variable(Name),
    Int(String),
    Float(String),
    String(String),
    Boolean(bool),
    Null,
    Enum(Name),
    List(Vec<Value>),
    /// Fields and the offset of the opening brace.
    Object(Vec<(Name, Value)>, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Directive {
    pub(crate) name: Name,
    pub(crate) args: Vec<(Name, Value)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OpKind {
    Query,
    Mutation,
    Subscription,
}

impl OpKind {
    pub(crate) const ALL: [Self; 3] = [Self::Query, Self::Mutation, Self::Subscription];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutation => "mutation",
            Self::Subscription => "subscription",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariableDef {
    pub(crate) name: Name,
    pub(crate) ty: TypeRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Selection {
    Field {
        name: Name,
        args: Vec<(Name, Value)>,
        selections: Vec<Selection>,
    },
    Spread(Name),
    Inline {
        on: Option<Name>,
        selections: Vec<Selection>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Operation {
    pub(crate) kind: OpKind,
    pub(crate) variables: Vec<VariableDef>,
    pub(crate) selections: Vec<Selection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fragment {
    pub(crate) name: Name,
    pub(crate) on: Name,
    pub(crate) selections: Vec<Selection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InputValueNode {
    pub(crate) name: Name,
    pub(crate) ty: TypeRef,
    pub(crate) default: Option<Value>,
    pub(crate) directives: Vec<Directive>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldNode {
    pub(crate) name: Name,
    pub(crate) args: Vec<InputValueNode>,
    pub(crate) ty: TypeRef,
    pub(crate) directives: Vec<Directive>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypeNode {
    pub(crate) extend: bool,
    pub(crate) kind: TypeKind,
    pub(crate) name: Name,
    pub(crate) fields: Vec<FieldNode>,
    pub(crate) interfaces: Vec<Name>,
    pub(crate) members: Vec<Name>,
    pub(crate) values: Vec<(Name, Vec<Directive>)>,
    pub(crate) input_fields: Vec<InputValueNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Definition {
    Operation(Operation),
    Fragment(Fragment),
    Type(TypeNode),
    /// `schema { ... }` or `extend schema { ... }`: root operation types.
    Schema(Vec<(OpKind, Name)>),
    /// A directive definition; not compared.
    DirectiveDef,
}

/// Parse a whole document.
pub(crate) fn parse_document(src: &str) -> Result<Vec<Definition>, GraphqlError> {
    let mut parser = Parser::new(src)?;
    let mut out = Vec::new();
    while parser.peek().kind != Tok::End {
        out.push(parser.definition()?);
    }
    Ok(out)
}

const TYPE_KEYWORDS: [&str; 6] = ["scalar", "type", "interface", "union", "enum", "input"];

struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token,
    depth: usize,
    /// Reading a default value, where a variable is not allowed.
    constant: bool,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Result<Self, GraphqlError> {
        let mut lexer = Lexer::new(src);
        let current = lexer.next_token()?;
        Ok(Self {
            lexer,
            current,
            depth: 0,
            constant: false,
        })
    }

    const fn peek(&self) -> &Token {
        &self.current
    }

    fn advance(&mut self) -> Result<Token, GraphqlError> {
        let next = self.lexer.next_token()?;
        Ok(std::mem::replace(&mut self.current, next))
    }

    fn text(&self) -> &'a str {
        let src = self.lexer.source();
        src.get(self.current.start..self.current.end).unwrap_or("")
    }

    fn error_here(&self, message: impl Into<String>) -> GraphqlError {
        let found = match &self.current.kind {
            Tok::End => "end of input".to_owned(),
            Tok::String(_) => "a string".to_owned(),
            _ => format!("`{}`", self.text()),
        };
        self.lexer.error(
            self.current.start,
            format!("{}, found {found}", message.into()),
        )
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(self.current.kind, Tok::Punct(q) if q == p)
    }

    fn is_name(&self, text: &str) -> bool {
        self.current.kind == Tok::Name && self.text() == text
    }

    fn eat_punct(&mut self, p: &str) -> Result<bool, GraphqlError> {
        if self.is_punct(p) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect_punct(&mut self, p: &str) -> Result<(), GraphqlError> {
        if self.eat_punct(p)? {
            Ok(())
        } else {
            Err(self.error_here(format!("expected `{p}`")))
        }
    }

    fn expect_keyword(&mut self, word: &str) -> Result<(), GraphqlError> {
        if self.is_name(word) {
            self.advance()?;
            Ok(())
        } else {
            Err(self.error_here(format!("expected `{word}`")))
        }
    }

    fn name(&mut self) -> Result<Name, GraphqlError> {
        if self.current.kind != Tok::Name {
            return Err(self.error_here("expected a name"));
        }
        let name = Name {
            text: self.text().to_owned(),
            start: self.current.start,
        };
        self.advance()?;
        Ok(name)
    }

    fn enter(&mut self) -> Result<(), GraphqlError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.lexer.error(
                self.current.start,
                format!("nesting deeper than {MAX_DEPTH} levels"),
            ));
        }
        Ok(())
    }

    const fn leave(&mut self) {
        self.depth -= 1;
    }

    fn skip_description(&mut self) -> Result<(), GraphqlError> {
        if matches!(self.current.kind, Tok::String(_)) {
            self.advance()?;
        }
        Ok(())
    }

    fn definition(&mut self) -> Result<Definition, GraphqlError> {
        if self.is_punct("{") {
            let selections = self.selection_set()?;
            return Ok(Definition::Operation(Operation {
                kind: OpKind::Query,
                variables: Vec::new(),
                selections,
            }));
        }
        self.skip_description()?;
        if self.current.kind != Tok::Name {
            return Err(self.error_here("expected a definition"));
        }
        let word = self.text();
        if let Some(kind) = OpKind::parse(word) {
            self.advance()?;
            return self.operation(kind).map(Definition::Operation);
        }
        match word {
            "fragment" => {
                self.advance()?;
                self.fragment().map(Definition::Fragment)
            }
            "schema" => {
                self.advance()?;
                self.schema_definition(false)
            }
            "directive" => {
                self.advance()?;
                self.directive_definition()
            }
            "extend" => {
                self.advance()?;
                if self.is_name("schema") {
                    self.advance()?;
                    return self.schema_definition(true);
                }
                self.type_definition(true).map(Definition::Type)
            }
            w if TYPE_KEYWORDS.contains(&w) => self.type_definition(false).map(Definition::Type),
            _ => Err(self.error_here("expected a definition")),
        }
    }

    // ---- executable definitions ------------------------------------------

    fn operation(&mut self, kind: OpKind) -> Result<Operation, GraphqlError> {
        if self.current.kind == Tok::Name {
            self.name()?;
        }
        let mut variables = Vec::new();
        if self.eat_punct("(")? {
            while !self.eat_punct(")")? {
                self.expect_punct("$")?;
                let name = self.name()?;
                self.expect_punct(":")?;
                let ty = self.type_ref()?;
                if self.eat_punct("=")? {
                    self.const_value()?;
                }
                self.directives()?;
                variables.push(VariableDef { name, ty });
            }
        }
        self.directives()?;
        let selections = self.selection_set()?;
        Ok(Operation {
            kind,
            variables,
            selections,
        })
    }

    fn fragment(&mut self) -> Result<Fragment, GraphqlError> {
        let name = self.name()?;
        self.expect_keyword("on")?;
        let on = self.name()?;
        self.directives()?;
        let selections = self.selection_set()?;
        Ok(Fragment {
            name,
            on,
            selections,
        })
    }

    fn selection_set(&mut self) -> Result<Vec<Selection>, GraphqlError> {
        self.expect_punct("{")?;
        self.enter()?;
        let mut out = Vec::new();
        while !self.eat_punct("}")? {
            out.push(self.selection()?);
        }
        if out.is_empty() {
            return Err(self.lexer.error(self.current.start, "empty selection set"));
        }
        self.leave();
        Ok(out)
    }

    fn selection(&mut self) -> Result<Selection, GraphqlError> {
        if self.eat_punct("...")? {
            if self.current.kind == Tok::Name && !self.is_name("on") {
                let name = self.name()?;
                self.directives()?;
                return Ok(Selection::Spread(name));
            }
            let on = if self.is_name("on") {
                self.advance()?;
                Some(self.name()?)
            } else {
                None
            };
            self.directives()?;
            let selections = self.selection_set()?;
            return Ok(Selection::Inline { on, selections });
        }
        let mut name = self.name()?;
        if self.eat_punct(":")? {
            name = self.name()?;
        }
        let args = if self.is_punct("(") {
            self.arguments()?
        } else {
            Vec::new()
        };
        self.directives()?;
        let selections = if self.is_punct("{") {
            self.selection_set()?
        } else {
            Vec::new()
        };
        Ok(Selection::Field {
            name,
            args,
            selections,
        })
    }

    fn arguments(&mut self) -> Result<Vec<(Name, Value)>, GraphqlError> {
        self.expect_punct("(")?;
        let mut out = Vec::new();
        while !self.eat_punct(")")? {
            let name = self.name()?;
            self.expect_punct(":")?;
            out.push((name, self.value()?));
        }
        Ok(out)
    }

    fn directives(&mut self) -> Result<Vec<Directive>, GraphqlError> {
        let mut out = Vec::new();
        while self.eat_punct("@")? {
            let name = self.name()?;
            let args = if self.is_punct("(") {
                self.arguments()?
            } else {
                Vec::new()
            };
            out.push(Directive { name, args });
        }
        Ok(out)
    }

    /// A default value: a value without variables.
    fn const_value(&mut self) -> Result<Value, GraphqlError> {
        let outer = std::mem::replace(&mut self.constant, true);
        let value = self.value();
        self.constant = outer;
        value
    }

    fn value(&mut self) -> Result<Value, GraphqlError> {
        self.enter()?;
        let value = self.value_inner()?;
        self.leave();
        Ok(value)
    }

    fn value_inner(&mut self) -> Result<Value, GraphqlError> {
        let token = self.peek().clone();
        match token.kind {
            Tok::Punct("$") if self.constant => {
                Err(self.error_here("a default value must be constant, found a variable"))
            }
            Tok::Punct("$") => {
                self.advance()?;
                Ok(Value::Variable(self.name()?))
            }
            Tok::Int => {
                let text = self.text().to_owned();
                self.advance()?;
                Ok(Value::Int(text))
            }
            Tok::Float => {
                let text = self.text().to_owned();
                self.advance()?;
                Ok(Value::Float(text))
            }
            Tok::String(s) => {
                self.advance()?;
                Ok(Value::String(s))
            }
            Tok::Name => {
                let name = self.name()?;
                Ok(match name.text.as_str() {
                    "true" => Value::Boolean(true),
                    "false" => Value::Boolean(false),
                    "null" => Value::Null,
                    _ => Value::Enum(name),
                })
            }
            Tok::Punct("[") => {
                self.advance()?;
                let mut items = Vec::new();
                while !self.eat_punct("]")? {
                    items.push(self.value()?);
                }
                Ok(Value::List(items))
            }
            Tok::Punct("{") => {
                self.advance()?;
                let mut fields = Vec::new();
                while !self.eat_punct("}")? {
                    let name = self.name()?;
                    self.expect_punct(":")?;
                    fields.push((name, self.value()?));
                }
                Ok(Value::Object(fields, token.start))
            }
            _ => Err(self.error_here("expected a value")),
        }
    }

    fn type_ref(&mut self) -> Result<TypeRef, GraphqlError> {
        self.enter()?;
        let inner = if self.eat_punct("[")? {
            let item = self.type_ref()?;
            self.expect_punct("]")?;
            TypeRef::List(Box::new(item))
        } else {
            TypeRef::Named(self.name()?.text)
        };
        let ty = if self.eat_punct("!")? {
            TypeRef::NonNull(Box::new(inner))
        } else {
            inner
        };
        self.leave();
        Ok(ty)
    }

    // ---- type system -----------------------------------------------------

    fn schema_definition(&mut self, extend: bool) -> Result<Definition, GraphqlError> {
        self.directives()?;
        let mut roots = Vec::new();
        if self.eat_punct("{")? {
            while !self.eat_punct("}")? {
                let word = self.name()?;
                let kind = OpKind::parse(&word.text).ok_or_else(|| {
                    self.lexer
                        .error(word.start, "expected `query`, `mutation` or `subscription`")
                })?;
                self.expect_punct(":")?;
                roots.push((kind, self.name()?));
            }
        } else if !extend {
            return Err(self.error_here("expected `{`"));
        }
        Ok(Definition::Schema(roots))
    }

    fn directive_definition(&mut self) -> Result<Definition, GraphqlError> {
        self.expect_punct("@")?;
        self.name()?;
        if self.is_punct("(") {
            self.input_values("(", ")")?;
        }
        if self.is_name("repeatable") {
            self.advance()?;
        }
        self.expect_keyword("on")?;
        self.eat_punct("|")?;
        self.name()?;
        while self.eat_punct("|")? {
            self.name()?;
        }
        Ok(Definition::DirectiveDef)
    }

    fn type_definition(&mut self, extend: bool) -> Result<TypeNode, GraphqlError> {
        let keyword = self.name()?;
        let kind = match keyword.text.as_str() {
            "scalar" => TypeKind::Scalar,
            "type" => TypeKind::Object,
            "interface" => TypeKind::Interface,
            "union" => TypeKind::Union,
            "enum" => TypeKind::Enum,
            "input" => TypeKind::InputObject,
            _ => {
                return Err(self
                    .lexer
                    .error(keyword.start, "expected a type definition"));
            }
        };
        let name = self.name()?;
        let mut node = TypeNode {
            extend,
            kind,
            name,
            fields: Vec::new(),
            interfaces: Vec::new(),
            members: Vec::new(),
            values: Vec::new(),
            input_fields: Vec::new(),
        };
        match kind {
            TypeKind::Scalar => {
                self.directives()?;
            }
            TypeKind::Object | TypeKind::Interface => {
                if self.is_name("implements") {
                    self.advance()?;
                    node.interfaces = self.implements()?;
                }
                self.directives()?;
                if self.is_punct("{") {
                    node.fields = self.fields()?;
                }
            }
            TypeKind::Union => {
                self.directives()?;
                if self.eat_punct("=")? {
                    self.eat_punct("|")?;
                    node.members.push(self.name()?);
                    while self.eat_punct("|")? {
                        node.members.push(self.name()?);
                    }
                }
            }
            TypeKind::Enum => {
                self.directives()?;
                if self.eat_punct("{")? {
                    while !self.eat_punct("}")? {
                        self.skip_description()?;
                        let value = self.name()?;
                        let directives = self.directives()?;
                        node.values.push((value, directives));
                    }
                }
            }
            TypeKind::InputObject => {
                self.directives()?;
                if self.is_punct("{") {
                    node.input_fields = self.input_values("{", "}")?;
                }
            }
        }
        Ok(node)
    }

    /// Interface names after `implements`: `A & B`, or the legacy `A, B` / `A B`.
    fn implements(&mut self) -> Result<Vec<Name>, GraphqlError> {
        self.eat_punct("&")?;
        let mut out = vec![self.name()?];
        loop {
            if self.eat_punct("&")?
                || (self.current.kind == Tok::Name && !self.at_definition_keyword())
            {
                out.push(self.name()?);
            } else {
                return Ok(out);
            }
        }
    }

    fn at_definition_keyword(&self) -> bool {
        let word = self.text();
        TYPE_KEYWORDS.contains(&word)
            || OpKind::parse(word).is_some()
            || matches!(word, "schema" | "extend" | "directive" | "fragment")
    }

    fn fields(&mut self) -> Result<Vec<FieldNode>, GraphqlError> {
        self.expect_punct("{")?;
        let mut out = Vec::new();
        while !self.eat_punct("}")? {
            self.skip_description()?;
            let name = self.name()?;
            let args = if self.is_punct("(") {
                self.input_values("(", ")")?
            } else {
                Vec::new()
            };
            self.expect_punct(":")?;
            let ty = self.type_ref()?;
            let directives = self.directives()?;
            out.push(FieldNode {
                name,
                args,
                ty,
                directives,
            });
        }
        Ok(out)
    }

    fn input_values(
        &mut self,
        open: &str,
        close: &str,
    ) -> Result<Vec<InputValueNode>, GraphqlError> {
        self.expect_punct(open)?;
        let mut out = Vec::new();
        while !self.eat_punct(close)? {
            self.skip_description()?;
            let name = self.name()?;
            self.expect_punct(":")?;
            let ty = self.type_ref()?;
            let default = if self.eat_punct("=")? {
                Some(self.const_value()?)
            } else {
                None
            };
            let directives = self.directives()?;
            out.push(InputValueNode {
                name,
                ty,
                default,
                directives,
            });
        }
        Ok(out)
    }
}

/// Parse one value on its own, such as an introspection `defaultValue`.
pub(crate) fn parse_value(src: &str) -> Result<Value, GraphqlError> {
    let mut parser = Parser::new(src)?;
    let value = parser.const_value()?;
    if parser.peek().kind != Tok::End {
        return Err(parser.error_here("expected the end of the value"));
    }
    Ok(value)
}

/// Canonical text of a value: `{a: 1, b: [X, "y"]}`, input object fields
/// sorted by name (their order carries no meaning). Used to compare default
/// values from SDL and introspection alike.
pub(crate) fn print_value(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Variable(name) => {
            out.push('$');
            out.push_str(&name.text);
        }
        Value::Int(text) | Value::Float(text) => out.push_str(text),
        Value::String(s) => {
            use std::fmt::Write as _;
            let json = serde_json::Value::String(s.clone()).to_string();
            for c in json.chars() {
                if crate::schema::is_bidi_or_invisible(c) {
                    let code = u32::from(c);
                    if code <= 0xFFFF {
                        let _ = write!(out, "\\u{code:04X}");
                    } else {
                        let _ = write!(out, "\\u{{{code:X}}}");
                    }
                } else {
                    out.push(c);
                }
            }
        }
        Value::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Null => out.push_str("null"),
        Value::Enum(name) => out.push_str(&name.text),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(fields, _) => {
            let mut fields: Vec<_> = fields.iter().collect();
            fields.sort_by(|(a, _), (b, _)| a.text.cmp(&b.text));
            out.push('{');
            for (i, (name, item)) in fields.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&name.text);
                out.push_str(": ");
                write_value(item, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_operations_fragments_and_variables() {
        let doc = parse_document(
            r#"
            query Orders($first: Int = 10, $q: String!) @cached {
              shop { name }
              list: orders(first: $first, query: $q, sortKey: CREATED_AT) {
                edges { node { id ...OrderFields ... on Order { name } } }
              }
            }
            fragment OrderFields on Order { totalPriceSet { shopMoney { amount } } }
            mutation { productCreate(input: {title: "x", tags: ["a", "b"]}) { product { id } } }
            "#,
        )
        .unwrap();
        assert_eq!(doc.len(), 3);
        let Definition::Operation(op) = &doc[0] else {
            panic!("not an operation")
        };
        assert_eq!(op.kind, OpKind::Query);
        assert_eq!(op.variables.len(), 2);
        assert_eq!(
            op.variables[1].ty,
            TypeRef::NonNull(Box::new(TypeRef::Named("String".into())))
        );
        let Selection::Field { name, args, .. } = &op.selections[1] else {
            panic!("not a field")
        };
        assert_eq!(name.text, "orders", "the alias is dropped");
        assert_eq!(args.len(), 3);
        assert!(matches!(&args[2].1, Value::Enum(n) if n.text == "CREATED_AT"));
        assert!(matches!(&doc[1], Definition::Fragment(f) if f.on.text == "Order"));
    }

    #[test]
    fn parses_type_system_definitions_and_extensions() {
        let doc = parse_document(
            r#"
            """The root"""
            schema { query: QueryRoot mutation: Mutation }
            directive @auth(scope: String) repeatable on FIELD_DEFINITION | OBJECT
            scalar DateTime @specifiedBy(url: "https://example.com")
            interface Node { id: ID! }
            type Order implements Node & HasName @key(fields: "id") {
              "The id"
              id: ID!
              lines(first: Int = 10 @deprecated, after: String): [Line!]! @deprecated(reason: "Use items")
            }
            type Legacy implements Node, HasName { id: ID! }
            union Result = | Order | Legacy
            enum Status { OPEN @deprecated(reason: "no") CLOSED }
            input OrderInput { id: ID!, tags: [String!] = [] }
            extend type Order { note: String }
            extend schema @tag
            "#,
        )
        .unwrap();
        let types: Vec<&TypeNode> = doc
            .iter()
            .filter_map(|d| match d {
                Definition::Type(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(types.len(), 8);
        assert_eq!(types[2].interfaces.len(), 2);
        assert_eq!(types[2].fields[1].args.len(), 2);
        assert_eq!(types[3].interfaces.len(), 2, "legacy comma syntax");
        assert_eq!(types[4].members.len(), 2);
        assert_eq!(types[5].values.len(), 2);
        assert!(types[7].extend);
        assert!(matches!(&doc[0], Definition::Schema(r) if r.len() == 2));
    }

    #[test]
    fn values_print_canonically() {
        let value = parse_value(r#"{ a:1,b:[X "y\n"] c : null }"#).unwrap();
        assert_eq!(print_value(&value), r#"{a: 1, b: [X, "y\n"], c: null}"#);
        assert!(parse_value("1 2").is_err());
        let reordered = parse_value(r#"{ c: null, b: [X "y\n"], a: 1 }"#).unwrap();
        assert_eq!(print_value(&reordered), print_value(&value));
        assert!(parse_value("$x").is_err());
        assert!(parse_value("{a: [$x]}").is_err());
    }

    #[test]
    fn rejects_deep_nesting_and_bad_syntax() {
        let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
        assert!(
            parse_value(&deep)
                .unwrap_err()
                .to_string()
                .contains("nesting deeper than 128 levels")
        );
        let deep_doc = format!("{{{}x{}}}", "a {".repeat(200), "}".repeat(200));
        assert!(parse_document(&deep_doc).is_err());
        assert!(parse_document("query { }").is_err());
        assert!(parse_document("type { x: Int }").is_err());
        let error = parse_document("query {\n  a(b: ) }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "GraphQL syntax error at 2:8: expected a value, found `)`"
        );
    }
}
