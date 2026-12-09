//! Uses of deprecated or removed GraphQL schema coordinates in one file,
//! for a check that only looks at the lines a change adds.
//!
//! Documents come from `.graphql` / `.gql` files, from the GraphQL calls
//! [`crate::detect_file`] finds (with the variable objects they pass), and
//! from string literals marked as GraphQL anywhere in the file: tagged
//! `` gql`...` `` / `` graphql`...` ``, passed to `gql(...)` / `graphql(...)`
//! / `x.graphql(...)`, or starting with `#graphql`.

use std::collections::{BTreeSet, HashSet};

use gitgo_core::{ByteRange, FieldPath, Language};
use gitgo_graphql::{
    Deprecated, DeprecationKind, FlaggedUse, GraphqlError, Schema, document_uses, flag_document,
    flag_paths, is_graphql_path,
};
use serde::Serialize;
use tree_sitter::Node;

use crate::detect::{TreeLimit, check_shape, detect_file};
use crate::graphql::{LineIndex, MAX_FILE_USES, document_text};
use crate::index::OperationIndex;
use crate::lang::{ParseError, parse};
use crate::source::{SourceFile, preorder};

/// A use of a flagged coordinate on an added line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlUse {
    /// One-based line.
    pub line: u32,
    /// One-based byte column of the name.
    pub column: u32,
    /// The flagged coordinate: `Product.bodyHtml`, or the removed type of a
    /// field used on it.
    pub coordinate: String,
    pub kind: DeprecationKind,
    pub message: String,
}

/// Why a file could not be checked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphqlUsesError {
    /// A GraphQL document (the file, or a literal marked as GraphQL) that
    /// does not parse or expands too far. `line` is where it starts.
    #[error("GraphQL document at line {line}: {error}")]
    Document { line: u32, error: GraphqlError },
    /// A syntax tree too deep or too wide to walk, or GraphQL documents
    /// that add up to more uses than one file may hold
    /// ([`crate::graphql::MAX_FILE_USES`]).
    #[error("{0}")]
    TooLarge(String),
    #[error(transparent)]
    Parse(#[from] ParseError),
}

/// The uses of `flagged` coordinates on the `added` lines (one-based) of the
/// file at `path` with text `source`. Documents are resolved against
/// `schema`, the API version the code was written for (removed coordinates
/// only exist there): pass [`gitgo_graphql::deprecations`] of the newer
/// version plus [`gitgo_graphql::removed`] between the two as `flagged`.
/// Fragments, type conditions and aliases resolve to the real coordinate.
///
/// `.graphql` and `.gql` files are read as documents (a schema definition
/// file has no uses); TypeScript, JavaScript and Python files as code;
/// anything else has no uses. Sorted by position. No I/O.
pub fn graphql_deprecated_uses(
    schema: &Schema,
    flagged: &[Deprecated],
    path: &str,
    source: &str,
    added: &BTreeSet<u32>,
) -> Result<Vec<GraphqlUse>, GraphqlUsesError> {
    if flagged.is_empty() || added.is_empty() {
        return Ok(Vec::new());
    }
    let flags = if is_document_file(path) {
        flag_document(schema, flagged, source)
            .map_err(|error| GraphqlUsesError::Document { line: 1, error })?
    } else if let Some(language) = Language::from_path(path) {
        embedded(schema, flagged, language, path, source)?
    } else {
        return Ok(Vec::new());
    };
    let lines = LineIndex::new(source);
    Ok(flags
        .into_iter()
        .filter_map(|f| {
            let at = lines.point(f.range.start);
            let line = at.line.saturating_add(1);
            added.contains(&line).then(|| GraphqlUse {
                line,
                column: at.column.saturating_add(1),
                message: f.flagged.message(),
                coordinate: f.flagged.coordinate,
                kind: f.flagged.kind,
            })
        })
        .collect())
}

fn is_document_file(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        ext.eq_ignore_ascii_case("graphql") || ext.eq_ignore_ascii_case("gql")
    })
}

/// The flagged uses in the GraphQL documents of a source file.
fn embedded(
    schema: &Schema,
    flagged: &[Deprecated],
    language: Language,
    path: &str,
    source: &str,
) -> Result<Vec<FlaggedUse>, GraphqlUsesError> {
    let tree = parse(language, source)?;
    check_shape(tree.root_node()).map_err(|limit| {
        GraphqlUsesError::TooLarge(match limit {
            TreeLimit::Deep(depth) => format!("the syntax tree nests {depth} levels deep"),
            TreeLimit::Wide(width) => format!("one syntax node has {width} children"),
        })
    })?;
    let mut seen: HashSet<(FieldPath, ByteRange)> = HashSet::new();
    let mut uses: Vec<(FieldPath, ByteRange)> = Vec::new();
    // The same bound the scan puts on a file's GraphQL uses: documents just
    // under the per-document limit, many times over, would otherwise all be
    // kept. Past it the file is reported as not checked, not cut short.
    let mut add = |path: FieldPath,
                   range: ByteRange,
                   uses: &mut Vec<(FieldPath, ByteRange)>|
     -> Result<(), GraphqlUsesError> {
        let found = (path, range);
        if seen.contains(&found) {
            return Ok(());
        }
        if uses.len() >= MAX_FILE_USES {
            return Err(GraphqlUsesError::TooLarge(format!(
                "the file's GraphQL documents add up to more than {MAX_FILE_USES} uses"
            )));
        }
        seen.insert(found.clone());
        uses.push(found);
        Ok(())
    };
    // Calls the detector traces, with the variable objects they pass.
    let detection = detect_file(language, path, source, &OperationIndex::default());
    for usage in detection.usages.iter().chain(&detection.name_only) {
        for f in usage.response_fields.iter().chain(&usage.arguments) {
            if is_graphql_path(&f.path) {
                add(f.path.clone(), f.span.bytes, &mut uses)?;
            }
        }
    }
    // Literals marked as GraphQL, wherever they are.
    let file = SourceFile { path, src: source };
    for node in preorder(tree.root_node()) {
        if !matches!(node.kind(), "string" | "template_string") {
            continue;
        }
        let tagged = graphql_call_argument(&file, node);
        if !tagged && !file.text(node).contains("#graphql") {
            continue;
        }
        let Some(doc) = document_text(&file, node) else {
            continue;
        };
        if !tagged && !doc.text.trim_start().starts_with("#graphql") {
            continue;
        }
        let found = document_uses(&doc.text).map_err(|error| GraphqlUsesError::Document {
            line: u32::try_from(node.start_position().row)
                .unwrap_or(u32::MAX)
                .saturating_add(1),
            error,
        })?;
        for u in found.uses {
            let range = ByteRange {
                start: doc.offset + u.range.start,
                end: doc.offset + u.range.end,
            };
            add(u.path, range, &mut uses)?;
        }
    }
    Ok(flag_paths(
        schema,
        flagged,
        uses.iter().map(|(p, r)| (p, *r)),
    ))
}

/// The first argument in an argument list, comments aside.
fn first_argument(arguments: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment")
}

/// True for a literal tagged `gql` / `graphql`, or the first argument of a
/// call to `gql`, `graphql` or `x.graphql` / `x.gql`.
fn graphql_call_argument(file: &SourceFile<'_>, node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let call = match parent.kind() {
        // gql`...` (JavaScript and TypeScript)
        "call_expression" if parent.child_by_field_name("arguments") == Some(node) => parent,
        "arguments" | "argument_list" if first_argument(parent) == Some(node) => {
            let Some(call) = parent.parent() else {
                return false;
            };
            call
        }
        _ => return false,
    };
    if !matches!(call.kind(), "call_expression" | "call") {
        return false;
    }
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let name = match function.kind() {
        "identifier" => Some(function),
        "member_expression" => function.child_by_field_name("property"),
        "attribute" => function.child_by_field_name("attribute"),
        _ => None,
    };
    name.is_some_and(|n| matches!(file.text(n), "gql" | "graphql"))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use pretty_assertions::assert_eq;

    const PINNED: &str = r#"
      schema { query: QueryRoot mutation: Mutation }
      type QueryRoot { product(id: ID!): Product comment(id: ID!): Comment deliverySettings: Setting }
      type Mutation { productSet(input: ProductInput!): Payload }
      type Product { id: ID! bodyHtml: String @deprecated(reason: "Use `descriptionHtml` instead.") descriptionHtml: String }
      type Comment { id: ID! bodyHtml: String }
      type Setting { legacy: Boolean }
      type Payload { ok: Boolean }
      input ProductInput { title: String bodyHtml: String @deprecated(reason: "Use `descriptionHtml`.") }
    "#;

    const TARGET: &str = r#"
      schema { query: QueryRoot mutation: Mutation }
      type QueryRoot { product(id: ID!): Product comment(id: ID!): Comment }
      type Mutation { productSet(input: ProductInput!): Payload }
      type Product { id: ID! bodyHtml: String @deprecated(reason: "Use `descriptionHtml` instead.") descriptionHtml: String }
      type Comment { id: ID! bodyHtml: String }
      type Payload { ok: Boolean }
      input ProductInput { title: String bodyHtml: String @deprecated(reason: "Use `descriptionHtml`.") }
    "#;

    fn flagged() -> (Schema, Vec<Deprecated>) {
        let pinned = Schema::parse(PINNED).unwrap();
        let target = Schema::parse(TARGET).unwrap();
        let mut flagged = gitgo_graphql::deprecations(&target);
        flagged.extend(gitgo_graphql::removed(&pinned, &target));
        (pinned, flagged)
    }

    fn all_lines(source: &str) -> BTreeSet<u32> {
        (1..=u32::try_from(source.lines().count()).unwrap()).collect()
    }

    fn found(path: &str, source: &str, added: &BTreeSet<u32>) -> Vec<String> {
        let (schema, flagged) = flagged();
        graphql_deprecated_uses(&schema, &flagged, path, source, added)
            .unwrap()
            .iter()
            .map(|u| format!("{}:{} {}", u.line, u.column, u.coordinate))
            .collect()
    }

    const ROUTE: &str = r#"import { shopifyApp } from '@shopify/shopify-app-remix/server';
import { gql } from 'graphql-tag';

const shopify = shopifyApp({ apiKey: 'key' });
const FIELDS = gql`
  fragment Fields on Product { bodyHtml }
`;
const COMMENTS = `#graphql
  query { comment(id: "1") { bodyHtml } }`;

export async function action({ request }) {
  const { admin } = await shopify.authenticate.admin(request);
  await admin.graphql(`query {
    product(id: "1") {
      html: bodyHtml
      bodyHtml: descriptionHtml
    }
    deliverySettings { legacy }
  }`);
  await admin.graphql(
    `#graphql
    mutation Set($input: ProductInput!) { productSet(input: $input) { ok } }`,
    { variables: { input: { title: 't', bodyHtml: '<p>' } } },
  );
  const sql = db.query(`SELECT bodyHtml FROM t`);
}
"#;

    #[test]
    fn typescript_documents_and_variables() {
        assert_eq!(
            found("app/routes/app.tsx", ROUTE, &all_lines(ROUTE)),
            [
                // The fragment's type condition decides; Comment.bodyHtml
                // is not deprecated.
                "6:32 Product.bodyHtml",
                // The alias is not the field.
                "15:13 Product.bodyHtml",
                "18:5 QueryRoot.deliverySettings",
                // A field of a removed type.
                "18:24 Setting",
                // A variable object the call passes.
                "23:41 ProductInput.bodyHtml",
            ]
        );
        // Only uses that start on an added line.
        assert_eq!(
            found("app/routes/app.tsx", ROUTE, &BTreeSet::from([15, 23])),
            ["15:13 Product.bodyHtml", "23:41 ProductInput.bodyHtml"]
        );
    }

    const PY_SCOPES: &str = r#"import shopify

QUERY = '{ product(id: "1") { bodyHtml } }'


def param(QUERY):
    return shopify.GraphQL().execute(QUERY)


def nested(flag):
    if flag:
        QUERY = build()
    return shopify.GraphQL().execute(QUERY)


def module():
    return shopify.GraphQL().execute(QUERY)


def escaped():
    return shopify.GraphQL().execute("{ product(id: \"2\") { bodyHtml } }")
"#;

    #[test]
    fn python_scopes_and_escapes() {
        // A parameter or a binding anywhere in the function hides the module
        // constant; `\"` in a string is a quote.
        assert_eq!(
            found("shop/scopes.py", PY_SCOPES, &all_lines(PY_SCOPES)),
            ["3:31 Product.bodyHtml", "21:62 Product.bodyHtml"]
        );
    }

    /// Three documents of 35,000 uses each: 105,000 in one file, past
    /// [`MAX_FILE_USES`]. The file is reported as not checked; two of them,
    /// 70,000 uses, are still checked.
    #[test]
    fn documents_past_the_file_limit_are_not_checked() {
        let documents = |count: usize| -> String {
            let mut source = String::new();
            for i in 0..count {
                let _ = writeln!(
                    source,
                    "const Q{i} = gql`query {{ {} }}`;",
                    "a ".repeat(35_000)
                );
            }
            source
        };
        let (schema, flagged) = flagged();
        let over = documents(3);
        let err = graphql_deprecated_uses(&schema, &flagged, "a.ts", &over, &all_lines(&over))
            .unwrap_err();
        assert!(matches!(err, GraphqlUsesError::TooLarge(_)), "{err}");
        let under = documents(2);
        assert_eq!(
            graphql_deprecated_uses(&schema, &flagged, "a.ts", &under, &all_lines(&under)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn graphql_files_python_and_errors() {
        let doc = "fragment A on Product {\n  id\n  bodyHtml\n}\n";
        assert_eq!(
            found("app/graphql/product.graphql", doc, &all_lines(doc)),
            ["3:3 Product.bodyHtml"]
        );
        assert_eq!(
            found("schema.graphql", PINNED, &all_lines(PINNED)),
            Vec::<String>::new()
        );

        let py = "import shopify\n\nQUERY = \"\"\"#graphql\nquery { product(id: \"1\") { bodyHtml } }\n\"\"\"\n\n\ndef run():\n    return shopify.GraphQL().execute('{ product(id: \"1\") { bodyHtml } }')\n";
        assert_eq!(
            found("shop/run.py", py, &all_lines(py)),
            ["4:28 Product.bodyHtml", "9:60 Product.bodyHtml"]
        );

        let (schema, flagged) = flagged();
        let bad = "const Q = gql`query { product(id: \"1\") { `;\n";
        let err =
            graphql_deprecated_uses(&schema, &flagged, "a.ts", bad, &all_lines(bad)).unwrap_err();
        assert!(
            matches!(err, GraphqlUsesError::Document { line: 1, .. }),
            "{err}"
        );
        let bad = "query {";
        assert!(
            graphql_deprecated_uses(&schema, &flagged, "a.gql", bad, &BTreeSet::from([1])).is_err()
        );
        // Other files, and nothing flagged or added: nothing to report.
        assert_eq!(
            found("README.md", ROUTE, &all_lines(ROUTE)),
            Vec::<String>::new()
        );
        assert_eq!(
            graphql_deprecated_uses(&schema, &[], "a.ts", ROUTE, &all_lines(ROUTE)).unwrap(),
            []
        );
    }
}
