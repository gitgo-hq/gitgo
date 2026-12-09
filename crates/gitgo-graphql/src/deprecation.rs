//! Deprecated and removed schema coordinates, and the places a document
//! uses them.
//!
//! Coordinates follow the GraphQL schema coordinates proposal: `Type`,
//! `Type.field`, `Type.field(arg:)`, `Input.field` and `Enum.VALUE`. Root
//! fields are coordinates of the root types (`QueryRoot.shop`).

use std::collections::HashMap;

use gitgo_core::{ByteRange, FieldPath};
use serde::{Deserialize, Serialize};

use crate::document::is_graphql_path;
use crate::error::GraphqlError;
use crate::matcher::{Target, resolve};
use crate::parser::{Definition, parse_document};
use crate::schema::{Schema, sanitize_display_text};

/// Why new code should not use a coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeprecationKind {
    /// Still served, marked `@deprecated`.
    Deprecated,
    /// Gone from the newer schema.
    Removed,
}

/// A schema coordinate new code should not use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Deprecated {
    /// `Product.bodyHtml`, `Collection.image(maxWidth:)`,
    /// `CollectionInput.publications`, `CurrencyCode.USD`, `DeliverySetting`.
    pub coordinate: String,
    pub kind: DeprecationKind,
    /// The schema's deprecation reason; `None` for removals.
    pub reason: Option<String>,
}

impl Deprecated {
    /// One line for a report: "`Product.bodyHtml` is deprecated: Use
    /// `descriptionHtml` instead."
    pub fn message(&self) -> String {
        match (self.kind, self.reason.as_deref()) {
            (DeprecationKind::Removed, _) => format!("`{}` was removed", self.coordinate),
            (DeprecationKind::Deprecated, Some(reason)) => {
                let clean = sanitize_display_text(reason);
                if clean.is_empty() {
                    format!("`{}` is deprecated", self.coordinate)
                } else {
                    format!("`{}` is deprecated: {clean}", self.coordinate)
                }
            }
            (DeprecationKind::Deprecated, _) => format!("`{}` is deprecated", self.coordinate),
        }
    }
}

/// Every deprecated field, argument, input field and enum value in `schema`,
/// sorted by coordinate.
pub fn deprecations(schema: &Schema) -> Vec<Deprecated> {
    let mut out = Vec::new();
    let mut push = |coordinate: String, reason: &str| {
        out.push(Deprecated {
            coordinate,
            kind: DeprecationKind::Deprecated,
            reason: Some(reason.to_owned()),
        });
    };
    for (name, ty) in user_types(schema) {
        for (field, def) in &ty.fields {
            if let Some(reason) = &def.deprecated {
                push(format!("{name}.{field}"), reason.as_str());
            }
            for (arg, value) in &def.args {
                if let Some(reason) = &value.deprecated {
                    push(format!("{name}.{field}({arg}:)"), reason.as_str());
                }
            }
        }
        for (field, value) in &ty.input_fields {
            if let Some(reason) = &value.deprecated {
                push(format!("{name}.{field}"), reason.as_str());
            }
        }
        for (value, deprecated) in &ty.values {
            if let Some(reason) = deprecated {
                push(format!("{name}.{value}"), reason.as_str());
            }
        }
    }
    out.sort();
    out
}

/// Every coordinate of `pinned` that `target` no longer has: types, fields
/// (root fields included), arguments, input fields and enum values. Under a
/// removed type only the type is listed; [`flag_paths`] flags its members
/// too. Sorted by coordinate.
pub fn removed(pinned: &Schema, target: &Schema) -> Vec<Deprecated> {
    let mut out = Vec::new();
    let mut push = |coordinate: String| {
        out.push(Deprecated {
            coordinate,
            kind: DeprecationKind::Removed,
            reason: None,
        });
    };
    for (name, ty) in user_types(pinned) {
        // Root types pair by operation kind, whatever they are named.
        let counterpart = pinned
            .root_kind(name)
            .and_then(|kind| target.root(kind))
            .unwrap_or(name.as_str());
        let Some(new) = target.get(counterpart) else {
            push(name.clone());
            continue;
        };
        for (field, def) in &ty.fields {
            let Some(new_field) = new.fields.get(field) else {
                push(format!("{name}.{field}"));
                continue;
            };
            for arg in def.args.keys() {
                if !new_field.args.contains_key(arg) {
                    push(format!("{name}.{field}({arg}:)"));
                }
            }
        }
        for field in ty.input_fields.keys() {
            if !new.input_fields.contains_key(field) {
                push(format!("{name}.{field}"));
            }
        }
        for value in ty.values.keys() {
            if !new.values.contains_key(value) {
                push(format!("{name}.{value}"));
            }
        }
    }
    out.sort();
    out
}

fn user_types(schema: &Schema) -> impl Iterator<Item = (&String, &crate::schema::NamedType)> {
    schema
        .types()
        .iter()
        .filter(|(name, _)| !name.starts_with("__"))
}

/// A use of a flagged coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlaggedUse {
    /// Bytes of the name in the text the uses came from.
    pub range: ByteRange,
    /// The flagged coordinate: the use's own, or its type's when the type
    /// was removed.
    pub flagged: Deprecated,
}

/// The uses among `uses` (GraphQL paths, see [`crate::document`], with their
/// byte ranges) that name a coordinate in `flagged`. Paths are resolved
/// against `schema`, the version the code was written for: removed
/// coordinates only exist there. Sorted by position, one per range and
/// coordinate.
pub fn flag_paths<'p>(
    schema: &Schema,
    flagged: &[Deprecated],
    uses: impl IntoIterator<Item = (&'p FieldPath, ByteRange)>,
) -> Vec<FlaggedUse> {
    let by_coordinate: HashMap<&str, &Deprecated> =
        flagged.iter().map(|d| (d.coordinate.as_str(), d)).collect();
    if by_coordinate.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (path, range) in uses {
        if !is_graphql_path(path) {
            continue;
        }
        let Some(target) = resolve(schema, path.segments()) else {
            continue;
        };
        let (coordinate, owner) = match target {
            Target::Field { parent, name, .. } => (format!("{parent}.{name}"), parent),
            Target::Argument {
                parent,
                field,
                name,
            } => (format!("{parent}.{field}({name}:)"), parent),
            Target::InputField { owner, name, .. } => (format!("{owner}.{name}"), owner),
            Target::EnumLiteral { ty, value } => (format!("{ty}.{value}"), ty),
            Target::TypeCondition { ty, .. } => (ty.to_owned(), ty),
            Target::Object { .. } => continue,
        };
        let hit = by_coordinate
            .get(coordinate.as_str())
            .or_else(|| by_coordinate.get(owner));
        if let Some(hit) = hit {
            out.push(FlaggedUse {
                range,
                flagged: (*hit).clone(),
            });
        }
    }
    out.sort_by(|a, b| (a.range, &a.flagged.coordinate).cmp(&(b.range, &b.flagged.coordinate)));
    out.dedup_by(|a, b| a.range == b.range && a.flagged.coordinate == b.flagged.coordinate);
    out
}

/// [`flag_paths`] over an executable document (a `.graphql` file's text).
/// Ranges are byte offsets in `text`. A file of type-system definitions
/// only (a schema, or `extend type ...`) has no uses; a document that does
/// not parse, or mixes the two, is an error.
pub fn flag_document(
    schema: &Schema,
    flagged: &[Deprecated],
    text: &str,
) -> Result<Vec<FlaggedUse>, GraphqlError> {
    let definitions = parse_document(text)?;
    if definitions.iter().all(|d| {
        matches!(
            d,
            Definition::Type(_) | Definition::Schema(_) | Definition::DirectiveDef
        )
    }) {
        return Ok(Vec::new());
    }
    let uses = crate::document::document_uses_from_definitions(&definitions, text.len())?;
    Ok(flag_paths(
        schema,
        flagged,
        uses.uses.iter().map(|u| (&u.path, u.range)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    const PINNED: &str = r#"
      schema { query: QueryRoot mutation: Mutation }
      type QueryRoot {
        product(id: ID!): Product
        comment(id: ID!): Comment
        deliverySettings: DeliverySetting
        node(id: ID!): Node
      }
      type Mutation {
        collectionAddProducts(id: ID!, productIds: [ID!]!): Payload @deprecated(reason: "Use `collectionUpdate` instead.")
        productSet(input: ProductInput!, synchronous: Boolean): Payload
      }
      interface Node { id: ID! }
      type Product implements Node {
        id: ID!
        bodyHtml: String @deprecated(reason: "Use `descriptionHtml` instead.")
        descriptionHtml: String
        image(maxWidth: Int @deprecated(reason: "Use `transform` instead."), transform: String): String
        status: ProductStatus
      }
      type Comment implements Node { id: ID! bodyHtml: String }
      type DeliverySetting { legacyModeProfiles: Boolean }
      type Payload { ok: Boolean }
      enum ProductStatus { ACTIVE DRAFT ARCHIVED @deprecated(reason: "Use DRAFT.") }
      input ProductInput { title: String bodyHtml: String @deprecated legacy: Boolean status: ProductStatus }
    "#;

    const TARGET: &str = r#"
      schema { query: QueryRoot mutation: Mutation }
      type QueryRoot { product(id: ID!): Product comment(id: ID!): Comment node(id: ID!): Node }
      type Mutation {
        collectionAddProducts(id: ID!, productIds: [ID!]!): Payload @deprecated(reason: "Use `collectionUpdate` instead.")
        productSet(input: ProductInput!): Payload
      }
      interface Node { id: ID! }
      type Product implements Node {
        id: ID!
        bodyHtml: String @deprecated(reason: "Use `descriptionHtml` instead.")
        descriptionHtml: String
        image(maxWidth: Int @deprecated(reason: "Use `transform` instead."), transform: String): String
        status: ProductStatus
      }
      type Comment implements Node { id: ID! bodyHtml: String }
      type Payload { ok: Boolean }
      enum ProductStatus { ACTIVE DRAFT }
      input ProductInput { title: String bodyHtml: String @deprecated status: ProductStatus }
    "#;

    fn messages(list: &[Deprecated]) -> Vec<String> {
        list.iter().map(Deprecated::message).collect()
    }

    #[test]
    fn lists_deprecations_and_removals() {
        let pinned = Schema::parse(PINNED).unwrap();
        let target = Schema::parse(TARGET).unwrap();
        assert_eq!(
            messages(&deprecations(&pinned)),
            [
                "`Mutation.collectionAddProducts` is deprecated: Use `collectionUpdate` instead.",
                "`Product.bodyHtml` is deprecated: Use `descriptionHtml` instead.",
                "`Product.image(maxWidth:)` is deprecated: Use `transform` instead.",
                "`ProductInput.bodyHtml` is deprecated: No longer supported",
                "`ProductStatus.ARCHIVED` is deprecated: Use DRAFT.",
            ]
        );
        assert_eq!(
            messages(&removed(&pinned, &target)),
            [
                "`DeliverySetting` was removed",
                "`Mutation.productSet(synchronous:)` was removed",
                "`ProductInput.legacy` was removed",
                "`ProductStatus.ARCHIVED` was removed",
                "`QueryRoot.deliverySettings` was removed",
            ]
        );
        assert_eq!(removed(&target, &target), []);
        // Root types pair by operation kind, not by name.
        let renamed = Schema::parse("type Query { a: Int } type Mutation { m: Int }").unwrap();
        let roots = Schema::parse(
            "schema { query: QueryRoot mutation: MutationRoot } \
             type QueryRoot { a: Int } type MutationRoot { m: Int }",
        )
        .unwrap();
        assert_eq!(removed(&renamed, &roots), []);
        assert_eq!(removed(&roots, &renamed), []);
    }

    const DOCUMENT: &str = r#"
query Product($id: ID!) {
  product(id: $id) {
    html: bodyHtml
    bodyHtml: descriptionHtml
    image(maxWidth: 100)
    ...Fields
  }
  comment(id: $id) { bodyHtml }
  node(id: $id) { ... on Product { bodyHtml } }
  deliverySettings { legacyModeProfiles }
}
fragment Fields on Product { bodyHtml status }
mutation Set {
  productSet(input: { title: "t", bodyHtml: "b", legacy: true, status: ARCHIVED }, synchronous: true) { ok }
  collectionAddProducts(id: "1", productIds: []) { ok }
}
"#;

    #[test]
    fn flags_what_a_document_uses_by_its_real_coordinate() {
        let pinned = Schema::parse(PINNED).unwrap();
        let target = Schema::parse(TARGET).unwrap();
        let mut flagged = deprecations(&target);
        flagged.extend(removed(&pinned, &target));
        let got: Vec<String> = flag_document(&pinned, &flagged, DOCUMENT)
            .unwrap()
            .iter()
            .map(|f| {
                format!(
                    "{} -> {}",
                    &DOCUMENT[f.range.start..f.range.end],
                    f.flagged.coordinate
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                // The alias is not the field; the field after it is.
                "bodyHtml -> Product.bodyHtml",
                "maxWidth -> Product.image(maxWidth:)",
                // Comment.bodyHtml is not deprecated: the type condition
                // decides.
                "bodyHtml -> Product.bodyHtml",
                "deliverySettings -> QueryRoot.deliverySettings",
                // A field of a removed type.
                "legacyModeProfiles -> DeliverySetting",
                // The fragment, through its spread in `product`.
                "bodyHtml -> Product.bodyHtml",
                "bodyHtml -> ProductInput.bodyHtml",
                "legacy -> ProductInput.legacy",
                "ARCHIVED -> ProductStatus.ARCHIVED",
                "synchronous -> Mutation.productSet(synchronous:)",
                "collectionAddProducts -> Mutation.collectionAddProducts",
            ]
        );
    }

    #[test]
    fn schema_files_have_no_uses_and_bad_documents_are_errors() {
        let pinned = Schema::parse(PINNED).unwrap();
        let flagged = deprecations(&pinned);
        assert_eq!(flag_document(&pinned, &flagged, PINNED).unwrap(), []);
        let extension = "extend type QueryRoot { me: String }\nscalar Url";
        assert_eq!(flag_document(&pinned, &flagged, extension).unwrap(), []);
        assert!(
            flag_document(
                &pinned,
                &flagged,
                "type A { a: Int } query { product(id: 1) { id } }"
            )
            .is_err()
        );
        assert!(flag_document(&pinned, &flagged, "query { product(id: 1) { ").is_err());
        assert_eq!(flag_document(&pinned, &[], DOCUMENT).unwrap(), []);
    }

    #[test]
    fn deprecation_message_strips_control_and_bidi_chars() {
        let dep = Deprecated {
            coordinate: "Query.old".into(),
            kind: DeprecationKind::Deprecated,
            reason: Some("Use new\r\n\x1b[31m\u{202E}now".into()),
        };
        let msg = dep.message();
        assert!(
            !msg.contains('\n') && !msg.contains('\r') && !msg.contains('\x1b'),
            "{msg:?}"
        );
        assert!(!msg.contains('\u{202E}'), "{msg:?}");
        assert!(msg.contains("Use new"), "{msg:?}");
    }
}
