//! `gitgo-graphql`: the GraphQL breaking-change engine.
//!
//! * [`Schema`] loads schema definition language or an introspection result
//!   (`{"data": {"__schema": ...}}`) into one model.
//! * [`diff_schemas`] compares two schemas and lowers every change into the
//!   [`gitgo_core::SpecDiff`] IR, with a direction-aware severity:
//!   - **Inbound** (what the code reads: output fields) breaks when a field
//!     or type is removed, a field's type changes, or a field may now be
//!     null. New enum values and union or interface members are risky.
//!   - **Outbound** (what the code sends: arguments and input object fields)
//!     breaks when an argument or input field is removed, a new one is
//!     required, a value becomes required or stops accepting null (even
//!     with a default, an explicit `null` is now refused), or a type
//!     changes. Loosening is safe; a changed default is risky.
//!   - Removed types and enum values, and removed root fields (queries,
//!     mutations, subscriptions), are breaking. Deprecations are risky, with
//!     the reason: they announce a removal, as in `gitgo-spec`.
//! * [`document_uses`] lists the fields, type conditions, arguments and
//!   literals an executable document uses, as paths that `gitgo-ast` attaches
//!   to the GraphQL calls it finds.
//! * [`match_impacts`] resolves those paths against the older schema and
//!   returns the [`gitgo_core::Impact`]s: which change hits which field.
//!   [`match_impacts_bounded`] keeps at most [`MAX_FILE_IMPACTS`] per file
//!   and [`MAX_SCAN_IMPACTS`] in all, and says when it stopped short.
//! * [`INTROSPECTION_QUERY`] reads a server's schema; servers older than
//!   deprecated arguments answer [`LEGACY_INTROSPECTION_QUERY`] instead.
//! * [`deprecations`] and [`removed`] list the schema coordinates new code
//!   should not use; [`flag_paths`] and [`flag_document`] find the uses of
//!   them, resolved through fragments, type conditions and aliases.
//!
//! ```
//! let old = "type Query { shop: Shop } type Shop { name: String! plan: String }";
//! let new = "type Query { shop: Shop } type Shop { name: String }";
//! let diff = gitgo_graphql::diff(old.as_bytes(), new.as_bytes(), &Default::default()).unwrap();
//! assert!(diff.has_breaking());
//! assert_eq!(diff.changes[0].rule_id(), "response-became-nullable");
//! assert_eq!(diff.changes[1].message, "field `Shop.plan` was removed");
//! ```

mod deprecation;
mod differ;
mod document;
mod error;
mod lexer;
mod matcher;
mod parser;
mod schema;

pub use deprecation::{
    Deprecated, DeprecationKind, FlaggedUse, deprecations, flag_document, flag_paths, removed,
};
pub use differ::{DEFAULT_ENDPOINT, DiffOptions, SHOPIFY_ADMIN_ENDPOINT, diff_schemas};
pub use document::{
    ARGUMENTS, DocumentUse, DocumentUses, ENUM_PREFIX, FRAGMENT, MAX_USES, OBJECT, OPEN_OBJECT,
    UseRole, VARIABLE_PREFIX, document_uses, is_graphql_path, variable_root,
};
pub use error::GraphqlError;
pub use gitgo_core;
pub use matcher::{
    MAX_FILE_IMPACTS, MAX_SCAN_IMPACTS, MatchedImpacts, match_impacts, match_impacts_bounded,
};
pub use schema::{Field, InputValue, NamedType, Schema, TypeKind, TypeRef};

/// Load two schemas (SDL or introspection JSON, see [`Schema::parse`]) and
/// diff them.
pub fn diff(
    old: &[u8],
    new: &[u8],
    options: &DiffOptions,
) -> Result<gitgo_core::SpecDiff, GraphqlError> {
    let old = Schema::parse_bytes(old)?;
    let new = Schema::parse_bytes(new)?;
    Ok(diff_schemas(&old, &new, options))
}

/// True when `bytes` look like an introspection result: JSON whose first
/// 64 KiB name `__schema` and no `openapi` or `swagger` key. For telling a
/// GraphQL schema from an `OpenAPI` document without parsing either.
pub fn is_introspection(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(64 << 10)];
    let text = String::from_utf8_lossy(head);
    text.trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('{')
        && text.contains("\"__schema\"")
        && !text.contains("\"openapi\"")
        && !text.contains("\"swagger\"")
}

/// True for file names GraphQL schemas are usually kept under:
/// `.graphql`, `.graphqls`, `.gql`, `.sdl`.
pub fn is_schema_file_name(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "graphql" | "graphqls" | "gql" | "sdl"
        )
    })
}

/// The introspection query [`Schema::from_introspection`] reads: every
/// type, field, argument, input field and enum value, deprecated ones
/// included, without descriptions.
pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } } } fragment FullType on __Type { kind name fields(includeDeprecated: true) { name args(includeDeprecated: true) { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason } inputFields(includeDeprecated: true) { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name isDeprecated deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name type { ...TypeRef } defaultValue isDeprecated deprecationReason } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// The JSON body to POST to a GraphQL endpoint to run [`INTROSPECTION_QUERY`].
pub fn introspection_request() -> String {
    serde_json::json!({ "query": INTROSPECTION_QUERY }).to_string()
}

/// [`INTROSPECTION_QUERY`] for servers built before deprecated arguments and
/// input fields (GraphQL spec, October 2021): no `includeDeprecated` on
/// `args` and `inputFields`, no deprecation on `__InputValue`. Such servers
/// refuse the modern query; see [`refuses_modern_introspection`].
pub const LEGACY_INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } } } fragment FullType on __Type { kind name fields(includeDeprecated: true) { name args { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason } inputFields { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name isDeprecated deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name type { ...TypeRef } defaultValue } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// The JSON body to POST to run [`LEGACY_INTROSPECTION_QUERY`].
pub fn legacy_introspection_request() -> String {
    serde_json::json!({ "query": LEGACY_INTROSPECTION_QUERY }).to_string()
}

/// True when a server's error text says it cannot validate
/// [`INTROSPECTION_QUERY`] because it predates deprecated arguments and input
/// fields: it names `includeDeprecated` (an unknown argument of `args` or
/// `inputFields`) or `__InputValue` (no `isDeprecated` there). Such a server
/// answers [`LEGACY_INTROSPECTION_QUERY`].
pub fn refuses_modern_introspection(error_text: &str) -> bool {
    error_text.contains("includeDeprecated") || error_text.contains("__InputValue")
}

/// Shopify's public schemas.
pub mod shopify {
    /// Base of the public, unauthenticated endpoint that answers
    /// introspection for each Admin API version (the one Shopify's own
    /// `GraphiQL` explorer and `@shopify/api-codegen-preset` use). Only
    /// supported versions answer; others return HTTP 400.
    pub const ADMIN_SCHEMA_PROXY: &str = "https://shopify.dev/admin-graphql-direct-proxy/";

    /// The introspection URL for an Admin API version such as `2026-04`,
    /// or `None` when `version` is not `YYYY-MM` or `unstable`.
    pub fn admin_schema_url(version: &str) -> Option<String> {
        is_api_version(version).then(|| format!("{ADMIN_SCHEMA_PROXY}{version}"))
    }

    /// `YYYY-MM` with a quarterly month (01, 04, 07, 10), or `unstable`.
    pub fn is_api_version(version: &str) -> bool {
        if version == "unstable" {
            return true;
        }
        let bytes = version.as_bytes();
        bytes.len() == 7
            && bytes[..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && matches!(&version[5..], "01" | "04" | "07" | "10")
    }

    /// The release after `version` (`2026-10` -> `2027-01`).
    pub fn next_version(version: &str) -> Option<String> {
        if !is_api_version(version) || version == "unstable" {
            return None;
        }
        let year: u32 = version[..4].parse().ok()?;
        let month: u32 = version[5..].parse().ok()?;
        Some(if month == 10 {
            format!("{}-01", year + 1)
        } else {
            format!("{year}-{:02}", month + 3)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn versions_and_urls() {
            assert_eq!(
                admin_schema_url("2026-04").as_deref(),
                Some("https://shopify.dev/admin-graphql-direct-proxy/2026-04")
            );
            assert!(admin_schema_url("2026-05").is_none());
            assert!(admin_schema_url("../x").is_none());
            assert!(is_api_version("unstable"));
            assert_eq!(next_version("2026-10").as_deref(), Some("2027-01"));
            assert_eq!(next_version("2026-04").as_deref(), Some("2026-07"));
            assert_eq!(next_version("unstable"), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_schema_inputs() {
        assert!(is_introspection(br#" {"data":{"__schema":{}}}"#));
        assert!(!is_introspection(br#"{"openapi":"3.0.0"}"#));
        assert!(!is_introspection(
            br#"{"openapi":"3.1.0","paths":{"/graphql":{"description":"\"__schema\""}}}"#
        ));
        let bom = "\u{feff}{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Q\"},\"types\":[{\"kind\":\"OBJECT\",\"name\":\"Q\",\"fields\":[]}]}}}";
        assert!(is_introspection(bom.as_bytes()));
        assert_eq!(Schema::parse(bom).unwrap().query_type(), Some("Q"));
        assert!(!is_introspection(b"type Query { a: Int }"));
        assert!(is_schema_file_name("schema.GraphQL"));
        assert!(is_schema_file_name("a/b.graphqls"));
        assert!(!is_schema_file_name("openapi.json"));
        let body: serde_json::Value = serde_json::from_str(&introspection_request()).unwrap();
        assert!(
            body["query"]
                .as_str()
                .unwrap()
                .starts_with("query IntrospectionQuery")
        );
        let legacy: serde_json::Value =
            serde_json::from_str(&legacy_introspection_request()).unwrap();
        let legacy = legacy["query"].as_str().unwrap();
        assert!(!legacy.contains("args(") && !legacy.contains("inputFields("));
        // Both read the same way, and both are valid documents.
        assert_eq!(
            INTROSPECTION_QUERY
                .replace("args(includeDeprecated: true)", "args")
                .replace("inputFields(includeDeprecated: true)", "inputFields")
                .replace(
                    " defaultValue isDeprecated deprecationReason }",
                    " defaultValue }"
                ),
            legacy
        );
        assert!(document_uses(INTROSPECTION_QUERY).is_ok());
        assert!(document_uses(legacy).is_ok());
        assert!(refuses_modern_introspection(
            r#"Unknown argument "includeDeprecated" on field "__Field.args"."#
        ));
        assert!(refuses_modern_introspection(
            r#"Cannot query field "isDeprecated" on type "__InputValue"."#
        ));
        assert!(!refuses_modern_introspection("introspection is disabled"));
    }
}
