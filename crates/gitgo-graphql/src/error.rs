/// Failures while reading a GraphQL schema or document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphqlError {
    /// The text is not valid GraphQL. Line and column are one-based.
    #[error("GraphQL syntax error at {line}:{column}: {message}")]
    Syntax {
        line: usize,
        column: usize,
        message: String,
    },
    /// The input looked like JSON but did not parse.
    #[error("introspection result is not valid JSON: {0}")]
    Json(String),
    /// JSON without a `__schema` object (at the top level or under `data`).
    #[error(
        "JSON input has no `__schema`; expected an introspection result such as `{{\"data\": {{\"__schema\": ...}}}}`"
    )]
    NotIntrospection,
    /// A GraphQL answer with `errors` and no schema: introspection refused
    /// (switched off, unauthorized, or a query the server cannot validate).
    /// Holds the server's messages.
    #[error("the GraphQL server answered with errors: {0}")]
    Server(String),
    /// The schema or document parsed but is not usable.
    #[error("invalid GraphQL {what}: {reason}")]
    Invalid { what: &'static str, reason: String },
}

impl GraphqlError {
    pub(crate) fn schema(reason: impl Into<String>) -> Self {
        Self::Invalid {
            what: "schema",
            reason: reason.into(),
        }
    }

    pub(crate) fn document(reason: impl Into<String>) -> Self {
        Self::Invalid {
            what: "document",
            reason: reason.into(),
        }
    }
}
