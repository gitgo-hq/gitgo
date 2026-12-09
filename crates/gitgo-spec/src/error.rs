/// Failures while loading or comparing API descriptions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error("document is not valid {format}: {reason}")]
    Parse {
        format: &'static str,
        reason: String,
    },
    #[error("document has no `openapi` field; only OpenAPI 3.0 and 3.1 are supported")]
    NotOpenApi,
    #[error("unsupported API description version `{0}`; expected OpenAPI 3.0.x or 3.1.x")]
    UnsupportedVersion(String),
    #[error("reference `{0}` does not resolve inside the document")]
    UnresolvedRef(String),
    #[error("external reference `{0}` is not supported; bundle the document into one file first")]
    ExternalRef(String),
    #[error("reference `{0}` only points at other references")]
    RefCycle(String),
    #[error("invalid document at `{pointer}`: {reason}")]
    Invalid { pointer: String, reason: String },
}
