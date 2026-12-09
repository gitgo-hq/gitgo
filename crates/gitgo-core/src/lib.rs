//! Core domain types shared by every GitGo crate.
//!
//! The central type is [`SpecDiff`], the unified semantic diff IR: `gitgo-spec`
//! produces it from vendor API descriptions; the AST scanner, patch synthesizer,
//! replay sandbox and server event stream consume it.

pub mod attribution;
mod code;
mod diff;
pub mod encoding;
mod events;
pub mod evidence;
mod http;
pub mod languages;

pub use code::{
    ApiUsage, ByteRange, FieldUse, Impact, LangId, Language, MatchConfidence, OperationRef, Point,
    Span, UsageKind,
};
pub use diff::{
    ApiLocation, ChangeKind, ContractPart, Direction, FieldPath, FieldSegment, SemanticChange,
    Severity, SpecDiff, Summary, Surface,
};
pub use events::{Envelope, Event, EventSink, NullSink, VecSink};
pub use http::{HttpMethod, ParamLocation, UnknownMethod, UnknownParamLocation};
