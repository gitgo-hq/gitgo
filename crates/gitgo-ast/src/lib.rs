//! `gitgo-ast`: finds the places where a codebase calls a vendor API.
//!
//! * [`scan_repo`] walks a repository (respecting `.gitignore`), lists every
//!   file it skips with the reason ([`ScanReport::skipped`]), parses the
//!   files that mention a supported vendor or import a module exporting an
//!   SDK client, in parallel with tree-sitter, and reports progress through
//!   an [`gitgo_core::EventSink`]. Its report does not depend on the number
//!   of threads.
//! * [`detect`] runs the same detection on one in-memory file. It recognises
//!   Stripe client construction, version pins, SDK calls with their request
//!   fields, response fields read from the result, webhook verification and
//!   event-name dispatch in TypeScript, TSX, JavaScript and Python, plus
//!   Shopify REST, GraphQL and Python resource calls.
//! * [`OperationIndex`] maps an SDK call such as `paymentIntents.retrieve`
//!   to the `OpenAPI` operation it sends (`GET /v1/payment_intents/{intent}`),
//!   from a spec's `x-stripeOperations` when present and Stripe's naming
//!   convention otherwise. With a spec indexed, a call resolves only to an
//!   operation the spec defines.
//! * [`match_impacts`] pairs a [`gitgo_core::SpecDiff`] with the usages and
//!   returns the [`gitgo_core::Impact`]s: which change hits which line.
//!   [`gitgo_core::MatchConfidence::Heuristic`] is the unsure bucket: field
//!   names matched without a resolved operation, and calls whose receiver is
//!   known by name only ([`Detection::name_only`]). Heuristic impacts are off
//!   unless [`MatchOptions::include_heuristic`] is set, and
//!   [`gitgo_core::Impact::auto_patchable`] (wrapped by [`auto_patchable`])
//!   is false for them: they are never patched automatically.
//! * [`Codemod`] is a stored tree-sitter rewrite rule. It edits only inside
//!   the spans of auto-patchable impacts it covers; [`apply_edits`] applies
//!   non-overlapping byte edits.
//! * [`parse`] and [`syntax_errors`] give other crates the same parsers.
//!
//! A call is reported in [`ScanReport::usages`] only when its receiver
//! traces back to the SDK through imports and bindings (import → client
//! constructor → variable, member, parameter or alias → call, across files
//! through exports and re-exports). Method names alone never resolve a call.
//! Unreachable code is not reported. Generated files, vendored directories
//! and (unless [`ScanOptions::include_tests`] is set) test files are not
//! read, and are listed as skipped.
//!
//! Usage conventions beyond the field docs on [`gitgo_core::ApiUsage`]:
//!
//! * a webhook event-name dispatch (`event.type === 'invoice.paid'`,
//!   `case 'invoice.paid':`) is a [`gitgo_core::UsageKind::WebhookHandler`]
//!   whose `sdk_path` is the event name and whose span is the string literal.
//!   It is a resolved usage only when `event` is the result of
//!   `constructEvent` / `construct_event` or is typed `Stripe.Event`, or the
//!   indexed spec lists the event name; otherwise it is name-only (a Redux
//!   action type looks the same);
//! * webhook signature verification is a `WebhookHandler` whose `sdk_path` is
//!   the SDK chain (`webhooks.constructEvent`, `Webhook.construct_event`);
//! * a Shopify REST call's `sdk_path` is the client method (`get`, `post`),
//!   and its operation path is `/admin/api/{api_version}/<path>.json`;
//! * a member chosen at run time (`stripe[resource].retrieve(id)`) appears as
//!   `[]` in `sdk_path` and leaves the operation unresolved.

mod codemod;
mod context;
mod deprecated;
mod detect;
mod graphql;
mod index;
mod lang;
mod matcher;
mod prefilter;
mod scan;
mod source;

pub use codemod::{Codemod, CodemodError, Edit, EditError, apply_edits};
pub use deprecated::{GraphqlUse, GraphqlUsesError, graphql_deprecated_uses};
pub use detect::{Detection, detect, detect_file};
pub use index::{OperationIndex, normalize_path, same_operation};
pub use lang::{ParseError, parse, syntax_errors};
pub use matcher::{ImpactMatcher, MatchOptions, auto_patchable, match_impacts, match_impacts_with};
pub use prefilter::{
    EXCLUDED_DIRS, SOURCE_DOT_DIRS, Vendors, is_test_path, is_vendored_path, looks_generated,
    looks_minified, prefilter,
};
pub use scan::{
    DEFAULT_MAX_FILE_BYTES, FileError, SCAN_CANCELLED, ScanCancel, ScanOptions, ScanReport,
    SkipReason, SkippedFile, scan_repo,
};

/// The tree-sitter version this crate parses with, for callers of [`parse`].
pub use tree_sitter;
