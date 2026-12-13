//! Pairs spec changes with the usages they affect.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use gitgo_core::{
    ApiUsage, ByteRange, ChangeKind, ContractPart, FieldPath, FieldSegment, FieldUse, HttpMethod,
    Impact, MatchConfidence, SemanticChange, Severity, Span, SpecDiff, Surface, UsageKind,
};

use serde_json::Value;

use crate::index::{OperationIndex, normalize_path};

/// Matching switches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchOptions {
    /// Also report [`MatchConfidence::Heuristic`] impacts, the unsure
    /// bucket: calls without a resolved operation (a name-only receiver, a
    /// raw request to a computed URL). A Stripe call is then matched against
    /// the operation its SDK path names by convention; anything else by the
    /// changed field's name alone. Off by default.
    pub include_heuristic: bool,
}

/// True when an impact is certain enough to rewrite code for it without a
/// person deciding: [`MatchConfidence::Operation`] or
/// [`MatchConfidence::Exact`]. Heuristic impacts are never patched
/// automatically; they are for review only. The rule itself is
/// [`Impact::auto_patchable`], shared with the patcher and the pipeline.
pub fn auto_patchable(impact: &Impact) -> bool {
    impact.auto_patchable()
}

/// Impacts one file may produce before they are merged (enum values added
/// to one field, the same field reached through several operations). Each
/// is a copy of a change and of the usage it hits, and changes times reads
/// multiply: 5,000 values added to one enum, read at 5,000 places, made 25
/// million. The most any test file produces is 20,000 (one field read
/// 20,000 times). Past it a scan lists the file as analysed in part.
pub(crate) const MAX_FILE_IMPACTS: usize = 100_000;

/// Impacts collected up to a limit.
#[derive(Debug)]
pub(crate) struct Impacts {
    pub(crate) list: Vec<Impact>,
    limit: usize,
    /// An impact was refused: there may be more.
    pub(crate) full: bool,
}

impl Impacts {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            list: Vec::new(),
            limit,
            full: false,
        }
    }

    /// Add the impact `make` builds, unless the limit is reached; false
    /// then, and the caller stops matching.
    fn add(&mut self, make: impl FnOnce() -> Impact) -> bool {
        if self.list.len() >= self.limit {
            self.full = true;
            return false;
        }
        self.list.push(make());
        true
    }
}

/// A [`SpecDiff`] indexed for matching one usage at a time.
///
/// * Operation-level changes (operation removed or deprecated, security,
///   parameters, whole request or response bodies) at `risky` or above hit
///   every call to the operation with [`MatchConfidence::Operation`].
/// * Request-side field changes hit calls whose arguments name the field (or
///   something under it); response-side field changes hit the response
///   fields read from the call. Both are [`MatchConfidence::Exact`].
/// * A newly required request field the call does not send hits the call
///   with [`MatchConfidence::Operation`].
/// * Webhook changes hit event-name dispatch usages for that event.
#[derive(Debug)]
pub struct ImpactMatcher<'d> {
    diff: &'d SpecDiff,
    options: MatchOptions,
    by_operation: HashMap<(HttpMethod, String), Vec<usize>>,
    by_webhook: HashMap<&'d str, Vec<usize>>,
    /// Embedded/component response field changes keyed by OpenAPI schema name
    /// (`"discount"`, `"line_item"`, …), paired with the exact property chain
    /// relative to that schema. Used when a `TypedValue` names a schema with
    /// no standalone retrieve endpoint.
    by_schema: HashMap<&'d str, Vec<(usize, Vec<String>)>>,
    /// Operation changes that name a field, for heuristic matching.
    field_changes: Vec<usize>,
}

impl<'d> ImpactMatcher<'d> {
    pub fn new(diff: &'d SpecDiff, options: MatchOptions) -> Self {
        let mut by_operation: HashMap<(HttpMethod, String), Vec<usize>> = HashMap::new();
        let mut by_webhook: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut by_schema: HashMap<&str, Vec<(usize, Vec<String>)>> = HashMap::new();
        let mut seen_schema: HashSet<(&str, Vec<String>, String, Severity)> = HashSet::new();
        let mut field_changes = Vec::new();
        for (i, change) in diff.changes.iter().enumerate() {
            match &change.location.surface {
                Surface::Operation { method, path, .. } => {
                    by_operation
                        .entry((*method, normalize_path(path)))
                        .or_default()
                        .push(i);
                    if !wanted_chain(change).is_empty() {
                        field_changes.push(i);
                    }
                    if matches!(change.location.part, ContractPart::Response { .. })
                        && let Some(schema) = change.location.schema.as_deref()
                        && let Some(rel) =
                            relative_schema_chain(schema, &change.location.field_path)
                    {
                        let dedup_key = (
                            schema,
                            rel.clone(),
                            format!("{:?}", change.kind),
                            change.severity,
                        );
                        if seen_schema.insert(dedup_key) {
                            by_schema.entry(schema).or_default().push((i, rel));
                        }
                    }
                }
                Surface::Webhook { name, .. } => {
                    by_webhook.entry(name.as_str()).or_default().push(i);
                }
            }
        }
        Self {
            diff,
            options,
            by_operation,
            by_webhook,
            by_schema,
            field_changes,
        }
    }

    /// Every impact on one usage, in no particular order: at most
    /// 100,000 (`MAX_FILE_IMPACTS`); a scan lists a file that reaches that
    /// as analysed in part.
    pub fn match_usage(&self, usage: &ApiUsage) -> Vec<Impact> {
        let mut out = Impacts::new(MAX_FILE_IMPACTS);
        self.match_usage_into(usage, &mut out);
        out.list
    }

    /// Add the impacts on one usage to `out`, up to its limit.
    pub(crate) fn match_usage_into(&self, usage: &ApiUsage, out: &mut Impacts) {
        match usage.kind {
            UsageKind::Call => {
                if let Some(op) = &usage.operation {
                    let key = (op.method, normalize_path(&op.path));
                    for &i in self.by_operation.get(&key).into_iter().flatten() {
                        if !match_change(&self.diff.changes[i], usage, out) {
                            return;
                        }
                    }
                } else if self.options.include_heuristic {
                    self.match_unresolved(usage, out);
                }
            }
            UsageKind::WebhookHandler => {
                for &i in self
                    .by_webhook
                    .get(usage.sdk_path.as_str())
                    .into_iter()
                    .flatten()
                {
                    let change = &self.diff.changes[i];
                    if change.severity >= Severity::Risky
                        && !out.add(|| impact(change, usage, None, MatchConfidence::Operation))
                    {
                        return;
                    }
                }
                // The event's object read in the handler.
                self.match_object_reads(usage, out);
            }
            UsageKind::TypedValue => self.match_object_reads(usage, out),
            UsageKind::ClientInit | UsageKind::VersionPin => {}
        }
    }
}

impl ImpactMatcher<'_> {
    /// Fields read from an object whose shape is taken from an operation's
    /// response (a webhook event's object, a value typed as a Stripe
    /// object): only changes to the fields read count, not changes to the
    /// operation itself, which the code never calls.
    fn match_object_reads(&self, usage: &ApiUsage, out: &mut Impacts) {
        if usage.response_fields.is_empty() {
            return;
        }
        if let Some(op) = &usage.operation {
            let key = (op.method, normalize_path(&op.path));
            for &i in self.by_operation.get(&key).into_iter().flatten() {
                let change = &self.diff.changes[i];
                if matches!(change.location.part, ContractPart::Response { .. })
                    && !wanted_chain(change).is_empty()
                    && !match_change(change, usage, out)
                {
                    return;
                }
            }
            return;
        }
        if usage.kind != UsageKind::TypedValue || usage.vendor != "stripe" {
            return;
        }
        for schema in OperationIndex::stripe_schema_candidates(&usage.sdk_path) {
            for (i, rel_chain) in self.by_schema.get(schema.as_str()).into_iter().flatten() {
                let change = &self.diff.changes[*i];
                let wanted: Vec<&str> = rel_chain.iter().map(String::as_str).collect();
                let hits = covering(&usage.response_fields, &wanted);
                for field in outermost(&hits) {
                    if !out
                        .add(|| impact(change, usage, Some(field.clone()), MatchConfidence::Exact))
                    {
                        return;
                    }
                }
            }
        }
    }

    /// Heuristic impacts on a call without an operation.
    fn match_unresolved(&self, usage: &ApiUsage, out: &mut Impacts) {
        let guessed = (usage.vendor == "stripe")
            .then(|| OperationIndex::stripe_convention(&usage.sdk_path))
            .flatten();
        if let Some(op) = guessed {
            let key = (op.method, normalize_path(&op.path));
            let start = out.list.len();
            for &i in self.by_operation.get(&key).into_iter().flatten() {
                if !match_change(&self.diff.changes[i], usage, out) {
                    break;
                }
            }
            for impact in &mut out.list[start..] {
                impact.confidence = MatchConfidence::Heuristic;
            }
            return;
        }
        self.match_by_field(usage, out);
    }

    /// Heuristic impacts by the changed field alone, for a call whose
    /// operation is unknown.
    ///
    /// Each (change, field read or sent) pair gets a [`Fit`]. Per field and
    /// rule only the best fit counts, and every change that reaches it is
    /// reported: when several operations fit equally well the call is
    /// ambiguous, and all of them are listed rather than the first one the
    /// spec happens to declare. A call that names its HTTP method (a raw
    /// request to a computed URL) only matches operations with that method.
    fn match_by_field(&self, usage: &ApiUsage, out: &mut Impacts) {
        let mut candidates: Vec<(Fit, &SemanticChange, &FieldUse)> = Vec::new();
        // Pairs of changes and fields, more than impacts: one per field and
        // rule is kept. Bounded like the impacts themselves.
        let room = out.limit.saturating_sub(out.list.len());
        for &i in &self.field_changes {
            if candidates.len() > room {
                out.full = true;
                break;
            }
            let change = &self.diff.changes[i];
            if let (Some(method), Surface::Operation { method: m, .. }) =
                (usage.method, &change.location.surface)
                && method != *m
            {
                continue;
            }
            field_fits(change, usage, |fit, field| {
                candidates.push((fit, change, field));
            });
        }
        let mut best: HashMap<(String, ByteRange), Fit> = HashMap::new();
        for (fit, change, field) in &candidates {
            let top = best
                .entry((change.rule_id(), field.span.bytes))
                .or_insert(*fit);
            *top = (*top).max(*fit);
        }
        let mut chosen: Vec<_> = candidates
            .into_iter()
            .filter(|(fit, change, field)| best[&(change.rule_id(), field.span.bytes)] == *fit)
            .map(|(_, change, field)| {
                let place = (field.span.bytes, change.rule_id(), operation_of(change));
                (place, change, field)
            })
            .collect();
        // Sorted by place, rule and operation, never by the spec's order; one
        // impact per (field, rule, operation).
        chosen.sort_by(|a, b| a.0.cmp(&b.0));
        chosen.dedup_by(|a, b| a.0 == b.0);
        for (_, change, field) in chosen {
            if !out.add(|| {
                impact(
                    change,
                    usage,
                    Some(field.clone()),
                    MatchConfidence::Heuristic,
                )
            }) {
                return;
            }
        }
    }
}

/// How well a field the code names fits a changed field, for heuristic
/// matching. Ordered from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// The changed field's name appears somewhere in the code's access
    /// chain (`res.data[0].charges` against a change to `charges`).
    Name,
    /// The code's access chain starts with the changed field's whole path:
    /// it reads or sends that field, or something under it (`res.charges`
    /// against `charges`, `res.data[0].charges` against `data[].charges`).
    Path,
}

/// The method and path of the operation a change is on.
fn operation_of(change: &SemanticChange) -> Option<(HttpMethod, &str)> {
    match &change.location.surface {
        Surface::Operation { method, path, .. } => Some((*method, path.as_str())),
        Surface::Webhook { .. } => None,
    }
}

/// Impacts of `diff` on `usages`, without heuristic matches, sorted by
/// position and deduplicated.
pub fn match_impacts(diff: &SpecDiff, usages: &[ApiUsage]) -> Vec<Impact> {
    match_impacts_with(diff, usages, MatchOptions::default())
}

/// [`match_impacts`] with explicit options.
///
/// Matching stops after 100,000 impacts (`MAX_FILE_IMPACTS`) per usage.
pub fn match_impacts_with(
    diff: &SpecDiff,
    usages: &[ApiUsage],
    options: MatchOptions,
) -> Vec<Impact> {
    let matcher = ImpactMatcher::new(diff, options);
    let mut impacts: Vec<Impact> = usages.iter().flat_map(|u| matcher.match_usage(u)).collect();
    sort_impacts(&mut impacts);
    impacts
}

/// Sort by file and position, then rule, and drop exact repeats.
pub(crate) fn sort_impacts(impacts: &mut Vec<Impact>) {
    impacts.sort_by(|a, b| {
        let (fa, fb) = (a.focus(), b.focus());
        (&fa.file, fa.bytes, a.usage.span.bytes)
            .cmp(&(&fb.file, fb.bytes, b.usage.span.bytes))
            .then_with(|| a.change.rule_id().cmp(&b.change.rule_id()))
            .then_with(|| a.change.message.cmp(&b.change.message))
            .then_with(|| b.confidence.cmp(&a.confidence))
    });
    impacts.dedup();
    merge_null_or_absent(impacts);
    one_per_field(impacts);
}

/// One finding per changed field per place in the code. The same read can
/// match one schema field through several operations: a call matched by
/// field name fits every operation that returns the object, and a variable
/// typed `Stripe.Subscription` that holds a `subscriptions.retrieve` result
/// is both a call and a typed value. Keep the best-matched one.
///
/// Values added to (or removed from) one enum are one finding too:
/// `PaymentMethod.type` gained 16 values in 2025-03-31.basil, and a read of
/// it is one thing to check. The kept change's `value` is then the array
/// of every value, sorted.
fn one_per_field(impacts: &mut Vec<Impact>) {
    if impacts.len() <= 1 {
        return;
    }
    let same_kind = |a: &ChangeKind, b: &ChangeKind| match (a, b) {
        (ChangeKind::EnumValueAdded { .. }, ChangeKind::EnumValueAdded { .. })
        | (ChangeKind::EnumValueRemoved { .. }, ChangeKind::EnumValueRemoved { .. }) => true,
        _ => a == b,
    };
    let same_field = |a: &Impact, b: &Impact| {
        let (la, lb) = (&a.change.location, &b.change.location);
        a.focus() == b.focus()
            && same_kind(&a.change.kind, &b.change.kind)
            && a.change.severity == b.change.severity
            && std::mem::discriminant(&la.part) == std::mem::discriminant(&lb.part)
            && match (&la.schema, &lb.schema) {
                (Some(x), Some(y)) => {
                    x == y && la.field_path.segments().last() == lb.field_path.segments().last()
                }
                _ => la == lb,
            }
    };
    // Called beats typed, a resolved operation beats a field-name guess.
    let rank = |i: &Impact| (i.confidence, i.usage.kind == UsageKind::Call);
    let mut kept: Vec<Impact> = Vec::with_capacity(impacts.len());
    // Enum values folded into a kept impact, by its position in `kept`.
    let mut merged: HashMap<usize, EnumValues> = HashMap::new();
    // The kept impacts at the current focus (impacts arrive sorted by it),
    // by what `same_field` compares: comparing each impact with every
    // other at its place cost the square of their number.
    let mut here: HashMap<FieldKey, Vec<usize>> = HashMap::new();
    for impact in impacts.drain(..) {
        if kept.last().is_some_and(|k| k.focus() != impact.focus()) {
            here.clear();
        }
        let key = field_key(&impact);
        let found = here.get(&key).and_then(|at| {
            at.iter()
                .copied()
                .find(|&at| same_field(&kept[at], &impact))
        });
        if let Some(at) = found {
            let k = &mut kept[at];
            if let Some(values) = merged.get_mut(&at) {
                values.add(&impact.change);
            } else if k.change.kind != impact.change.kind {
                if let Some(mut values) = EnumValues::of(&k.change) {
                    values.add(&impact.change);
                    merged.insert(at, values);
                }
            } else if rank(&impact) > rank(k) {
                *k = impact;
            }
        } else {
            here.entry(key).or_default().push(kept.len());
            kept.push(impact);
        }
    }
    for (at, values) in merged {
        values.write(&mut kept[at].change);
    }
    *impacts = kept;
}

/// Parts of what `one_per_field` compares, hashed: impacts with different
/// keys are never the same field. Enum value changes of one direction share
/// a key whatever their value; any other change is keyed by its whole kind.
type FieldKey = (
    std::mem::Discriminant<ChangeKind>,
    String,
    Severity,
    std::mem::Discriminant<ContractPart>,
    Option<String>,
    Option<FieldSegment>,
);

fn field_key(impact: &Impact) -> FieldKey {
    let change = &impact.change;
    let kind = match change.kind {
        ChangeKind::EnumValueAdded { .. } | ChangeKind::EnumValueRemoved { .. } => String::new(),
        _ => format!("{:?}", change.kind),
    };
    (
        std::mem::discriminant(&change.kind),
        kind,
        change.severity,
        std::mem::discriminant(&change.location.part),
        change.location.schema.clone(),
        change.location.field_path.segments().last().cloned(),
    )
}

/// The values of one enum change and the others folded into it (same field,
/// same direction of change). Each value is kept once and the message is
/// written once at the end: re-listing every value at each fold cost the
/// square of their number.
struct EnumValues {
    /// `added to` or `removed from`.
    verb: &'static str,
    /// What follows the verb in the first change's message: the field and
    /// where it is.
    at: String,
    values: Vec<Value>,
    /// The JSON text of each of `values`.
    seen: HashSet<String>,
    /// More than the first change's own values.
    grew: bool,
}

impl EnumValues {
    /// `None` when `kept` is not an enum value change whose message names
    /// its field (`enum value "a" was added to $.type in response 200`, or
    /// once merged `enum values "a", "b" were added to ...`).
    fn of(kept: &SemanticChange) -> Option<Self> {
        let (verb, value) = match &kept.kind {
            ChangeKind::EnumValueAdded { value } => ("added to", value),
            ChangeKind::EnumValueRemoved { value } => ("removed from", value),
            _ => return None,
        };
        let at = [" was ", " were "].iter().find_map(|was| {
            kept.message
                .split_once(&format!("{was}{verb} "))
                .map(|(_, at)| at.to_owned())
        })?;
        let values = match value {
            Value::Array(values) => values.clone(),
            single => vec![single.clone()],
        };
        let seen = values.iter().map(Value::to_string).collect();
        Some(Self {
            verb,
            at,
            values,
            seen,
            grew: false,
        })
    }

    fn add(&mut self, other: &SemanticChange) {
        let (ChangeKind::EnumValueAdded { value } | ChangeKind::EnumValueRemoved { value }) =
            &other.kind
        else {
            return;
        };
        if self.seen.insert(value.to_string()) {
            self.values.push(value.clone());
            self.grew = true;
        }
    }

    /// Make `kept` the change of every value: `value` the array of them,
    /// and the message listing them all.
    fn write(self, kept: &mut SemanticChange) {
        let (ChangeKind::EnumValueAdded { value } | ChangeKind::EnumValueRemoved { value }) =
            &mut kept.kind
        else {
            return;
        };
        if !self.grew {
            return;
        }
        let listed = self
            .values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        *value = Value::Array(self.values);
        kept.message = format!("enum values {listed} were {} {}", self.verb, self.at);
    }
}

/// A response field that became both nullable and optional is one thing to
/// handle (the value may be missing), not two findings on the same read:
/// keep the nullability change, say "null or absent", drop the other.
fn merge_null_or_absent(impacts: &mut Vec<Impact>) {
    let same_place = |a: &Impact, b: &Impact| {
        a.focus() == b.focus()
            && a.usage.span == b.usage.span
            && a.change.location == b.change.location
            && a.change.severity == b.change.severity
    };
    let mut drop = vec![false; impacts.len()];
    for i in 0..impacts.len() {
        if !matches!(
            impacts[i].change.kind,
            ChangeKind::NullabilityChanged { nullable: true }
        ) {
            continue;
        }
        // Impacts are sorted by focus, so the one to merge with is in the
        // run sharing this one's file and position. Looking only there
        // keeps a file with thousands of such reads from comparing every
        // pair.
        let at = |k: usize| {
            let focus = impacts[k].focus();
            (&focus.file, focus.bytes)
        };
        let start = (0..i).rev().find(|&k| at(k) != at(i)).map_or(0, |k| k + 1);
        let end = (i + 1..impacts.len())
            .find(|&k| at(k) != at(i))
            .unwrap_or(impacts.len());
        let Some(j) = (start..end).find(|&j| {
            !drop[j]
                && impacts[j].change.kind == ChangeKind::PropertyBecameOptional
                && same_place(&impacts[i], &impacts[j])
        }) else {
            continue;
        };
        drop[j] = true;
        let message = &mut impacts[i].change.message;
        if let Some(stem) = message.strip_suffix(" can now be null") {
            *message = format!("{stem} can now be null or absent");
        }
    }
    let mut keep = drop.into_iter().map(|d| !d);
    impacts.retain(|_| keep.next().unwrap_or(true));
}

/// The most field uses (arguments and response reads together) a usage may
/// have and still be copied whole into each of its impacts. Every impact
/// carries its own copy of the usage, and a usage with n reads of a changed
/// field has n impacts, so whole copies cost n²: one file reading a field
/// 20,000 times needed 400 million field copies. Past this, each impact's
/// copy leaves the two lists empty. The impact's `field` still names the
/// field it hits, and the report's usage list keeps every field.
const MAX_FIELDS_PER_IMPACT_USAGE: usize = 64;

fn impact(
    change: &SemanticChange,
    usage: &ApiUsage,
    field: Option<FieldUse>,
    confidence: MatchConfidence,
) -> Impact {
    let usage =
        if usage.arguments.len() + usage.response_fields.len() <= MAX_FIELDS_PER_IMPACT_USAGE {
            usage.clone()
        } else {
            ApiUsage {
                vendor: usage.vendor.clone(),
                kind: usage.kind,
                language: usage.language,
                span: usage.span.clone(),
                sdk_path: usage.sdk_path.clone(),
                operation: usage.operation.clone(),
                method: usage.method,
                arguments: Vec::new(),
                response_fields: Vec::new(),
            }
        };
    Impact {
        change: change.clone(),
        usage,
        field,
        confidence,
    }
}

/// The property names a change is about, as code would spell the access:
/// a parameter's name followed by its inner path, or the body field path.
fn wanted_chain(change: &SemanticChange) -> Vec<&str> {
    let chain = change.location.field_path.property_chain();
    match &change.location.part {
        ContractPart::Parameter { name, .. } => {
            std::iter::once(name.as_str()).chain(chain).collect()
        }
        ContractPart::RequestBody { .. } | ContractPart::Response { .. } => chain.collect(),
        ContractPart::Operation | ContractPart::Security | ContractPart::ResponseHeader { .. } => {
            Vec::new()
        }
    }
}

/// Property chain of `field_path` relative to an embedded `schema`
/// (e.g. `$.discounts[].<discount>.coupon` with schema `"discount"` → `["coupon"]`,
/// `$.lines.data[].plan` with schema `"line_item"` → `["plan"]`).
fn relative_schema_chain(schema: &str, path: &FieldPath) -> Option<Vec<String>> {
    let segments = path.segments();
    let tail_props = |start: usize| -> Option<Vec<String>> {
        let props: Vec<String> = segments[start..]
            .iter()
            .filter_map(|s| match s {
                FieldSegment::Property(p) => Some(p.clone()),
                _ => None,
            })
            .collect();
        (!props.is_empty()).then_some(props)
    };
    if let Some(idx) = segments
        .iter()
        .rposition(|s| matches!(s, FieldSegment::Variant(v) if v == schema))
    {
        return tail_props(idx + 1);
    }
    if let Some(idx) = segments
        .iter()
        .rposition(|s| matches!(s, FieldSegment::Property(p) if p == schema))
    {
        return tail_props(idx + 1);
    }
    if let Some(idx) = segments
        .iter()
        .rposition(|s| matches!(s, FieldSegment::Items | FieldSegment::Variant(_)))
    {
        return tail_props(idx + 1);
    }
    if segments.len() == 2
        && matches!(
            (&segments[0], &segments[1]),
            (FieldSegment::Property(_), FieldSegment::Property(_))
        )
    {
        return tail_props(1);
    }
    None
}

/// Changes that break a request when the code does not send the field.
const fn requires_field(kind: &ChangeKind) -> bool {
    matches!(
        kind,
        ChangeKind::PropertyAdded { required: true }
            | ChangeKind::PropertyBecameRequired
            | ChangeKind::ParameterAdded { required: true }
            | ChangeKind::ParameterBecameRequired
            | ChangeKind::RequestBodyBecameRequired
            | ChangeKind::RequestBodyAdded { required: true }
    )
}

/// Changes to the values a field accepts, which only a request that sends
/// the field can trip over.
const fn limits_value(kind: &ChangeKind) -> bool {
    matches!(
        kind,
        ChangeKind::TypeChanged { .. }
            | ChangeKind::NullabilityChanged { .. }
            | ChangeKind::FormatChanged { .. }
            | ChangeKind::EnumValueRemoved { .. }
            | ChangeKind::EnumValueAdded { .. }
            | ChangeKind::EnumConstraintAdded { .. }
            | ChangeKind::EnumConstraintRemoved
            | ChangeKind::ConstraintTightened { .. }
            | ChangeKind::ConstraintRelaxed { .. }
            | ChangeKind::VariantRemoved { .. }
            | ChangeKind::VariantAdded { .. }
            | ChangeKind::DiscriminatorChanged { .. }
            | ChangeKind::DiscriminatorValueRemoved { .. }
            | ChangeKind::DiscriminatorValueAdded { .. }
            | ChangeKind::AdditionalPropertiesRestricted
            | ChangeKind::AdditionalPropertiesAllowed
    )
}

fn chain_of(field: &FieldUse) -> Vec<&str> {
    field.path.property_chain().collect()
}

/// Fields at or under `prefix`.
fn covering<'u>(fields: &'u [FieldUse], prefix: &[&str]) -> Vec<&'u FieldUse> {
    fields
        .iter()
        .filter(|f| chain_of(f).starts_with(prefix))
        .collect()
}

/// Request fields with no other hit above them: one impact per sent key.
fn shallowest<'u>(hits: &[&'u FieldUse]) -> Vec<&'u FieldUse> {
    // A hit has a parent when a shorter chain it starts with is sent too.
    // Looking up each of its prefixes in a set of all chains costs the
    // chain's depth, where comparing every pair of hits cost their count
    // squared.
    let chains: Vec<Vec<&str>> = hits.iter().map(|hit| chain_of(hit)).collect();
    let sent: HashSet<&[&str]> = chains.iter().map(Vec::as_slice).collect();
    let mut seen: HashSet<&FieldPath> = HashSet::new();
    let mut out: Vec<&FieldUse> = Vec::new();
    for (&hit, chain) in hits.iter().zip(&chains) {
        let has_parent = (0..chain.len()).any(|len| sent.contains(&chain[..len]));
        if !has_parent && seen.insert(&hit.path) {
            out.push(hit);
        }
    }
    out
}

/// Response reads not contained in another hit's span: one impact per read site.
fn outermost<'u>(hits: &[&'u FieldUse]) -> Vec<&'u FieldUse> {
    // Ordered by file, then start, widest first, a range lies inside
    // another exactly when an earlier range in the same file with other
    // bytes ends at or after it. One pass in that order finds them all,
    // where comparing every pair of hits cost their count squared.
    let mut order: Vec<usize> = (0..hits.len()).collect();
    order.sort_by_key(|&k| {
        let span = &hits[k].span;
        (&span.file, span.bytes.start, Reverse(span.bytes.end))
    });
    let mut inside = vec![false; hits.len()];
    // The file and the furthest end of the ranges before the current one.
    let mut reach: Option<(&str, usize)> = None;
    let mut group = 0;
    while group < order.len() {
        let span = &hits[order[group]].span;
        let same = |k: usize| hits[k].span.file == span.file && hits[k].span.bytes == span.bytes;
        let size = order[group..].iter().take_while(|&&k| same(k)).count();
        let covered = reach.is_some_and(|(file, end)| file == span.file && end >= span.bytes.end);
        for &k in &order[group..group + size] {
            inside[k] = covered;
        }
        reach = match reach {
            Some((file, end)) if file == span.file => Some((file, end.max(span.bytes.end))),
            _ => Some((span.file.as_str(), span.bytes.end)),
        };
        group += size;
    }
    let mut seen: HashSet<&Span> = HashSet::new();
    hits.iter()
        .zip(inside)
        .filter(|&(hit, inside)| !inside && seen.insert(&hit.span))
        .map(|(&hit, _)| hit)
        .collect()
}

/// Add the impacts of `change` on `usage`; false when `out` is full.
fn match_change(change: &SemanticChange, usage: &ApiUsage, out: &mut Impacts) -> bool {
    let risky = change.severity >= Severity::Risky;
    let wanted = wanted_chain(change);
    let operation_level =
        |out: &mut Impacts| out.add(|| impact(change, usage, None, MatchConfidence::Operation));
    match &change.location.part {
        ContractPart::Operation | ContractPart::Security => {
            // A renamed operationId changes generated method names, not the
            // request: calls by method and path keep working.
            if risky
                && !matches!(
                    change.kind,
                    ChangeKind::OperationAdded | ChangeKind::OperationIdChanged { .. }
                )
            {
                return operation_level(out);
            }
        }
        ContractPart::ResponseHeader { .. } => {
            if risky {
                return operation_level(out);
            }
        }
        ContractPart::Response { .. } => {
            if wanted.is_empty() {
                return !risky || operation_level(out);
            }
            let hits = covering(&usage.response_fields, &wanted);
            for field in outermost(&hits) {
                if !out.add(|| impact(change, usage, Some(field.clone()), MatchConfidence::Exact)) {
                    return false;
                }
            }
        }
        ContractPart::Parameter { .. } | ContractPart::RequestBody { .. } => {
            if wanted.is_empty() {
                if risky
                    && !matches!(
                        change.kind,
                        ChangeKind::RequestBodyAdded { required: false }
                            | ChangeKind::MediaTypeAdded
                    )
                {
                    return operation_level(out);
                }
                return true;
            }
            let hits = covering(&usage.arguments, &wanted);
            if !hits.is_empty() {
                // A call that already sends the field a change makes
                // required is not affected by it.
                if requires_field(&change.kind) {
                    return true;
                }
                for field in shallowest(&hits) {
                    if !out
                        .add(|| impact(change, usage, Some(field.clone()), MatchConfidence::Exact))
                    {
                        return false;
                    }
                }
                return true;
            }
            let is_parameter = matches!(change.location.part, ContractPart::Parameter { .. });
            // A deprecated or relaxed parameter the call never sends cannot
            // affect it, and neither can a change to the values it accepts:
            // `maxLength` on `starting_after`, or an enum value removed from
            // `type`, matter only to calls that send the parameter.
            let whole_parameter = is_parameter
                && wanted.len() == 1
                && !matches!(
                    change.kind,
                    ChangeKind::ParameterDeprecated | ChangeKind::ParameterBecameOptional
                )
                && !limits_value(&change.kind);
            if risky && (whole_parameter || requires_field(&change.kind)) {
                let parent = &wanted[..wanted.len() - 1];
                let parent_sent =
                    parent.is_empty() || usage.arguments.iter().any(|a| chain_of(a) == parent);
                if whole_parameter || parent_sent {
                    return operation_level(out);
                }
            }
        }
    }
    true
}

fn field_fits<'u>(
    change: &SemanticChange,
    usage: &'u ApiUsage,
    mut found: impl FnMut(Fit, &'u FieldUse),
) {
    let wanted = wanted_chain(change);
    let Some(leaf) = wanted.last() else {
        return;
    };
    let fields = match change.location.part {
        ContractPart::Parameter { .. } | ContractPart::RequestBody { .. } => &usage.arguments,
        ContractPart::Response { .. } => &usage.response_fields,
        _ => return,
    };
    for field in fields {
        // GraphQL document fields are matched against a schema by
        // `gitgo_graphql::match_impacts`, never by name.
        if gitgo_graphql::is_graphql_path(&field.path) {
            continue;
        }
        let chain = chain_of(field);
        if chain.starts_with(&wanted) {
            found(Fit::Path, field);
        } else if chain.iter().any(|p| p == leaf) {
            found(Fit::Name, field);
        }
    }
}

#[cfg(test)]
mod tests {
    use gitgo_core::{ApiLocation, Language, OperationRef, Point};

    use super::*;

    const PATH: &str = "/v1/things/{thing}";

    fn span_at(start: usize) -> Span {
        Span {
            file: "a.ts".to_owned(),
            bytes: ByteRange::new(start, start + 1).expect("ordered"),
            start: Point::default(),
            end: Point::default(),
        }
    }

    fn status() -> FieldPath {
        FieldPath::root().child(FieldSegment::Property("status".to_owned()))
    }

    /// `values` enum values added to the `status` a GET of [`PATH`] returns.
    fn values_added(values: usize) -> SpecDiff {
        SpecDiff {
            title: None,
            from_version: "1".to_owned(),
            to_version: "2".to_owned(),
            changes: (0..values)
                .map(|i| SemanticChange {
                    severity: Severity::Risky,
                    direction: None,
                    kind: ChangeKind::EnumValueAdded {
                        value: Value::String(format!("v{i}")),
                    },
                    location: ApiLocation {
                        surface: Surface::Operation {
                            method: HttpMethod::Get,
                            path: PATH.to_owned(),
                            operation_id: None,
                        },
                        part: ContractPart::Response {
                            status: "200".to_owned(),
                            media_type: None,
                        },
                        field_path: status(),
                        schema: Some("thing".to_owned()),
                    },
                    message: format!("enum value \"v{i}\" was added to $.status in response 200"),
                })
                .collect(),
        }
    }

    /// A GET of [`PATH`] whose `status` is read at `reads` places.
    fn reads_status(reads: usize) -> ApiUsage {
        ApiUsage {
            vendor: "stripe".to_owned(),
            kind: UsageKind::Call,
            language: Language::TypeScript,
            span: span_at(0),
            sdk_path: "things.retrieve".to_owned(),
            operation: Some(OperationRef {
                method: HttpMethod::Get,
                path: PATH.to_owned(),
            }),
            method: None,
            arguments: Vec::new(),
            response_fields: (0..reads)
                .map(|r| FieldUse {
                    path: status(),
                    span: span_at(10 + 2 * r),
                })
                .collect(),
        }
    }

    /// 400 changes on a field read at 300 places: 120,000 impacts, one per
    /// pair, before they are merged. Matching stops at the file limit.
    #[test]
    fn impacts_of_one_usage_stop_at_the_file_limit() {
        let diff = values_added(400);
        let matcher = ImpactMatcher::new(&diff, MatchOptions::default());
        let usage = reads_status(300);
        assert_eq!(matcher.match_usage(&usage).len(), MAX_FILE_IMPACTS);
        let mut out = Impacts::new(MAX_FILE_IMPACTS);
        matcher.match_usage_into(&usage, &mut out);
        assert!(out.full);
        assert_eq!(out.list.len(), MAX_FILE_IMPACTS);
        // Under the limit nothing is refused.
        let mut out = Impacts::new(MAX_FILE_IMPACTS);
        matcher.match_usage_into(&reads_status(200), &mut out);
        assert!(!out.full);
        assert_eq!(out.list.len(), 80_000);
    }

    /// 20,000 values added to one enum, read once: one finding listing every
    /// value. Folding them in re-listed all values at each step, 200 million
    /// value conversions.
    #[test]
    fn many_enum_values_merge_in_linear_time() {
        let diff = values_added(20_000);
        let started = std::time::Instant::now();
        let impacts = match_impacts(&diff, &[reads_status(1)]);
        let elapsed = started.elapsed();
        println!("20,000 enum values: {} ms", elapsed.as_millis());
        assert_eq!(impacts.len(), 1);
        let change = &impacts[0].change;
        let ChangeKind::EnumValueAdded {
            value: Value::Array(values),
        } = &change.kind
        else {
            panic!("{:?}", change.kind);
        };
        assert_eq!(values.len(), 20_000);
        assert!(
            change.message.starts_with("enum values \"v0\", \"v1\", ")
                && change
                    .message
                    .ends_with("\" were added to $.status in response 200"),
            "{}",
            &change.message[..200]
        );
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_secs(5)
        };
        assert!(elapsed < limit, "{elapsed:?}");
    }

    /// The pairwise `shallowest` the prefix lookup replaced.
    fn shallowest_pairwise<'u>(hits: &[&'u FieldUse]) -> Vec<&'u FieldUse> {
        let mut out: Vec<&FieldUse> = Vec::new();
        for &hit in hits {
            let chain = chain_of(hit);
            let has_parent = hits.iter().any(|other| {
                let other = chain_of(other);
                other.len() < chain.len() && chain.starts_with(&other)
            });
            if !has_parent && !out.iter().any(|o| o.path == hit.path) {
                out.push(hit);
            }
        }
        out
    }

    /// The pairwise `outermost` the sorted pass replaced.
    fn outermost_pairwise<'u>(hits: &[&'u FieldUse]) -> Vec<&'u FieldUse> {
        let mut out: Vec<&FieldUse> = Vec::new();
        for &hit in hits {
            let inside_other = hits.iter().any(|other| {
                other.span.file == hit.span.file
                    && other.span.bytes != hit.span.bytes
                    && other.span.bytes.contains(hit.span.bytes)
            });
            if !inside_other && !out.iter().any(|o| o.span == hit.span) {
                out.push(hit);
            }
        }
        out
    }

    /// Field uses with nested, overlapping, repeated and equal ranges and
    /// paths in two files, from a fixed pseudo-random sequence.
    fn sample(seed: u64, count: usize) -> Vec<FieldUse> {
        let mut state = seed;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((state >> 33) % bound).expect("small")
        };
        (0..count)
            .map(|_| {
                let start = next(12);
                let end = start + next(6);
                let mut path = FieldPath::root();
                for _ in 0..=next(3) {
                    let name = ["a", "b", "c"][next(3)];
                    path = path.child(FieldSegment::Property(name.to_owned()));
                }
                let file = if next(4) == 0 { "b.ts" } else { "a.ts" };
                FieldUse {
                    path,
                    span: Span {
                        file: file.to_owned(),
                        bytes: ByteRange::new(start, end).expect("ordered"),
                        start: Point::default(),
                        end: Point::default(),
                    },
                }
            })
            .collect()
    }

    #[test]
    fn hit_filters_pick_what_the_pairwise_ones_did() {
        let ptrs =
            |hits: Vec<&FieldUse>| hits.into_iter().map(std::ptr::from_ref).collect::<Vec<_>>();
        for seed in 0..300_u64 {
            let count = usize::try_from(seed % 40).expect("small") + 1;
            let fields = sample(seed, count);
            let hits: Vec<&FieldUse> = fields.iter().collect();
            assert_eq!(
                ptrs(outermost(&hits)),
                ptrs(outermost_pairwise(&hits)),
                "outermost, seed {seed}"
            );
            assert_eq!(
                ptrs(shallowest(&hits)),
                ptrs(shallowest_pairwise(&hits)),
                "shallowest, seed {seed}"
            );
        }
    }
}
