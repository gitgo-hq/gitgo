//! Per-file API usage detection.
//!
//! A call counts as an SDK call only when its receiver traces back to the
//! SDK through imports and bindings: `import` → client constructor →
//! variable, class member, parameter or alias → member call, also across
//! files through exports and re-exports. A receiver that only *looks* like a
//! client (a variable named `stripe` with no traceable origin) lands in
//! [`Detection::name_only`] instead, without an operation.

mod imports;
mod js;
mod python;

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use gitgo_core::{
    ApiUsage, FieldPath, FieldSegment, FieldUse, HttpMethod, Language, OperationRef, Span,
    UsageKind,
};
use serde::{Deserialize, Serialize};

use crate::index::OperationIndex;
use crate::lang::parse;
use crate::prefilter::{Vendors, prefilter};
use crate::source::{SourceFile, pluralize, to_snake, tree_shape};

/// Deepest syntax tree the detectors analyse. Walking up a tree costs time
/// in proportion to its depth, so pathological nesting is refused instead.
pub(crate) const MAX_TREE_DEPTH: usize = 1000;

/// Most named children one syntax node may have (statements in a block,
/// elements in a literal) for the detectors to analyse the file.
pub(crate) const MAX_TREE_WIDTH: usize = 2000;

/// Steps one file's detection may spend following values: through object
/// spreads and `**` splats, into the variables a value is stored in, and
/// back from the functions that return it; also the pieces of plain HTTP
/// URLs and the scope walks that find what an event-type name holds. A step
/// is one syntax node (or URL piece) looked at. Each follow multiplies, so a
/// few kilobytes of spreads or `x = x.a` lines could otherwise ask for 10^8
/// to 10^12 steps.
///
/// Measured over this crate's tests: no fixture file uses more than about
/// 1,200 steps (`client/orders.ts`, the largest, in its OpenAPI scan), and
/// the most any test file uses is about 140,000, a generated 320 KB file
/// that reads one response field 20,000 times. The limit leaves an order of
/// magnitude above that.
pub(crate) const MAX_FOLLOW_STEPS: u32 = 1_500_000;

/// Field uses one file may record. Steps bound the work, not what each step
/// keeps: 500 spreads of a 1,000-key object are about 500,000 steps and as
/// many uses. The most any test file records is about 20,000 (the generated
/// file that reads one response field 20,000 times).
pub(crate) const MAX_FIELD_USES: usize = 250_000;

/// Bytes of field paths one file may build while following values and
/// recording uses (see [`path_bytes`]). Each path copies the names of the
/// fields above it, so one long name under many uses multiplied: a 500 KB
/// key over 500 spreads of a 1,000-key object asked for about 250 GB. The
/// test file with 20,000 uses builds about 5 MB.
pub(crate) const MAX_PATH_BYTES: usize = 64 << 20;

/// Longest property name a field path records, in bytes; longer names are
/// cut at a character boundary. API field names are tens of bytes long, so
/// a name this long matches nothing, and the cut bounds what every copy of a
/// path costs.
pub(crate) const MAX_SEGMENT_BYTES: usize = 256;

/// What `path` holds: its names plus a fixed size per segment.
pub(crate) fn path_bytes(path: &FieldPath) -> usize {
    path.segments()
        .iter()
        .map(|segment| {
            size_of::<FieldSegment>()
                + match segment {
                    FieldSegment::Property(text) | FieldSegment::Variant(text) => text.len(),
                    FieldSegment::Items | FieldSegment::AdditionalProperties => 0,
                }
        })
        .sum()
}

/// The steps one file may spend: [`MAX_FOLLOW_STEPS`]. Tests lower it to
/// show that a walk is charged without building a file large enough to
/// pass the real limit.
#[cfg(not(test))]
const fn follow_limit() -> u32 {
    MAX_FOLLOW_STEPS
}

#[cfg(test)]
fn follow_limit() -> u32 {
    tests::LIMIT.with(Cell::get)
}

/// What following values in one file has spent of [`MAX_FOLLOW_STEPS`],
/// [`MAX_FIELD_USES`] and [`MAX_PATH_BYTES`].
#[derive(Debug)]
pub(crate) struct Budget {
    used: Cell<u32>,
    /// A follow was refused: the file was only partly analysed.
    ran_out: Cell<bool>,
    /// Field uses recorded.
    uses: Cell<usize>,
    /// Bytes of field paths built (see [`path_bytes`]).
    path_bytes: Cell<usize>,
    /// [`MAX_FIELD_USES`] or [`MAX_PATH_BYTES`] was reached: nothing more is
    /// followed or recorded.
    full: Cell<bool>,
}

impl Budget {
    const fn new() -> Self {
        Self {
            used: Cell::new(0),
            ran_out: Cell::new(false),
            uses: Cell::new(0),
            path_bytes: Cell::new(0),
            full: Cell::new(false),
        }
    }

    /// Take `steps`; false, taking nothing, when fewer are left. The caller
    /// then stops following and keeps what it found.
    pub(crate) fn spend(&self, steps: usize) -> bool {
        if self.full.get() {
            return false;
        }
        let left = follow_limit().saturating_sub(self.used.get());
        match u32::try_from(steps) {
            Ok(steps) if steps <= left => {
                self.used.set(self.used.get() + steps);
                true
            }
            _ => {
                self.ran_out.set(true);
                false
            }
        }
    }

    /// Count a field path built to follow a value further; false, and the
    /// file marked as analysed in part, once [`MAX_PATH_BYTES`] is reached.
    pub(crate) fn path(&self, path: &FieldPath) -> bool {
        self.path_of(path_bytes(path))
    }

    /// Count the path `prefix` joined to `suffix`, before it is built;
    /// false, and the file marked as analysed in part, once
    /// [`MAX_PATH_BYTES`] is reached.
    pub(crate) fn joined(&self, prefix: &FieldPath, suffix: &FieldPath) -> bool {
        self.path_of(path_bytes(prefix).saturating_add(path_bytes(suffix)))
    }

    fn path_of(&self, size: usize) -> bool {
        if self.full.get() {
            return false;
        }
        let bytes = self.path_bytes.get().saturating_add(size);
        if bytes > MAX_PATH_BYTES {
            self.stop();
            return false;
        }
        self.path_bytes.set(bytes);
        true
    }

    /// Count one field use about to be recorded with `path`; false, keeping
    /// nothing, once [`MAX_FIELD_USES`] or [`MAX_PATH_BYTES`] is reached.
    pub(crate) fn field(&self, path: &FieldPath) -> bool {
        if self.uses.get() >= MAX_FIELD_USES {
            self.stop();
            return false;
        }
        if !self.path(path) {
            return false;
        }
        self.uses.set(self.uses.get() + 1);
        true
    }

    fn stop(&self) {
        self.full.set(true);
        self.ran_out.set(true);
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> u32 {
        self.used.get()
    }

    #[cfg(test)]
    pub(crate) fn kept(&self) -> (usize, usize) {
        (self.uses.get(), self.path_bytes.get())
    }
}

/// Why a parsed file was too large in shape to analyse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeLimit {
    /// The tree nests this deep.
    Deep(usize),
    /// One node has this many named children.
    Wide(usize),
}

/// `Err` when the tree under `root` exceeds [`MAX_TREE_DEPTH`] or
/// [`MAX_TREE_WIDTH`].
pub(crate) fn check_shape(root: tree_sitter::Node<'_>) -> Result<(), TreeLimit> {
    let shape = tree_shape(root);
    if shape.depth > MAX_TREE_DEPTH {
        return Err(TreeLimit::Deep(shape.depth));
    }
    if shape.width > MAX_TREE_WIDTH {
        return Err(TreeLimit::Wide(shape.width));
    }
    Ok(())
}

/// The usages found in one file, split by how they were resolved.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// Usages whose receiver traces back to the SDK through imports and
    /// bindings.
    pub usages: Vec<ApiUsage>,
    /// Calls matched by naming convention only (`ctx.stripe.customers.create`
    /// with no traceable origin). They never carry an operation, so matching
    /// treats them as [`gitgo_core::MatchConfidence::Heuristic`] at most.
    pub name_only: Vec<ApiUsage>,
}

/// Every vendor API usage in one file whose receiver traces back to the SDK,
/// sorted by position.
///
/// `file` is the repository-relative path recorded in spans. Files that never
/// mention a supported vendor return nothing without being parsed. Syntax
/// errors do not stop detection: tree-sitter recovers and the rest of the
/// file is still read. Imports from other files of the repository are not
/// followed here; [`crate::scan_repo`] follows them. Files whose syntax tree
/// nests more than 1,000 levels deep or has a node with more than 2,000
/// named children return nothing ([`crate::scan_repo`] reports them as
/// skipped).
pub fn detect(
    language: Language,
    file: &str,
    source: &str,
    index: &OperationIndex,
) -> Vec<ApiUsage> {
    detect_file(language, file, source, index).usages
}

pub(crate) use imports::local_imports;

/// [`detect`], also returning the calls matched by name only.
pub fn detect_file(
    language: Language,
    file: &str,
    source: &str,
    index: &OperationIndex,
) -> Detection {
    let mut vendors = prefilter(source.as_bytes());
    vendors.http &= index.matches_http();
    detect_vendors(language, file, source, vendors, index, &Modules::none())
}

pub(crate) fn detect_vendors(
    language: Language,
    file: &str,
    source: &str,
    vendors: Vendors,
    index: &OperationIndex,
    modules: &Modules,
) -> Detection {
    if !vendors.any() {
        return Detection::default();
    }
    detect_parsed(language, file, source, vendors, index, modules)
        .map(Collector::finish)
        .unwrap_or_default()
}

/// [`detect_vendors`] without the vendor-marker shortcut: for files that
/// never name a vendor but import a module that exports an SDK object.
/// [`Collector::partial`] tells whether the file was read in full.
pub(crate) fn detect_parsed(
    language: Language,
    file: &str,
    source: &str,
    vendors: Vendors,
    index: &OperationIndex,
    modules: &Modules,
) -> Result<Collector, TreeLimit> {
    let Ok(tree) = parse(language, source) else {
        return Ok(Collector::new(language));
    };
    check_shape(tree.root_node())?;
    let file = SourceFile {
        path: file,
        src: source,
    };
    let mut out = Collector::new(language);
    out.graphql.in_scan(&modules.graphql_uses);
    let context = Context {
        vendors,
        index,
        modules,
    };
    match language {
        Language::Python => python::detect(file, tree.root_node(), &context, &mut out),
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            js::detect(file, tree.root_node(), &context, &mut out);
        }
        // No grammar: `parse` failed above.
        Language::Other(_) => {}
    }
    Ok(out)
}

/// What the module at `file` exports that holds an SDK object, given what
/// the modules it imports export (`modules`).
pub(crate) fn module_exports(
    language: Language,
    file: &str,
    source: &str,
    vendors: Vendors,
    index: &OperationIndex,
    modules: &Modules,
) -> Result<Exports, TreeLimit> {
    let Ok(tree) = parse(language, source) else {
        return Ok(Exports::new());
    };
    check_shape(tree.root_node())?;
    let file = SourceFile {
        path: file,
        src: source,
    };
    let context = Context {
        vendors,
        index,
        modules,
    };
    Ok(match language {
        Language::Python => python::exports(file, tree.root_node(), &context),
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            js::exports(file, tree.root_node(), &context)
        }
        // No grammar: `parse` failed above.
        Language::Other(_) => Exports::new(),
    })
}

/// What a detector needs besides the file itself.
pub(crate) struct Context<'c> {
    pub(crate) vendors: Vendors,
    pub(crate) index: &'c OperationIndex,
    pub(crate) modules: &'c Modules,
}

/// The kind of SDK object a binding holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Handle {
    /// Node `new Stripe(...)`, Python `StripeClient(...)`.
    StripeClient,
    /// The Python `stripe` module.
    StripeModule,
    /// Node `shopifyApi({...})`: configuration and client constructors.
    ShopifyApi,
    /// Node `new shopify.clients.Rest({ session })`: `client.get({ path })`.
    ShopifyRest,
    /// Node `createAdminRestApiClient(...)`: `client.get('products')`.
    ShopifyRestAdmin,
    /// A GraphQL client in either language.
    ShopifyGraphql,
    /// The Python `shopify` module.
    ShopifyModule,
    /// Remix `shopifyApp({...})`: `authenticate.admin(request)` returns the
    /// Admin API context.
    ShopifyApp,
    /// The context `authenticate.admin(request)` returns: `admin.graphql(...)`
    /// and `admin.rest.resources.Product.all(...)`.
    ShopifyAdmin,
    /// Supabase JS/TS client (`createClient`, `createServerClient`, etc.).
    SupabaseClient,
    /// The Python `supabase` module (`supabase.create_client(...)`).
    SupabaseModule,
}

impl Handle {
    pub(crate) const fn vendor(self) -> &'static str {
        match self {
            Self::StripeClient | Self::StripeModule => "stripe",
            Self::SupabaseClient | Self::SupabaseModule => "supabase",
            _ => "shopify",
        }
    }
}

/// A value that holds an SDK object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) handle: Handle,
    /// Members already applied: `const intents = stripe.paymentIntents`
    /// holds the client with prefix `["paymentIntents"]`.
    pub(crate) prefix: Vec<String>,
    /// Known only by its name, not through an import.
    pub(crate) name_only: bool,
}

impl Binding {
    pub(crate) const fn new(handle: Handle) -> Self {
        Self {
            handle,
            prefix: Vec::new(),
            name_only: false,
        }
    }

    pub(crate) const fn by_name(handle: Handle) -> Self {
        Self {
            handle,
            prefix: Vec::new(),
            name_only: true,
        }
    }

    /// The same object reached through further members.
    pub(crate) fn member<'s>(&self, props: impl IntoIterator<Item = &'s str>) -> Self {
        let mut next = self.clone();
        next.prefix.extend(props.into_iter().map(str::to_owned));
        next
    }
}

/// What a module makes available to importers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Export {
    Value(Binding),
    /// A function that returns the SDK object.
    Factory(Binding),
    /// A function whose return type annotation names a Stripe object
    /// (`(): Promise<Stripe.Subscription>`).
    ObjectFactory(ReturnObject),
    /// A TypeScript type alias or interface that names Stripe object types.
    Type(TypeExport),
}

/// What an exported TypeScript type says about Stripe objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeExport {
    /// `export type Sub = Stripe.Subscription` (or an array of them).
    Object(ObjectType),
    /// `export interface Props { invoice: Stripe.Invoice }`: the
    /// properties typed as Stripe objects.
    Members(Vec<(String, ObjectType)>),
    /// `export type Expanded<T, K> = Omit<T, K> & { ... }` or
    /// `export type Nullable<T> = T | null`: a generic type alias whose first
    /// type parameter's fields remain readable on the result.
    KeepsFirst,
}

/// A Stripe object type a value is declared as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectType {
    /// `Stripe.Subscription`, `Stripe.Checkout.Session`.
    pub(crate) name: String,
    /// An array of them: `Stripe.Invoice[]`, `Array<Stripe.Invoice>`.
    pub(crate) array: bool,
}

/// A Stripe object type a function or method declares as its return type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReturnObject {
    pub(crate) object: ObjectType,
    /// Wrapped in `Promise<...>` / `PromiseLike<...>`: callers read fields
    /// only after `await` or `.then(...)`.
    pub(crate) promise: bool,
}

pub(crate) type Exports = HashMap<String, Export>;

/// True when `exports` should activate importers that do not mention a vendor
/// themselves. A module exporting only generic helper aliases
/// ([`TypeExport::KeepsFirst`]) is commonly imported across an entire repo;
/// waking inactive importers would fan out to unrelated files, whereas already
/// active importers still re-run and resolve its aliases cleanly.
pub(crate) fn wakes_inactive_importers(exports: &Exports) -> bool {
    exports
        .values()
        .any(|e| !matches!(e, Export::Type(TypeExport::KeepsFirst)))
}

/// The repository's own modules: which source files the scan found and
/// what SDK objects they export. One per scan, so it also holds the
/// GraphQL uses the scan has kept so far.
///
/// [`crate::scan_repo`] fills the export table in rounds before any file is
/// analysed for usages, and only reads it afterwards, so a file's result
/// never depends on which thread analysed which module first. Only files of
/// the scan are ever looked up; nothing outside the scan root is read. The
/// one exception: once a scan reaches [`crate::graphql::MAX_SCAN_USES`],
/// which files kept their GraphQL uses depends on the order threads got
/// to them.
#[derive(Debug, Default)]
pub(crate) struct Modules {
    /// Repository-relative paths of every source file the walk found.
    files: HashSet<String>,
    /// Modules that export at least one SDK object.
    exports: HashMap<String, Arc<Exports>>,
    empty: Arc<Exports>,
    /// GraphQL uses kept so far by the usage pass (exports don't count).
    pub(crate) graphql_uses: crate::graphql::ScanUses,
}

impl Modules {
    /// No cross-file resolution.
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Resolve imports against `files`; nothing exports anything yet.
    pub(crate) fn new(files: HashSet<String>) -> Self {
        Self {
            files,
            ..Self::default()
        }
    }

    /// The first of `candidates` (repository-relative paths) that is a file
    /// of the scan.
    pub(crate) fn resolve<'c>(&self, candidates: &'c [String]) -> Option<&'c str> {
        candidates
            .iter()
            .map(String::as_str)
            .find(|path| self.files.contains(*path))
    }

    /// The exports of the module `candidates` name: empty for a file that
    /// exports no SDK object, `None` when no candidate is a file of the scan.
    pub(crate) fn load(&self, candidates: &[String]) -> Option<Arc<Exports>> {
        let path = self.resolve(candidates)?;
        Some(
            self.exports
                .get(path)
                .map_or_else(|| Arc::clone(&self.empty), Arc::clone),
        )
    }

    /// Record what `path` exports; true when that changed.
    pub(crate) fn set_exports(&mut self, path: &str, exports: Exports) -> bool {
        if exports.is_empty() {
            return self.exports.remove(path).is_some();
        }
        if self.exports.get(path).is_some_and(|old| **old == exports) {
            return false;
        }
        self.exports.insert(path.to_owned(), Arc::new(exports));
        true
    }
}

/// `a/b/../c` → `a/c`; `None` when `..` climbs above the root.
pub(crate) fn normalize_relative(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The directory part of a repository-relative path (`""` at the root).
pub(crate) fn parent_dir(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
}

pub(crate) fn join_path(dir: &str, rest: &str) -> String {
    if dir.is_empty() {
        rest.to_owned()
    } else if rest.is_empty() {
        dir.to_owned()
    } else {
        format!("{dir}/{rest}")
    }
}

/// Accumulates usages for one file.
pub(crate) struct Collector {
    language: Language,
    usages: Vec<ApiUsage>,
    name_only: Vec<ApiUsage>,
    /// The file's GraphQL documents: one line index and one cap on uses.
    pub(crate) graphql: crate::graphql::FileDocuments,
    /// The file's one budget for following values.
    pub(crate) budget: Budget,
}

/// The parts of one usage, before it is recorded.
pub(crate) struct Found {
    pub(crate) vendor: &'static str,
    pub(crate) kind: UsageKind,
    pub(crate) span: Span,
    pub(crate) sdk_path: String,
    pub(crate) operation: Option<OperationRef>,
    /// The HTTP method, when the call names one but no operation resolves.
    pub(crate) method: Option<HttpMethod>,
    pub(crate) arguments: Vec<FieldUse>,
    pub(crate) response_fields: Vec<FieldUse>,
    /// The receiver was matched by name only.
    pub(crate) name_only: bool,
}

impl Found {
    pub(crate) fn new(vendor: &'static str, kind: UsageKind, span: Span, sdk_path: String) -> Self {
        Self {
            vendor,
            kind,
            span,
            sdk_path,
            operation: None,
            method: None,
            arguments: Vec::new(),
            response_fields: Vec::new(),
            name_only: false,
        }
    }
}

impl Collector {
    pub(crate) const fn new(language: Language) -> Self {
        Self {
            language,
            usages: Vec::new(),
            name_only: Vec::new(),
            graphql: crate::graphql::FileDocuments::new(),
            budget: Budget::new(),
        }
    }

    /// Following values ran out of [`MAX_FOLLOW_STEPS`]: what was found is
    /// kept, but the file may hold more.
    pub(crate) fn partial(&self) -> bool {
        self.budget.ran_out.get()
    }

    pub(crate) fn push(&mut self, found: Found) {
        let usage = ApiUsage {
            vendor: found.vendor.to_owned(),
            kind: found.kind,
            language: self.language,
            span: found.span,
            sdk_path: found.sdk_path,
            // A name-only match never claims an operation.
            operation: if found.name_only {
                None
            } else {
                found.operation
            },
            method: found.method,
            arguments: tidy(found.arguments),
            response_fields: tidy(found.response_fields),
        };
        if found.name_only {
            self.name_only.push(usage);
        } else {
            self.usages.push(usage);
        }
    }

    pub(crate) fn finish(self) -> Detection {
        Detection {
            usages: sorted(self.usages),
            name_only: sorted(self.name_only),
        }
    }
}

fn sorted(mut usages: Vec<ApiUsage>) -> Vec<ApiUsage> {
    usages.sort_by(|a, b| {
        (a.span.bytes, a.kind, &a.sdk_path).cmp(&(b.span.bytes, b.kind, &b.sdk_path))
    });
    usages.dedup();
    usages
}

/// Field uses sorted by position, with exact repeats removed.
fn tidy(mut fields: Vec<FieldUse>) -> Vec<FieldUse> {
    fields.sort_by(|a, b| (a.span.bytes, &a.path).cmp(&(b.span.bytes, &b.path)));
    fields.dedup();
    fields
}

/// The Shopify Admin REST operation for a client path such as `products`,
/// `products/123.json` or `orders/{id}/fulfillments`.
pub(crate) fn shopify_rest_operation(method: HttpMethod, path: &str) -> OperationRef {
    let trimmed = path.trim_start_matches('/');
    let trimmed = trimmed.strip_suffix(".json").unwrap_or(trimmed);
    let segments: Vec<&str> = trimmed
        .split('/')
        .map(|s| {
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                "{id}"
            } else {
                s
            }
        })
        .collect();
    OperationRef {
        method,
        path: format!("/admin/api/{{api_version}}/{}.json", segments.join("/")),
    }
}

/// The Admin REST operation behind a Python `shopify.<Resource>.<method>` call.
pub(crate) fn shopify_resource_operation(
    class: &str,
    method: &str,
    has_id: bool,
) -> Option<OperationRef> {
    let collection = pluralize(&to_snake(class));
    let (method, path) = match (method, has_id) {
        ("find", false) => (HttpMethod::Get, collection),
        ("find" | "exists", true) => (HttpMethod::Get, format!("{collection}/{{id}}")),
        ("count", _) => (HttpMethod::Get, format!("{collection}/count")),
        ("create", _) => (HttpMethod::Post, collection),
        ("delete", true) => (HttpMethod::Delete, format!("{collection}/{{id}}")),
        _ => return None,
    };
    Some(shopify_rest_operation(method, &path))
}

/// The reads under `first`, with that segment taken off: the reads of one
/// element of an array value, or of one property of a typed value.
pub(crate) fn under(reads: Vec<FieldUse>, first: &FieldSegment) -> Vec<FieldUse> {
    reads
        .into_iter()
        .filter_map(|read| {
            let (head, rest) = read.path.segments().split_first()?;
            if head != first || rest.is_empty() {
                return None;
            }
            let path = rest
                .iter()
                .cloned()
                .fold(FieldPath::root(), |path, segment| path.child(segment));
            Some(FieldUse {
                path,
                span: read.span,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    thread_local! {
        /// The step limit [`follow_limit`] gives files analysed on this
        /// thread.
        pub(super) static LIMIT: Cell<u32> = const { Cell::new(MAX_FOLLOW_STEPS) };
    }

    #[test]
    fn shopify_paths_follow_the_admin_layout() {
        assert_eq!(
            shopify_rest_operation(HttpMethod::Get, "products").to_string(),
            "GET /admin/api/{api_version}/products.json"
        );
        assert_eq!(
            shopify_rest_operation(HttpMethod::Put, "/products/123.json").to_string(),
            "PUT /admin/api/{api_version}/products/{id}.json"
        );
        assert_eq!(
            shopify_resource_operation("CustomCollection", "find", true)
                .unwrap()
                .to_string(),
            "GET /admin/api/{api_version}/custom_collections/{id}.json"
        );
        assert_eq!(shopify_resource_operation("Product", "save", false), None);
    }

    #[test]
    fn relative_paths_normalize() {
        assert_eq!(
            normalize_relative("web/app/api/../../lib").as_deref(),
            Some("web/lib")
        );
        assert_eq!(normalize_relative("../x"), None);
        assert_eq!(parent_dir("web/lib/stripe.ts"), "web/lib");
        assert_eq!(parent_dir("a.ts"), "");
        assert_eq!(join_path("", "lib/a"), "lib/a");
        assert_eq!(join_path("web", "lib/a"), "web/lib/a");
    }

    /// `source` analysed alone, as a scan analyses a file.
    fn analysed(language: Language, file: &str, source: &str) -> Collector {
        analysed_with(&OperationIndex::default(), language, file, source)
    }

    fn analysed_with(
        index: &OperationIndex,
        language: Language,
        file: &str,
        source: &str,
    ) -> Collector {
        let mut vendors = prefilter(source.as_bytes());
        vendors.http &= index.matches_http();
        detect_parsed(language, file, source, vendors, index, &Modules::none())
            .expect("within the shape limits")
    }

    /// Six constants, each a template of the one before it 1,000 times:
    /// 1000^6 URL pieces without a cap.
    #[test]
    fn url_constants_that_expand_each_other_stay_bounded() {
        let spec = include_str!("../../tests/fixtures/openapi/orders/openapi.yaml");
        let index = OperationIndex::from_document(
            &gitgo_spec::Document::parse(spec.as_bytes()).expect("spec parses"),
        );
        let mut src = "const c0 = 'https://orders.internal.example.com/v2';\n".to_owned();
        for i in 1..7 {
            let parts = format!("${{c{}}}", i - 1).repeat(1000);
            let _ = writeln!(src, "const c{i} = `{parts}`;");
        }
        src.push_str(
            "export async function f() {\n  \
             const res = await fetch(`${c6}/orders`);\n  return res.json();\n}\n",
        );
        let found = analysed_with(&index, Language::TypeScript, "urls.ts", &src);
        let used = found.budget.used();
        println!("urls.ts: {} bytes, {used} steps", src.len());
        assert!(used < MAX_FOLLOW_STEPS / 10, "{used} steps");
    }

    /// Tens of thousands of `t == '...'` comparisons in one module: each
    /// walked the whole module to find what `t` was assigned. The module is
    /// now walked once, and that walk is charged.
    #[test]
    fn py_comparisons_walk_their_scope_once() {
        let mut src = "import stripe\n\nt = 'x'\n".to_owned();
        let line = (0..20)
            .map(|i| format!("t == 'e{i}'"))
            .collect::<Vec<_>>()
            .join(" and ");
        for _ in 0..1900 {
            let _ = write!(src, "if {line}:\n    pass\n");
        }
        let started = std::time::Instant::now();
        let found = analysed(Language::Python, "compare.py", &src);
        let used = found.budget.used();
        println!(
            "compare.py: {} bytes, {used} steps, {} ms",
            src.len(),
            started.elapsed().as_millis()
        );
        assert!(!found.partial());
        // One walk of the module: fewer steps than it has bytes.
        assert!(
            used > 0 && used < u32::try_from(src.len()).unwrap(),
            "{used} steps"
        );
    }

    /// A file that asks for far more steps than the budget stops at the
    /// budget, says it was analysed in part, and keeps the call it found.
    fn assert_stopped(language: Language, file: &str, source: &str, sdk_path: &str) {
        let started = std::time::Instant::now();
        let found = analysed(language, file, source);
        let used = found.budget.used();
        println!(
            "{file}: {} bytes, {used} steps, {} ms",
            source.len(),
            started.elapsed().as_millis()
        );
        assert!(found.partial(), "{file} was not marked as analysed in part");
        assert!(
            used > MAX_FOLLOW_STEPS / 2 && used <= MAX_FOLLOW_STEPS,
            "{file}: {used} steps"
        );
        let detection = found.finish();
        assert!(
            detection.usages.iter().any(|u| u.sdk_path == sdk_path),
            "{file}: {:?}",
            detection.usages
        );
    }

    /// Thirteen objects, each spreading the one before it ten times: 10^12
    /// visits without a budget.
    #[test]
    fn js_spread_fan_out_stops_at_the_budget() {
        let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
                       const o0 = { a: 1 };\n"
            .to_owned();
        for i in 1..13 {
            let spreads = vec![format!("...o{}", i - 1); 10].join(", ");
            let _ = writeln!(src, "const o{i} = {{ {spreads} }};");
        }
        src.push_str("stripe.customers.create(o12);\n");
        assert_stopped(Language::TypeScript, "spreads.ts", &src, "customers.create");
    }

    /// `x = x.a` 250 times after a retrieve: each line re-follows every
    /// later one, about 10^8 visits without a budget.
    #[test]
    fn js_alias_chain_stops_at_the_budget() {
        let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
                       export async function f() {\n  \
                       let x = await stripe.customers.retrieve('c');\n"
            .to_owned();
        src.push_str(&"  x = x.a;\n".repeat(250));
        src.push_str("  return x;\n}\n");
        assert_stopped(Language::TypeScript, "alias.ts", &src, "customers.retrieve");
    }

    /// The Python form of the spreads: `**` splats of the dict before.
    #[test]
    fn py_splat_fan_out_stops_at_the_budget() {
        let mut src = "import stripe\n\nd0 = {\"a\": 1}\n".to_owned();
        for i in 1..13 {
            let splats = vec![format!("**d{}", i - 1); 10].join(", ");
            let _ = writeln!(src, "d{i} = {{{splats}}}");
        }
        src.push_str("stripe.Customer.create(**d12)\n");
        assert_stopped(Language::Python, "splats.py", &src, "Customer.create");
    }

    /// The Python form of the alias chain.
    #[test]
    fn py_alias_chain_stops_at_the_budget() {
        let mut src = "import stripe\n\n\ndef f():\n    \
                       x = stripe.Customer.retrieve(\"c\")\n"
            .to_owned();
        src.push_str(&"    x = x.a\n".repeat(250));
        src.push_str("    return x\n");
        assert_stopped(Language::Python, "alias.py", &src, "Customer.retrieve");
    }

    /// `const o0 = { k0: 1, ..., k{keys-1}: 1 };`
    fn js_keys(keys: usize) -> String {
        let keys = (0..keys).map(|i| format!("k{i}: 1")).collect::<Vec<_>>();
        format!("const o0 = {{ {} }};\n", keys.join(", "))
    }

    /// The longest path among the uses the file kept, in [`path_bytes`].
    fn longest_path(detection: &Detection) -> usize {
        detection
            .usages
            .iter()
            .chain(&detection.name_only)
            .flat_map(|u| u.arguments.iter().chain(&u.response_fields))
            .map(|f| path_bytes(&f.path))
            .max()
            .unwrap_or(0)
    }

    /// A file that would record more than [`MAX_FIELD_USES`] or build more
    /// than [`MAX_PATH_BYTES`] stops there, says it was analysed in part
    /// and keeps the call it found.
    fn assert_capped(language: Language, file: &str, source: &str, sdk_path: &str) {
        let started = std::time::Instant::now();
        let found = analysed(language, file, source);
        let (uses, bytes) = found.budget.kept();
        println!(
            "{file}: {} bytes, {} steps, {uses} uses, {bytes} path bytes, {} ms",
            source.len(),
            found.budget.used(),
            started.elapsed().as_millis()
        );
        assert!(found.partial(), "{file} was not marked as analysed in part");
        assert!(uses <= MAX_FIELD_USES, "{file}: {uses} uses");
        assert!(bytes <= MAX_PATH_BYTES, "{file}: {bytes} path bytes");
        let detection = found.finish();
        assert!(
            detection.usages.iter().any(|u| u.sdk_path == sdk_path),
            "{file}: {:?}",
            detection
                .usages
                .iter()
                .map(|u| &u.sdk_path)
                .collect::<Vec<_>>()
        );
    }

    /// 300 spreads of a 1,000-key object: 300,000 uses from about 300,000
    /// steps, inside the step budget.
    #[test]
    fn js_spread_uses_stop_at_the_use_limit() {
        let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n".to_owned();
        src.push_str(&js_keys(1000));
        let spreads = vec!["...o0"; 300].join(", ");
        let _ = writeln!(src, "stripe.customers.create({{ {spreads} }});");
        assert_capped(Language::TypeScript, "uses.ts", &src, "customers.create");
    }

    /// The Python form: 300 `**` splats of a 1,000-key dict.
    #[test]
    fn py_splat_uses_stop_at_the_use_limit() {
        let keys = (0..1000)
            .map(|i| format!("\"k{i}\": 1"))
            .collect::<Vec<_>>();
        let mut src = format!("import stripe\n\nd0 = {{{}}}\n", keys.join(", "));
        let splats = vec!["**d0"; 300].join(", ");
        let _ = writeln!(src, "d1 = {{{splats}}}\nstripe.Customer.create(**d1)");
        assert_capped(Language::Python, "uses.py", &src, "Customer.create");
    }

    /// Ten nested 256-byte keys over 40 spreads of a 1,000-key object:
    /// 40,000 uses of about 2.8 KB of path each, 110 MB in all.
    #[test]
    fn js_long_paths_stop_at_the_byte_limit() {
        let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n".to_owned();
        src.push_str(&js_keys(1000));
        let spreads = vec!["...o0"; 40].join(", ");
        let mut value = format!("{{ {spreads} }}");
        for i in 0..10 {
            let key = format!("{i}").repeat(MAX_SEGMENT_BYTES);
            value = format!("{{ '{key}': {value} }}");
        }
        let _ = writeln!(src, "stripe.customers.create({value});");
        assert_capped(Language::TypeScript, "bytes.ts", &src, "customers.create");
    }

    /// A 20,000-byte key is recorded cut to [`MAX_SEGMENT_BYTES`], in both
    /// languages, so copies of its path stay small.
    #[test]
    fn long_property_names_are_cut() {
        let key = "k".repeat(20_000);
        let js = format!(
            "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
             stripe.customers.create({{ '{key}': {{ a: 1 }} }});\n"
        );
        let py =
            format!("import stripe\n\nstripe.Customer.create(**{{\"{key}\": {{\"a\": 1}}}})\n");
        for (language, file, src) in [
            (Language::TypeScript, "long.ts", js),
            (Language::Python, "long.py", py),
        ] {
            let found = analysed(language, file, &src);
            assert!(!found.partial(), "{file}");
            let detection = found.finish();
            let longest = longest_path(&detection);
            assert!(longest > 0, "{file}: no uses kept");
            assert!(
                longest <= 2 * (size_of::<FieldSegment>() + MAX_SEGMENT_BYTES),
                "{file}: a path of {longest} bytes"
            );
        }
    }

    /// The audit's file: a 500 KB key over 500 spreads of a 1,000-key
    /// object, about 250 GB of paths before the limits. It now stops within
    /// [`MAX_PATH_BYTES`].
    #[test]
    fn js_long_key_over_many_spreads_stays_bounded() {
        let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n".to_owned();
        src.push_str(&js_keys(1000));
        let spreads = vec!["...o0"; 500].join(", ");
        let key = "x".repeat(500_000);
        let _ = writeln!(
            src,
            "stripe.customers.create({{ '{key}': {{ {spreads} }} }});"
        );
        assert_capped(Language::TypeScript, "bomb.ts", &src, "customers.create");
    }

    /// Bytes of every field path the file's usages kept, in [`path_bytes`].
    fn kept_path_bytes(detection: &Detection) -> usize {
        detection
            .usages
            .iter()
            .chain(&detection.name_only)
            .flat_map(|u| u.arguments.iter().chain(&u.response_fields))
            .map(|f| path_bytes(&f.path))
            .sum()
    }

    /// The request every W5-AS1 file makes.
    const RETURNED_REQUEST: &str = "GET https://orders.internal.example.com/v2/orders/1";

    /// W5-AS1: a method that returns a request's response as a chain of
    /// `chain` 256-byte names (`return body.xxx…xxx.xxx…xxx`), and
    /// `callers` functions that each read `reads` fields of its result.
    /// Each read out of a caller is reported as the chain joined to it.
    fn js_returned_chain(chain: usize, callers: usize, reads: usize) -> String {
        let segment = format!(".{}", "x".repeat(MAX_SEGMENT_BYTES));
        let mut src = format!(
            "const api = {{\n  async get() {{\n    \
             const res = await fetch('https://orders.internal.example.com/v2/orders/1');\n    \
             const body = await res.json();\n    return body{};\n  }},\n}};\n",
            segment.repeat(chain)
        );
        for c in 0..callers {
            let _ = writeln!(
                src,
                "export async function c{c}() {{\n  const o = await api.get();"
            );
            for r in 0..reads {
                let _ = writeln!(src, "  o.k{r};");
            }
            src.push_str("}\n");
        }
        src
    }

    /// W5-AS1: every path a request reports from reads in the functions
    /// that call the one it is made in is charged to the file's budget,
    /// and an ordinary file of that shape is still reported in full.
    #[test]
    fn http_reads_out_of_callers_are_charged() {
        let (chain, callers, reads) = (20, 10, 10);
        let src = js_returned_chain(chain, callers, reads);
        let found = analysed_with(&orders_index(), Language::TypeScript, "callers.ts", &src);
        let (uses, charged) = found.budget.kept();
        let partial = found.partial();
        let detection = found.finish();
        let kept = kept_path_bytes(&detection);
        println!("callers.ts: {uses} uses, {charged} bytes charged, {kept} bytes kept");
        assert!(!partial, "callers.ts was analysed in part");
        let usage = detection
            .usages
            .iter()
            .find(|u| u.sdk_path == RETURNED_REQUEST)
            .expect("the request is reported");
        // The chain itself, read where it is returned, and each caller's reads.
        assert_eq!(usage.response_fields.len(), 1 + callers * reads);
        assert!(
            usage
                .response_fields
                .iter()
                .all(|f| f.path.segments().len() >= chain),
            "{:?}",
            usage
                .response_fields
                .iter()
                .map(|f| f.path.segments().len())
                .collect::<Vec<_>>()
        );
        assert!(kept <= charged, "{kept} path bytes kept, {charged} charged");
    }

    /// W5-AS1, the audit's shape: 50 callers each reading 50 fields of a
    /// response returned as a chain of 120 names of 256 bytes. That is
    /// 2,500 joined paths of about 34 KB, 84 MB, built once by the join and
    /// again when they are placed in the body. It now stops within
    /// [`MAX_PATH_BYTES`], says it was analysed in part and keeps the call.
    #[test]
    fn http_reads_out_of_callers_stop_at_the_byte_limit() {
        let src = js_returned_chain(120, 50, 50);
        let started = std::time::Instant::now();
        let found = analysed_with(&orders_index(), Language::TypeScript, "chain.ts", &src);
        let (uses, charged) = found.budget.kept();
        let partial = found.partial();
        let detection = found.finish();
        let kept = kept_path_bytes(&detection);
        println!(
            "chain.ts: {} bytes, {uses} uses, {charged} bytes charged, {kept} bytes kept, {} ms",
            src.len(),
            started.elapsed().as_millis()
        );
        assert!(kept <= MAX_PATH_BYTES, "{kept} path bytes kept");
        assert!(charged <= MAX_PATH_BYTES, "{charged} path bytes charged");
        assert!(partial, "chain.ts was not marked as analysed in part");
        assert!(
            detection
                .usages
                .iter()
                .any(|u| u.sdk_path == RETURNED_REQUEST),
            "{:?}",
            detection
                .usages
                .iter()
                .map(|u| &u.sdk_path)
                .collect::<Vec<_>>()
        );
    }

    fn stripe_index() -> OperationIndex {
        let spec = include_str!("../../../gitgo-spec/tests/fixtures/stripe-2022-08-01.json");
        OperationIndex::from_document(
            &gitgo_spec::Document::parse(spec.as_bytes()).expect("spec parses"),
        )
    }

    /// A file that asks for a scope walk per construct, each walk as large
    /// as the file, finishes in time within the budget.
    fn assert_walks_bounded(index: &OperationIndex, language: Language, file: &str, src: &str) {
        let started = std::time::Instant::now();
        let found = analysed_with(index, language, file, src);
        let elapsed = started.elapsed();
        let used = found.budget.used();
        println!(
            "{file}: {} bytes, {used} steps, partial {}, {} ms",
            src.len(),
            found.partial(),
            elapsed.as_millis()
        );
        let wall_limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_secs(5)
        };
        assert!(elapsed < wall_limit, "{file}: {elapsed:?}");
        assert!(used <= MAX_FOLLOW_STEPS, "{file}: {used} steps");
    }

    /// 1,900 casts of an event's object, at the top of a module and in one
    /// handler: each walked the whole module or handler for a read of the
    /// event's type, 50 million nodes.
    #[test]
    fn js_casts_walk_within_the_budget() {
        let index = stripe_index();
        let mut top = "import Stripe from 'stripe';\nconst event = JSON.parse('{}');\n".to_owned();
        let mut handler = "import Stripe from 'stripe';\n\
                           const stripe = new Stripe(process.env.KEY!);\n\
                           export async function handle(event: Stripe.Event) {\n"
            .to_owned();
        for i in 0..1900 {
            let _ = writeln!(top, "const v{i} = (event.data.object as Stripe.Charge).id;");
            let _ = writeln!(
                handler,
                "  const v{i} = (event.data.object as Stripe.Customer).id;"
            );
        }
        handler.push_str("}\n");
        assert_walks_bounded(&index, Language::TypeScript, "casts.ts", &top);
        assert_walks_bounded(&index, Language::TypeScript, "handler.ts", &handler);
    }

    /// 1,900 event-type branches in one handler: each walked the whole
    /// handler for names bound to the event's object.
    #[test]
    fn py_event_branches_walk_within_the_budget() {
        let mut src = "import stripe\n\n\ndef handle(payload, sig):\n    \
                       event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n"
            .to_owned();
        for i in 0..1900 {
            let _ = write!(
                src,
                "    if event.type == 'charge.e{i}':\n        o = event.data.object\n        \
                 return o.amount\n"
            );
        }
        assert_walks_bounded(&stripe_index(), Language::Python, "branches.py", &src);
    }

    /// The step limit the walk tests lower the budget to.
    const WALK_LIMIT: u32 = 200_000;

    fn orders_index() -> OperationIndex {
        let spec = include_str!("../../tests/fixtures/openapi/orders/openapi.yaml");
        OperationIndex::from_document(
            &gitgo_spec::Document::parse(spec.as_bytes()).expect("spec parses"),
        )
    }

    /// `source` analysed with the step limit lowered to `limit`.
    fn analysed_within(
        index: &OperationIndex,
        language: Language,
        file: &str,
        source: &str,
        limit: u32,
    ) -> Collector {
        LIMIT.with(|l| l.set(limit));
        let found = analysed_with(index, language, file, source);
        LIMIT.with(|l| l.set(MAX_FOLLOW_STEPS));
        found
    }

    /// `build(n)` makes a file where each of many constructs asks one walk
    /// over about `n` nodes, the rest of the file costing a small part of
    /// [`WALK_LIMIT`]. At a tenth of `n` the file is analysed in full within
    /// the limit; at `n` the walk's charge stops it at the limit and marks
    /// it as analysed in part. Were the walk not charged, both would be
    /// analysed in full.
    fn assert_walk_charged(
        index: &OperationIndex,
        language: Language,
        file: &str,
        n: usize,
        build: impl Fn(usize) -> String,
    ) {
        for (size, stops) in [(n / 10, false), (n, true)] {
            let src = build(size);
            let started = std::time::Instant::now();
            let found = analysed_within(index, language, file, &src, WALK_LIMIT);
            let used = found.budget.used();
            println!(
                "{file} at {size}: {} bytes, {used} steps, partial {}, {} ms",
                src.len(),
                found.partial(),
                started.elapsed().as_millis()
            );
            assert_eq!(found.partial(), stops, "{file} at {size}: {used} steps");
            assert!(used <= WALK_LIMIT, "{file} at {size}: {used} steps");
        }
    }

    /// W3-A2: 200 spreads of an object holding an array of `n` numbers.
    /// Each visit looked at every element for an object to read, for one
    /// step; it is now charged per element.
    #[test]
    fn js_spread_arrays_are_charged_per_element() {
        assert_walk_charged(
            &OperationIndex::default(),
            Language::TypeScript,
            "arrays.ts",
            1500,
            |n| {
                format!(
                    "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
                     const o0 = {{ a: [{}] }};\nconst o1 = {{ {} }};\n\
                     stripe.customers.create(o1);\n",
                    vec!["1"; n].join(", "),
                    vec!["...o0"; 200].join(", ")
                )
            },
        );
    }

    /// W3-A2, Python: 200 `**` splats of a dict holding a list of `n`
    /// numbers.
    #[test]
    fn py_splat_lists_are_charged_per_element() {
        assert_walk_charged(
            &OperationIndex::default(),
            Language::Python,
            "lists.py",
            1500,
            |n| {
                format!(
                    "import stripe\n\nd0 = {{\"a\": [{}]}}\nd1 = {{{}}}\n\
                     stripe.Customer.create(**d1)\n",
                    vec!["1"; n].join(", "),
                    vec!["**d0"; 200].join(", ")
                )
            },
        );
    }

    /// W3-A3 `reads_type_of`: casts of an event's object in a module that
    /// never reads the event's type. Each cast walks the whole module for
    /// such a read.
    #[test]
    fn js_type_read_walks_are_charged() {
        assert_walk_charged(
            &stripe_index(),
            Language::TypeScript,
            "casts.ts",
            600,
            |n| {
                let mut src =
                    "import Stripe from 'stripe';\nconst event = JSON.parse('{}');\n".to_owned();
                src.push_str(&"(event.data.object as Stripe.Charge).id;\n".repeat(n));
                src
            },
        );
    }

    /// W3-A3 `const_value`: requests to a URL constant the module never
    /// declares. Each looks through every statement of the module for it.
    #[test]
    fn js_constant_lookups_are_charged() {
        assert_walk_charged(
            &orders_index(),
            Language::TypeScript,
            "consts.ts",
            1500,
            |n| "fetch(BASE);\n".repeat(n),
        );
    }

    /// W3-A3 `type_subject`: comparisons of a name that no `const { type }
    /// = ...` binds. Each looks through every statement of the module for
    /// one.
    #[test]
    fn js_type_subject_lookups_are_charged() {
        assert_walk_charged(
            &OperationIndex::default(),
            Language::TypeScript,
            "subjects.ts",
            1500,
            |n| {
                let mut src =
                    "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n".to_owned();
                src.push_str(&"t === 'a';\n".repeat(n));
                src
            },
        );
    }

    /// W3-A3 `returned_part`: requests in one function, each stored in a
    /// block of its own. For each, the whole function is searched for a
    /// `return` of the response.
    #[test]
    fn js_returned_part_walks_are_charged() {
        assert_walk_charged(
            &orders_index(),
            Language::TypeScript,
            "returns.ts",
            500,
            |n| {
                let request = "  { const r = await axios.get('https://orders.internal.example.com/v2/orders'); }\n";
                format!("export async function f() {{\n{}}}\n", request.repeat(n))
            },
        );
    }

    /// W3-A3 `parameter_in`: a wrapper of `n` parameters whose request body
    /// names `n` values. Each name is looked for among the parameters.
    #[test]
    fn js_body_parameter_lookups_are_charged() {
        assert_walk_charged(
            &orders_index(),
            Language::TypeScript,
            "wrapper.ts",
            1500,
            |n| {
                let params = (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
                format!(
                    "export async function f({}) {{\n  return axios.post(\
                 `https://orders.internal.example.com/v2/orders/${{p0}}`, [{}]);\n}}\n",
                    params.join(", "),
                    vec!["x"; n].join(", ")
                )
            },
        );
    }

    /// W3-A3 `event_object_reads`: event-type branches in one handler. For
    /// each, the handler is walked for names bound to the event's object.
    #[test]
    fn js_event_object_walks_are_charged() {
        assert_walk_charged(
            &stripe_index(),
            Language::TypeScript,
            "handler.ts",
            500,
            |n| {
                let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\
                           export function handle(body: string, sig: string) {\n  \
                           const event = stripe.webhooks.constructEvent(body, sig, 'whsec');\n"
                    .to_owned();
                for i in 0..n {
                    let _ = writeln!(
                        src,
                        "  if (event.type === 'charge.e{i}') {{ event.data.object.amount; }}"
                    );
                }
                src.push_str("}\n");
                src
            },
        );
    }

    /// W3-A3 `event_object_reads`, Python: the same branches.
    #[test]
    fn py_event_object_walks_are_charged() {
        assert_walk_charged(&stripe_index(), Language::Python, "branches.py", 500, |n| {
            let mut src = "import stripe\n\n\ndef handle(payload, sig):\n    \
                           event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n"
                .to_owned();
            for i in 0..n {
                let _ = write!(
                    src,
                    "    if event.type == 'charge.e{i}':\n        o = event.data.object\n        \
                     return o.amount\n"
                );
            }
            src
        });
    }

    /// W3-A3 `type_subject`, Python: comparisons of a name assigned the
    /// event's type `n` times. Each comparison looks at every assignment
    /// before it.
    #[test]
    fn py_type_subject_lookups_are_charged() {
        assert_walk_charged(
            &OperationIndex::default(),
            Language::Python,
            "subjects.py",
            900,
            |n| {
                let mut src =
                    "import stripe\n\nevent = stripe.Webhook.construct_event(b'', '', '')\n"
                        .to_owned();
                src.push_str(&"t = event.type\n".repeat(n));
                src.push_str(&"t == 'charge.succeeded'\n".repeat(n));
                src
            },
        );
    }

    /// Every fixture, the biggest included, stays two orders of magnitude
    /// inside the budget and is analysed in full.
    #[test]
    fn fixtures_stay_well_inside_the_budget() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read fixtures") {
                let path = entry.expect("fixture entry").path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut files = Vec::new();
        walk(&root, &mut files);
        let mut most = (0, String::new());
        let mut biggest = (0, 0, String::new());
        for path in files {
            let name = path.display().to_string();
            let Some(language) = Language::from_path(&name) else {
                continue;
            };
            // One fixture is not valid UTF-8 on purpose; scans read it lossily.
            let source =
                String::from_utf8_lossy(&std::fs::read(&path).expect("read fixture")).into_owned();
            let found = analysed(language, &name, &source);
            assert!(!found.partial(), "{name}");
            let used = found.budget.used();
            assert!(used <= MAX_FOLLOW_STEPS / 100, "{name}: {used} steps");
            most = most.max((used, name.clone()));
            biggest = biggest.max((source.len(), used, name));
        }
        println!(
            "most steps: {} ({}); biggest fixture: {} bytes, {} steps ({})",
            most.0, most.1, biggest.0, biggest.1, biggest.2
        );
        assert!(biggest.0 > 0, "no fixtures found");
    }
}
