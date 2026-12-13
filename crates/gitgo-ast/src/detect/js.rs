//! TypeScript, TSX and JavaScript detection.
//!
//! Bindings are scoped: every function (and the program) is a scope, and a
//! name resolves to its nearest declaration. A declaration holds an SDK
//! object when its value is a client constructor, an alias of another
//! binding, a member of one (`stripe.paymentIntents`), the result of a
//! function that returns one, a typed `: Stripe` parameter, an untyped
//! parameter every same-file caller passes a client to, or an import of
//! another repository module that exports one.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use gitgo_core::{
    FieldPath, FieldSegment, FieldUse, HttpMethod, Language, OperationRef, UsageKind,
};
use tree_sitter::Node;

use super::{
    Binding, Collector, Context, Export, Exports, Found, Handle, Modules, ObjectType, ReturnObject,
    TypeExport, join_path, normalize_relative, parent_dir, shopify_resource_operation,
    shopify_rest_operation, under,
};
use crate::graphql;
use crate::index::OperationIndex;
use crate::prefilter::Vendors;
use crate::source::{
    SourceFile, Tree, is_event_name, is_field, named_children, pluralize, preorder, prop,
    singularize,
};

mod http;

/// Keys of Stripe's per-request options object (`{ idempotencyKey }`), which
/// follows the params object and is not part of the request body.
const REQUEST_OPTION_KEYS: [&str; 8] = [
    "apiKey",
    "apiVersion",
    "idempotencyKey",
    "stripeAccount",
    "stripeContext",
    "maxNetworkRetries",
    "timeout",
    "host",
];

const FUNCTION_KINDS: [&str; 7] = [
    "function_declaration",
    "function_expression",
    "function",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
];

/// Expression wrappers that do not change the value inside them.
const TRANSPARENT: [&str; 5] = [
    "await_expression",
    "parenthesized_expression",
    "as_expression",
    "satisfies_expression",
    "non_null_expression",
];

/// Array methods whose callback receives one element as its first
/// parameter.
const ARRAY_ELEMENT_METHODS: [&str; 9] = [
    "map",
    "forEach",
    "filter",
    "find",
    "findLast",
    "some",
    "every",
    "flatMap",
    "findIndex",
];

/// A member chosen at run time (`stripe[resource]`) in a member chain.
const DYNAMIC_MEMBER: &str = "[]";

/// How deep alias chains (`const c = pi.charges; c.data`) are followed.
const MAX_ALIAS_DEPTH: u8 = 4;
/// How deep nested request objects are read.
const MAX_OBJECT_DEPTH: u8 = 12;
/// Rounds of binding propagation (aliases of aliases, clients passed on).
const BINDING_ROUNDS: usize = 4;
/// Directories above an importing file where `@/` and `~/` imports are
/// looked for. The alias root (`tsconfig.json` `baseUrl`, a package root)
/// is a few levels up in real projects; each level costs 33 candidate
/// paths per import, so a file 50 directories deep made 1,683 per `'@/x'`.
pub(super) const MAX_ALIAS_ASCENT: usize = 16;
/// The most event-type tests an `||` chain may join for the branch it
/// guards to be inferred. Each test in a chain climbs the whole chain, so
/// the work grows with the square of its length; handlers test a few
/// types, and a chain of hundreds is generated or hostile.
const MAX_TYPE_TESTS: usize = 64;

/// What inferring the branch one `||` chain of type tests guards may still
/// look at.
struct TypeTests<'a> {
    /// Tests left to look at, from [`MAX_TYPE_TESTS`].
    remaining: usize,
    /// Whether a bare name compared in the chain reads the subject's type,
    /// as `type` does after `const { type } = event`. Every test in one
    /// chain sits in the same scopes, so the answer holds for each use of
    /// the name, and finding it walks up the whole tree.
    names: HashMap<&'a str, bool>,
}

/// What a declared name holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decl {
    Client(Binding),
    /// `import * as lib from './lib'`, `const lib = require('./lib')`.
    Module(Arc<Exports>),
    /// A function declared in this file, by node id.
    Function(usize),
    /// An imported function that returns an SDK object.
    Factory(Binding),
    /// An imported function whose return type annotation names a Stripe object.
    ObjectFactory(ReturnObject),
    /// A verified Stripe webhook event: the result of
    /// `stripe.webhooks.constructEvent(...)`, or typed `Stripe.Event`.
    Event,
    /// Declared, value unknown: an untyped parameter, the result of an
    /// unresolved call, an import from a package this crate does not know.
    Unknown,
    /// Declared with a value or type that is not an SDK object.
    Other,
}

pub(super) fn detect(file: SourceFile<'_>, root: Node<'_>, cx: &Context<'_>, out: &mut Collector) {
    let mut js = Js::analyse(file, root, cx, out);
    js.report();
}

/// What the module exports that holds an SDK object.
pub(super) fn exports(file: SourceFile<'_>, root: Node<'_>, cx: &Context<'_>) -> Exports {
    let mut sink = Collector::new(Language::TypeScript);
    let js = Js::analyse(file, root, cx, &mut sink);
    js.exports()
}

struct Js<'a, 't, 'o> {
    file: SourceFile<'a>,
    root: Node<'t>,
    nodes: Vec<Node<'t>>,
    /// Parents and dead code, for walking up the tree.
    tree: Tree<'t>,
    /// Program-level type aliases and interfaces by name.
    type_declarations: HashMap<&'a str, Node<'t>>,
    vendors: Vendors,
    index: &'o OperationIndex,
    modules: &'o Modules,
    /// Local names that construct a Stripe client (`Stripe` from `import Stripe from 'stripe'`).
    stripe_ctors: HashSet<String>,
    /// Types imported by name from the Stripe package → the type they name
    /// (`Subscription` → `Stripe.Subscription` from
    /// `import type { Subscription } from 'stripe'`).
    stripe_types: HashMap<String, String>,
    /// Types imported from the repository's own modules that name Stripe
    /// objects.
    type_imports: HashMap<String, TypeExport>,
    /// Local names imported from Shopify packages → the name they export
    /// (`default` for a default import, `*` for a namespace).
    shopify_imports: HashMap<String, String>,
    /// Local names imported from Supabase packages (`@supabase/*`) → the name
    /// they export (`default` for a default import, `*` for a namespace).
    supabase_imports: HashMap<String, String>,
    /// Scope node id → declared names.
    scopes: HashMap<usize, HashMap<String, Decl>>,
    functions: HashMap<usize, Node<'t>>,
    /// `(class_body node id, method name)` → `method_definition` node id (excluding getters).
    class_methods: HashMap<(usize, String), usize>,
    /// Function node id → what it returns, when that is an SDK object.
    returns: HashMap<usize, Binding>,
    /// Function/method node id → Stripe object named by its return type annotation.
    object_returns: HashMap<usize, ReturnObject>,
    /// `this.x` members holding an SDK object.
    this_members: HashMap<String, Binding>,
    /// The file imports the Stripe SDK, directly or through a module.
    stripe_bound: bool,
    /// Functions that make a plain HTTP request built from their parameters.
    http: http::Wrappers<'t>,
    out: &'o mut Collector,
}

/// What a resolved Stripe object type refers to in the indexed OpenAPI spec.
enum StripeObjectTarget {
    /// A resource with a standalone retrieve endpoint (`GET /v1/subscriptions/{id}`).
    Operation(OperationRef),
    /// An embedded/expandable schema with no standalone retrieve endpoint
    /// (`Stripe.Discount`, `Stripe.InvoiceLineItem`).
    Schema,
}

impl StripeObjectTarget {
    fn into_operation(self) -> Option<OperationRef> {
        match self {
            Self::Operation(op) => Some(op),
            Self::Schema => None,
        }
    }
}

/// A member chain such as `this.stripe.paymentIntents.create`.
struct Chain<'a> {
    root: &'a str,
    props: Vec<&'a str>,
}

fn is_stripe_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["stripe", "stripeclient", "stripeapi", "stripesdk"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// A member of `@shopify/shopify-api`'s `ApiVersion` enum as the version it
/// names: `October24` is `2024-10`, `Unstable` is `unstable`.
fn shopify_api_version(member: &str) -> Option<String> {
    if member == "Unstable" {
        return Some("unstable".to_owned());
    }
    let (month, year) = [
        ("January", "01"),
        ("April", "04"),
        ("July", "07"),
        ("October", "10"),
    ]
    .into_iter()
    .find_map(|(name, month)| member.strip_prefix(name).map(|year| (month, year)))?;
    (year.len() == 2 && year.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("20{year}-{month}"))
}

fn unwrap_expr(mut node: Node<'_>) -> Node<'_> {
    while TRANSPARENT.contains(&node.kind()) {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .filter(|a| a.kind() == "arguments")
        .map(|a| {
            named_children(a)
                .into_iter()
                .filter(|n| n.kind() != "comment")
                .collect()
        })
        .unwrap_or_default()
}

fn is_call_function(tree: &Tree<'_>, node: Node<'_>) -> bool {
    tree.parent(node)
        .is_some_and(|p| p.kind() == "call_expression" && is_field(p, "function", node))
}

fn is_scope(node: Node<'_>) -> bool {
    node.kind() == "program" || FUNCTION_KINDS.contains(&node.kind())
}

/// The scope a declaration at `node` belongs to (never `node` itself).
fn scope_of<'t>(tree: &Tree<'t>, node: Node<'t>) -> Node<'t> {
    tree.scope_above(node, is_scope).unwrap_or(node)
}

/// `false`, `true`, `0` or `1` conditions, through parentheses.
fn constant_truth(condition: Node<'_>, src: &str) -> Option<bool> {
    let mut node = condition;
    while node.kind() == "parenthesized_expression" {
        node = node.named_child(0)?;
    }
    match node.kind() {
        "false" => Some(false),
        "true" => Some(true),
        "number" => match src.get(node.byte_range())? {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        },
        _ => None,
    }
}

/// Code that cannot run: after a `return`, `throw`, `break` or `continue` in
/// the same block, or under `if (false)` / `while (false)`. Stops at the
/// enclosing function, which may still be called.
fn is_dead<'t>(tree: &Tree<'t>, node: Node<'t>, src: &str) -> bool {
    tree.is_dead(node, |parent, current| {
        match parent.kind() {
            "statement_block" | "program" | "switch_case" | "switch_default" => {
                let after_exit = tree.after_exit(parent, current, |s| {
                    matches!(
                        s.kind(),
                        "return_statement"
                            | "throw_statement"
                            | "break_statement"
                            | "continue_statement"
                    )
                });
                if after_exit {
                    return Some(true);
                }
            }
            "if_statement" => {
                let truth = parent
                    .child_by_field_name("condition")
                    .and_then(|c| constant_truth(c, src));
                if (truth == Some(false) && is_field(parent, "consequence", current))
                    || (truth == Some(true) && is_field(parent, "alternative", current))
                {
                    return Some(true);
                }
            }
            "while_statement" => {
                let truth = parent
                    .child_by_field_name("condition")
                    .and_then(|c| constant_truth(c, src));
                if truth == Some(false) && is_field(parent, "body", current) {
                    return Some(true);
                }
            }
            _ => {}
        }
        FUNCTION_KINDS.contains(&parent.kind()).then_some(false)
    })
}

fn is_relative(spec: &str) -> bool {
    spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".."
}

/// Files an import specifier may name: `./stripe` → `stripe.ts`,
/// `stripe/index.ts`, ...; the path aliases `@/lib/stripe` and
/// `~/lib/stripe` are tried under each directory above the importing file,
/// nearest first, directly and under `src/` and `app/` (a package in a
/// monorepo, Next.js `src/`, Remix `app/`), up to [`MAX_ALIAS_ASCENT`]
/// directories up. Package imports name no repository file.
pub(super) fn module_candidates(from: &str, spec: &str) -> Vec<String> {
    let bases: Vec<String> = if is_relative(spec) {
        normalize_relative(&join_path(parent_dir(from), spec))
            .into_iter()
            .collect()
    } else if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
        let mut bases = Vec::new();
        let mut dir = parent_dir(from);
        for _ in 0..=MAX_ALIAS_ASCENT {
            for prefix in ["", "src", "app"] {
                let path = join_path(&join_path(dir, prefix), rest);
                if let Some(path) = normalize_relative(&path) {
                    bases.push(path);
                }
            }
            if dir.is_empty() {
                break;
            }
            dir = parent_dir(dir);
        }
        bases
    } else if let Some((name, rest)) = workspace_package(spec) {
        let mut bases = Vec::new();
        for dir in WORKSPACE_DIRS {
            for src in ["", "src"] {
                let root = join_path(&join_path(dir, name), src);
                let path = if rest.is_empty() {
                    join_path(&root, "index")
                } else {
                    join_path(&root, rest)
                };
                if let Some(path) = normalize_relative(&path) {
                    bases.push(path);
                }
            }
        }
        bases
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for base in bases {
        let stem = [".js", ".jsx", ".mjs", ".cjs"]
            .iter()
            .find_map(|ext| base.strip_suffix(ext))
            .unwrap_or(&base)
            .to_owned();
        if Language::from_path(&base).is_some() {
            out.push(base.clone());
        }
        for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
            out.push(format!("{stem}.{ext}"));
        }
        for ext in ["ts", "tsx", "js", "jsx"] {
            out.push(join_path(&stem, &format!("index.{ext}")));
        }
    }
    out.dedup();
    out
}

/// Where monorepos keep their workspace packages (npm, pnpm and Yarn
/// workspaces, Turborepo, Nx).
const WORKSPACE_DIRS: [&str; 5] = ["packages", "apps", "libs", "modules", "services"];

/// `@acme/lib/server/stripe` → (`lib`, `server/stripe`): a scoped package
/// import that may name a workspace package of this repository, which
/// monorepos usually keep at `packages/lib`. Only files that exist in the
/// repository are ever read, so a package from npm resolves to nothing.
pub(super) fn workspace_package(spec: &str) -> Option<(&str, &str)> {
    let rest = spec.strip_prefix('@')?;
    let (scope, rest) = rest.split_once('/')?;
    let (name, sub) = rest.split_once('/').unwrap_or((rest, ""));
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !s.starts_with('.')
    };
    (plain(scope) && plain(name)).then_some((name, sub))
}

fn is_stripe_module(module: &str) -> bool {
    module == "stripe" || module.starts_with("stripe/")
}

/// A Shopify package from npm: `@shopify/...`, or an unscoped package
/// named after Shopify (`shopify-api-node`). Path aliases (`~/shopify.server`,
/// `@/lib/shopify`) and other scopes (`@acme/shopify`) are the repository's
/// own modules.
fn is_shopify_package(module: &str) -> bool {
    if is_relative(module) || module.starts_with('~') {
        return false;
    }
    match module.strip_prefix('@') {
        Some(scoped) => scoped.starts_with("shopify/"),
        None => module.contains("shopify"),
    }
}

/// A Supabase package from npm: `@supabase/...` or `supabase`. Local path
/// aliases (`@/utils/supabase/server`, `./supabase`) name the repository's
/// own modules.
fn is_supabase_package(module: &str) -> bool {
    if is_relative(module) || module.starts_with('~') {
        return false;
    }
    match module.strip_prefix('@') {
        Some(scoped) => scoped.starts_with("supabase/"),
        None => module == "supabase" || module.starts_with("supabase/"),
    }
}

/// Exported Supabase client constructors across `@supabase/supabase-js`,
/// `@supabase/ssr`, and `@supabase/auth-helpers-*`.
fn is_supabase_factory_name(name: &str) -> bool {
    matches!(
        name,
        "createClient"
            | "createServerClient"
            | "createBrowserClient"
            | "createRouteHandlerClient"
            | "createMiddlewareClient"
            | "createServerComponentClient"
            | "createClientComponentClient"
            | "createPagesBrowserClient"
            | "createPagesServerClient"
    )
}

/// Supabase-specific SSR/auth-helper factory names that are unambiguous even
/// when imported from an unscanned local wrapper module.
fn is_unambiguous_supabase_factory(name: &str) -> bool {
    matches!(
        name,
        "createServerClient"
            | "createBrowserClient"
            | "createRouteHandlerClient"
            | "createMiddlewareClient"
            | "createServerComponentClient"
            | "createClientComponentClient"
            | "createPagesBrowserClient"
            | "createPagesServerClient"
    )
}

fn is_local_or_alias_specifier(module: &str) -> bool {
    is_relative(module) || module.starts_with("@/") || module.starts_with("~/")
}

fn is_supabase_local_module(module: &str) -> bool {
    is_local_or_alias_specifier(module) && module.to_ascii_lowercase().contains("supabase")
}

fn is_supabase_constant_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "config", "configs", "url", "urls", "key", "keys", "option", "options",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

fn is_local_supabase_factory(name: &str) -> bool {
    is_supabase_factory_name(name)
        || matches!(
            name,
            "createAdminClient"
                | "createServiceClient"
                | "createSupabaseClient"
                | "createSupabaseServerClient"
                | "createSupabaseBrowserClient"
                | "getSupabase"
                | "getSupabaseClient"
        )
}

fn unscanned_supabase_import(module: &str, name: &str) -> Decl {
    if !is_local_or_alias_specifier(module) {
        return Decl::Unknown;
    }
    if is_unambiguous_supabase_factory(name)
        || (is_supabase_local_module(module) && is_local_supabase_factory(name))
    {
        Decl::Factory(Binding::new(Handle::SupabaseClient))
    } else if is_supabase_local_module(module)
        && name.to_ascii_lowercase().contains("supabase")
        && !is_supabase_constant_name(name)
    {
        Decl::Client(Binding::new(Handle::SupabaseClient))
    } else {
        Decl::Unknown
    }
}

impl<'a, 't, 'o> Js<'a, 't, 'o> {
    fn analyse(
        file: SourceFile<'a>,
        root: Node<'t>,
        cx: &'o Context<'o>,
        out: &'o mut Collector,
    ) -> Self {
        let mut js = Js {
            file,
            root,
            nodes: preorder(root),
            tree: Tree::new(root),
            type_declarations: HashMap::new(),
            vendors: cx.vendors,
            index: cx.index,
            modules: cx.modules,
            stripe_ctors: HashSet::new(),
            stripe_types: HashMap::new(),
            type_imports: HashMap::new(),
            shopify_imports: HashMap::new(),
            supabase_imports: HashMap::new(),
            scopes: HashMap::new(),
            functions: HashMap::new(),
            class_methods: HashMap::new(),
            returns: HashMap::new(),
            object_returns: HashMap::new(),
            this_members: HashMap::new(),
            stripe_bound: false,
            http: http::Wrappers::default(),
            out,
        };
        js.find_type_declarations();
        let nodes = js.nodes.clone();
        for &node in &nodes {
            if node.kind() == "import_statement" {
                js.import(node);
            }
        }
        for &node in &nodes {
            js.declare(node);
        }
        js.collect_object_returns();
        for _ in 0..BINDING_ROUNDS {
            let mut changed = false;
            for &node in &nodes {
                changed |= js.classify(node);
            }
            if !changed {
                break;
            }
        }
        js
    }

    /// Spend `steps` of the file's budget for following values; false when
    /// it ran out and the follow should stop.
    fn step(&self, steps: usize) -> bool {
        self.out.budget.spend(steps)
    }

    /// Record a use of `path` at `node`; false, recording nothing, once the
    /// file has recorded or built as much as its budget allows.
    fn record(&self, out: &mut Vec<FieldUse>, path: FieldPath, node: Node<'t>) -> bool {
        if !self.out.budget.field(&path) {
            return false;
        }
        out.push(self.file.field(path, node));
        true
    }

    fn text(&self, node: Node<'t>) -> &'a str {
        self.file.text(node)
    }

    fn parent(&self, node: Node<'t>) -> Option<Node<'t>> {
        self.tree.parent(node)
    }

    // ---- declarations ----------------------------------------------------

    fn declare_in(&mut self, scope: Node<'t>, name: &str, decl: Decl) -> bool {
        let names = self.scopes.entry(scope.id()).or_default();
        if names.get(name) == Some(&decl) {
            return false;
        }
        names.insert(name.to_owned(), decl);
        true
    }

    /// The nearest declaration of `name` visible at `at`.
    fn lookup(&self, name: &str, at: Node<'t>) -> Option<&Decl> {
        self.lookup_scope(name, at).map(|(_, decl)| decl)
    }

    fn lookup_scope(&self, name: &str, at: Node<'t>) -> Option<(usize, &Decl)> {
        // From scope to scope: only scopes declare names.
        let mut node = if is_scope(at) {
            Some(at)
        } else {
            self.tree.scope_above(at, is_scope)
        };
        while let Some(n) = node {
            if let Some(decl) = self.scopes.get(&n.id()).and_then(|s| s.get(name)) {
                return Some((n.id(), decl));
            }
            node = self.tree.scope_above(n, is_scope);
        }
        None
    }

    fn load(&self, spec: &str) -> Option<Arc<Exports>> {
        let candidates = module_candidates(self.file.path, spec);
        if candidates.is_empty() {
            return None;
        }
        self.modules.load(&candidates)
    }

    fn export_decl(&mut self, export: Option<&Export>) -> Decl {
        match export {
            Some(Export::Value(binding)) => {
                if binding.handle == Handle::StripeClient {
                    self.stripe_bound = true;
                }
                Decl::Client(binding.clone())
            }
            Some(Export::Factory(binding)) => {
                if binding.handle == Handle::StripeClient {
                    self.stripe_bound = true;
                }
                Decl::Factory(binding.clone())
            }
            Some(Export::ObjectFactory(ret)) => {
                self.stripe_bound = true;
                Decl::ObjectFactory(ret.clone())
            }
            Some(Export::Type(_)) => Decl::Other,
            None => Decl::Unknown,
        }
    }

    fn import(&mut self, node: Node<'t>) {
        let module = node
            .child_by_field_name("source")
            .and_then(|s| self.file.string_value(s));
        let root = self.root;
        for child in named_children(node) {
            match child.kind() {
                "import_clause" => {
                    if let Some(module) = &module {
                        self.import_clause(child, module);
                    }
                }
                "import_require_clause" => {
                    // `import Stripe = require('stripe')`
                    let source = child
                        .child_by_field_name("source")
                        .and_then(|s| self.file.string_value(s));
                    if let Some(id) = named_children(child)
                        .into_iter()
                        .find(|n| n.kind() == "identifier")
                    {
                        let local = self.text(id);
                        if source.as_deref().is_some_and(is_stripe_module) {
                            self.stripe_ctors.insert(local.to_owned());
                            self.stripe_bound = true;
                        }
                        self.declare_in(root, local, Decl::Other);
                    }
                }
                _ => {}
            }
        }
    }

    fn import_clause(&mut self, clause: Node<'t>, module: &str) {
        let root = self.root;
        let stripe = is_stripe_module(module);
        let shopify = is_shopify_package(module);
        let supabase = is_supabase_package(module);
        if stripe {
            self.stripe_bound = true;
        }
        let exports = if stripe || shopify || supabase {
            None
        } else {
            self.load(module)
        };
        for part in named_children(clause) {
            match part.kind() {
                "identifier" => {
                    let local = self.text(part);
                    let decl = if stripe {
                        self.stripe_ctors.insert(local.to_owned());
                        Decl::Other
                    } else if shopify {
                        self.shopify_imports
                            .insert(local.to_owned(), "default".to_owned());
                        Decl::Other
                    } else if supabase {
                        self.supabase_imports
                            .insert(local.to_owned(), "default".to_owned());
                        Decl::Other
                    } else if let Some(exports) = &exports {
                        let export = exports.get("default").cloned();
                        self.export_decl(export.as_ref())
                    } else {
                        unscanned_supabase_import(module, local)
                    };
                    self.declare_in(root, local, decl);
                }
                "namespace_import" => {
                    let Some(id) = part.named_child(0) else {
                        continue;
                    };
                    let local = self.text(id);
                    let decl = if stripe {
                        self.stripe_ctors.insert(local.to_owned());
                        Decl::Other
                    } else if shopify {
                        self.shopify_imports
                            .insert(local.to_owned(), "*".to_owned());
                        Decl::Other
                    } else if supabase {
                        self.supabase_imports
                            .insert(local.to_owned(), "*".to_owned());
                        Decl::Other
                    } else {
                        exports.clone().map_or(Decl::Unknown, Decl::Module)
                    };
                    self.declare_in(root, local, decl);
                }
                "named_imports" => {
                    for spec in named_children(part) {
                        if spec.kind() != "import_specifier" {
                            continue;
                        }
                        let Some(name) = spec.child_by_field_name("name") else {
                            continue;
                        };
                        let local_node = spec.child_by_field_name("alias").unwrap_or(name);
                        let (imported, local) = (self.text(name), self.text(local_node));
                        let decl = if stripe {
                            if matches!(imported, "Stripe" | "default") {
                                self.stripe_ctors.insert(local.to_owned());
                            } else if imported.starts_with(|c: char| c.is_ascii_uppercase()) {
                                self.stripe_types
                                    .insert(local.to_owned(), format!("Stripe.{imported}"));
                            }
                            Decl::Other
                        } else if shopify {
                            self.shopify_imports
                                .insert(local.to_owned(), imported.to_owned());
                            Decl::Other
                        } else if supabase {
                            self.supabase_imports
                                .insert(local.to_owned(), imported.to_owned());
                            Decl::Other
                        } else if let Some(exports) = &exports {
                            let export = exports.get(imported).cloned();
                            if let Some(Export::Type(ty)) = &export {
                                self.type_imports.insert(local.to_owned(), ty.clone());
                            }
                            self.export_decl(export.as_ref())
                        } else {
                            unscanned_supabase_import(module, imported)
                        };
                        self.declare_in(root, local, decl);
                    }
                }
                _ => {}
            }
        }
    }

    /// `require('t')` → `x`.
    fn require_spec(&self, node: Node<'t>) -> Option<String> {
        if node.kind() != "call_expression" {
            return None;
        }
        let function = node.child_by_field_name("function")?;
        if function.kind() != "identifier" || self.text(function) != "require" {
            return None;
        }
        arguments(node)
            .first()
            .and_then(|a| self.file.string_value(*a))
    }

    /// `const x = require(spec)` or `const { a, b: c } = require(spec)`.
    fn require_binding(&mut self, pattern: Node<'t>, spec: &str, scope: Node<'t>) {
        if is_stripe_module(spec) {
            self.stripe_bound = true;
            if pattern.kind() == "identifier" {
                self.stripe_ctors.insert(self.text(pattern).to_owned());
            }
            for (_, local) in self.pattern_names(pattern) {
                if local == "Stripe" {
                    self.stripe_ctors.insert(local.to_owned());
                }
                self.declare_in(scope, local, Decl::Other);
            }
            return;
        }
        if is_shopify_package(spec) {
            for (imported, local) in self.pattern_names(pattern) {
                let imported = if pattern.kind() == "identifier" {
                    "default"
                } else {
                    imported
                };
                self.shopify_imports
                    .insert(local.to_owned(), imported.to_owned());
                self.declare_in(scope, local, Decl::Other);
            }
            return;
        }
        if is_supabase_package(spec) {
            for (imported, local) in self.pattern_names(pattern) {
                let imported = if pattern.kind() == "identifier" {
                    "*"
                } else {
                    imported
                };
                self.supabase_imports
                    .insert(local.to_owned(), imported.to_owned());
                self.declare_in(scope, local, Decl::Other);
            }
            return;
        }
        let exports = self.load(spec);
        if pattern.kind() == "identifier" {
            // Binds Stripe as a default import of the same module does.
            if let Some(Export::Value(b) | Export::Factory(b)) =
                exports.as_ref().and_then(|e| e.get("default"))
                && b.handle == Handle::StripeClient
            {
                self.stripe_bound = true;
            }
            let decl = exports.map_or(Decl::Unknown, Decl::Module);
            self.declare_in(scope, self.text(pattern), decl);
            return;
        }
        for (imported, local) in self.pattern_names(pattern) {
            let export = exports.as_ref().and_then(|e| e.get(imported)).cloned();
            let decl = self.export_decl(export.as_ref());
            self.declare_in(scope, local, decl);
        }
    }

    /// `(property, local)` pairs a pattern binds: `x` → `(x, x)`,
    /// `{ a, b: c }` → `(a, a), (b, c)`.
    fn pattern_names(&self, pattern: Node<'t>) -> Vec<(&'a str, &'a str)> {
        match pattern.kind() {
            "identifier" => {
                let name = self.text(pattern);
                vec![(name, name)]
            }
            "object_pattern" => named_children(pattern)
                .into_iter()
                .filter_map(|child| match child.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let name = self.text(child);
                        Some((name, name))
                    }
                    "object_assignment_pattern" => child
                        .child_by_field_name("left")
                        .map(|l| (self.text(l), self.text(l))),
                    "pair_pattern" => {
                        let key = child.child_by_field_name("key")?;
                        let mut value = child.child_by_field_name("value")?;
                        if value.kind() == "assignment_pattern" {
                            value = value.child_by_field_name("left")?;
                        }
                        (value.kind() == "identifier").then(|| (self.text(key), self.text(value)))
                    }
                    _ => None,
                })
                .collect(),
            "array_pattern" => named_children(pattern)
                .into_iter()
                .filter(|n| n.kind() == "identifier")
                .map(|n| (self.text(n), self.text(n)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Record every declared name with what is known before propagation.
    fn declare(&mut self, node: Node<'t>) {
        match node.kind() {
            "variable_declarator" => {
                let Some(name) = node.child_by_field_name("name") else {
                    return;
                };
                let scope = scope_of(&self.tree, node);
                let value = node.child_by_field_name("value").map(unwrap_expr);
                if let Some(spec) = value.and_then(|v| self.require_spec(v)) {
                    self.require_binding(name, &spec, scope);
                    return;
                }
                if name.kind() != "identifier" {
                    for (_, local) in self.pattern_names(name) {
                        self.declare_in(scope, local, Decl::Unknown);
                    }
                    return;
                }
                if node.child_by_field_name("type").is_some() {
                    let typed = self.typed_decl(node);
                    if matches!(typed, Decl::Event | Decl::Client(_)) {
                        self.declare_in(scope, self.text(name), typed);
                        return;
                    }
                }
                let decl = match value {
                    Some(v) if FUNCTION_KINDS.contains(&v.kind()) => {
                        self.functions.insert(v.id(), v);
                        Decl::Function(v.id())
                    }
                    Some(v)
                        if matches!(
                            v.kind(),
                            "object"
                                | "array"
                                | "string"
                                | "template_string"
                                | "number"
                                | "true"
                                | "false"
                                | "null"
                                | "class"
                                | "new_expression"
                        ) =>
                    {
                        Decl::Other
                    }
                    _ => Decl::Unknown,
                };
                self.declare_in(scope, self.text(name), decl);
            }
            "function_declaration" | "generator_function_declaration" => {
                self.functions.insert(node.id(), node);
                if let Some(name) = node.child_by_field_name("name") {
                    self.declare_in(
                        scope_of(&self.tree, node),
                        self.text(name),
                        Decl::Function(node.id()),
                    );
                }
                self.declare_parameters(node);
            }
            "class_declaration" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.declare_in(scope_of(&self.tree, node), self.text(name), Decl::Other);
                }
            }
            "catch_clause" => {
                if let Some(param) = node.child_by_field_name("parameter") {
                    let scope = scope_of(&self.tree, node);
                    for (_, local) in self.pattern_names(param) {
                        self.declare_in(scope, local, Decl::Other);
                    }
                }
            }
            kind if FUNCTION_KINDS.contains(&kind) => {
                self.functions.insert(node.id(), node);
                if kind == "method_definition"
                    && !is_getter(node)
                    && let Some(body) = self.parent(node).filter(|p| p.kind() == "class_body")
                    && let Some(name) = node.child_by_field_name("name")
                {
                    self.class_methods
                        .insert((body.id(), self.text(name).to_owned()), node.id());
                }
                self.declare_parameters(node);
            }
            _ => {}
        }
    }

    fn declare_parameters(&mut self, function: Node<'t>) {
        if let Some(param) = function.child_by_field_name("parameter") {
            self.declare_in(function, self.text(param), Decl::Unknown);
        }
        let Some(params) = function.child_by_field_name("parameters") else {
            return;
        };
        for param in named_children(params) {
            match param.kind() {
                "required_parameter" | "optional_parameter" => {
                    let Some(pattern) = param.child_by_field_name("pattern") else {
                        continue;
                    };
                    if pattern.kind() != "identifier" {
                        for (_, local) in self.pattern_names(pattern) {
                            self.declare_in(function, local, Decl::Unknown);
                        }
                        continue;
                    }
                    let name = self.text(pattern);
                    let decl = self.typed_decl(param);
                    if let Decl::Client(binding) = &decl
                        && named_children(param)
                            .iter()
                            .any(|c| c.kind() == "accessibility_modifier")
                    {
                        self.this_members
                            .insert(format!("this.{name}"), binding.clone());
                    }
                    self.declare_in(function, name, decl);
                }
                "identifier" => {
                    self.declare_in(function, self.text(param), Decl::Unknown);
                }
                "assignment_pattern" => {
                    if let Some(left) = param.child_by_field_name("left") {
                        for (_, local) in self.pattern_names(left) {
                            self.declare_in(function, local, Decl::Unknown);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// What a type annotation says a parameter or field holds.
    fn typed_decl(&self, node: Node<'t>) -> Decl {
        let Some(annotation) = node.child_by_field_name("type") else {
            return Decl::Unknown;
        };
        let text = self.text(annotation).trim_start_matches(':').trim();
        if matches!(text, "any" | "unknown") {
            return Decl::Unknown;
        }
        let non_null = single_non_nullish_type(text).unwrap_or(text);
        let (head, last) = non_null.rsplit_once('.').unwrap_or(("", non_null));
        if last.ends_with("Event") && self.stripe_ctors.contains(head) {
            return Decl::Event;
        }
        if self.stripe_ctors.contains(non_null)
            || (last == "Stripe" && self.stripe_ctors.contains(head))
        {
            return Decl::Client(Binding::new(Handle::StripeClient));
        }
        if last == "Stripe" && self.vendors.stripe {
            return Decl::Client(Binding::by_name(Handle::StripeClient));
        }
        if self.is_supabase_client_type(text) {
            return Decl::Client(Binding::new(Handle::SupabaseClient));
        }
        Decl::Other
    }

    fn is_supabase_client_type(&self, text: &str) -> bool {
        let mut parts = text
            .split('|')
            .map(str::trim)
            .filter(|p| !matches!(*p, "" | "null" | "undefined"));
        let Some(ty) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let base = ty.split('<').next().unwrap_or(ty).trim();
        let (head, last) = base.rsplit_once('.').unwrap_or(("", base));
        self.supabase_imports.get(base).map(String::as_str) == Some("SupabaseClient")
            || (last == "SupabaseClient"
                && (self.supabase_imports.get(head).map(String::as_str) == Some("*")
                    || self.vendors.supabase))
    }

    // ---- propagation -----------------------------------------------------

    /// Refine declarations from values; true when something changed.
    #[allow(clippy::too_many_lines, reason = "one arm per node kind")]
    fn classify(&mut self, node: Node<'t>) -> bool {
        match node.kind() {
            "variable_declarator" => {
                let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) else {
                    return false;
                };
                if name.kind() == "identifier" && self.is_event_source(value) {
                    return self.declare_in(
                        scope_of(&self.tree, node),
                        self.text(name),
                        Decl::Event,
                    );
                }
                let Some(binding) = self.value_binding(value) else {
                    return false;
                };
                let scope = scope_of(&self.tree, node);
                if name.kind() == "identifier" {
                    return self.declare_in(scope, self.text(name), Decl::Client(binding));
                }
                let mut changed = false;
                for (property, local) in self.pattern_names(name) {
                    changed |=
                        self.declare_in(scope, local, Decl::Client(binding.member([property])));
                }
                changed
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                if node.kind() == "augmented_assignment_expression" {
                    let op = node.child_by_field_name("operator").map(|o| self.text(o));
                    if !matches!(op, Some("??=" | "||=")) {
                        return false;
                    }
                }
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return false;
                };
                if left.kind() == "identifier" && self.is_event_source(right) {
                    let name = self.text(left);
                    let root_id = self.root.id();
                    let scope = self.lookup_scope(name, node).map_or(root_id, |(id, _)| id);
                    let names = self.scopes.entry(scope).or_default();
                    if names.get(name) == Some(&Decl::Event) {
                        return false;
                    }
                    names.insert(name.to_owned(), Decl::Event);
                    return true;
                }
                let Some(binding) = self.value_binding(right) else {
                    return false;
                };
                match left.kind() {
                    "member_expression" => {
                        let object = left.child_by_field_name("object");
                        let property = left.child_by_field_name("property");
                        match (object, property) {
                            (Some(o), Some(p)) if o.kind() == "this" => {
                                self.set_member(format!("this.{}", self.text(p)), binding)
                            }
                            _ => false,
                        }
                    }
                    "identifier" => {
                        let name = self.text(left);
                        let root_id = self.root.id();
                        let scope = self.lookup_scope(name, node).map_or(root_id, |(id, _)| id);
                        let names = self.scopes.entry(scope).or_default();
                        let decl = Decl::Client(binding);
                        if names.get(name) == Some(&decl) {
                            false
                        } else {
                            names.insert(name.to_owned(), decl);
                            true
                        }
                    }
                    _ => false,
                }
            }
            "public_field_definition" => {
                let Some(name) = node.child_by_field_name("name") else {
                    return false;
                };
                let key = format!("this.{}", self.text(name));
                let binding = match node.child_by_field_name("value") {
                    Some(value) => self.value_binding(value),
                    None => match self.typed_decl(node) {
                        Decl::Client(binding) => Some(binding),
                        _ => None,
                    },
                };
                binding.is_some_and(|b| self.set_member(key, b))
            }
            "call_expression" => self.propagate_arguments(node),
            kind if FUNCTION_KINDS.contains(&kind) => {
                let Some(binding) = self.returned_binding(node) else {
                    return false;
                };
                let mut changed = false;
                if kind == "method_definition"
                    && is_getter(node)
                    && let Some(name) = node.child_by_field_name("name")
                {
                    changed |=
                        self.set_member(format!("this.{}", self.text(name)), binding.clone());
                }
                if self.returns.get(&node.id()) != Some(&binding) {
                    self.returns.insert(node.id(), binding);
                    changed = true;
                }
                changed
            }
            _ => false,
        }
    }

    fn set_member(&mut self, key: String, binding: Binding) -> bool {
        if self.this_members.get(&key) == Some(&binding) {
            return false;
        }
        self.this_members.insert(key, binding);
        true
    }

    /// `charge(stripe, id)` calling a same-file `function charge(client, id)`:
    /// the untyped `client` parameter holds what the caller passes.
    fn propagate_arguments(&mut self, call: Node<'t>) -> bool {
        let Some(callee) = call.child_by_field_name("function") else {
            return false;
        };
        if callee.kind() != "identifier" {
            return false;
        }
        let Some(&Decl::Function(id)) = self.lookup(self.text(callee), call) else {
            return false;
        };
        let Some(&function) = self.functions.get(&id) else {
            return false;
        };
        let params = self.parameter_names(function);
        let mut changed = false;
        for (position, arg) in arguments(call).into_iter().enumerate() {
            let Some(Some(param)) = params.get(position) else {
                continue;
            };
            let Some(binding) = self.value_binding(arg) else {
                continue;
            };
            let current = self.scopes.get(&id).and_then(|s| s.get(*param));
            if matches!(current, Some(Decl::Unknown) | None) {
                changed |= self.declare_in(function, param, Decl::Client(binding));
            }
        }
        changed
    }

    /// Positional parameter names (`None` for patterns).
    fn parameter_names(&self, function: Node<'t>) -> Vec<Option<&'a str>> {
        if let Some(param) = function.child_by_field_name("parameter") {
            return vec![Some(self.text(param))];
        }
        let Some(params) = function.child_by_field_name("parameters") else {
            return Vec::new();
        };
        named_children(params)
            .into_iter()
            .filter(|p| p.kind() != "comment")
            .map(|p| {
                let target = p.child_by_field_name("pattern").unwrap_or(p);
                (target.kind() == "identifier").then(|| self.text(target))
            })
            .collect()
    }

    /// What a function returns, when it returns an SDK object.
    ///
    /// Ignores bare `return;` and `return null` / `return undefined`; rejects
    /// functions whose return branches disagree on handle/prefix or return a
    /// non-SDK literal.
    fn returned_binding(&self, function: Node<'t>) -> Option<Binding> {
        let body = function.child_by_field_name("body")?;
        if body.kind() != "statement_block" {
            return self.value_binding(body);
        }
        let mut found: Option<Binding> = None;
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            if node.kind() == "return_statement" {
                let Some(value) = node.named_child(0) else {
                    continue;
                };
                let value = unwrap_expr(value);
                if self.is_nullish(value) {
                    continue;
                }
                if let Some(binding) = self.value_binding(value) {
                    found = match found {
                        None => Some(binding),
                        Some(prev) => Some(merge_bindings(prev, &binding)?),
                    };
                } else if matches!(
                    value.kind(),
                    "string" | "template_string" | "number" | "true" | "false" | "object" | "array"
                ) {
                    return None;
                }
                continue;
            }
            for child in named_children(node) {
                if !FUNCTION_KINDS.contains(&child.kind()) {
                    stack.push(child);
                }
            }
        }
        found
    }

    fn is_nullish(&self, node: Node<'t>) -> bool {
        node.kind() == "null"
            || node.kind() == "undefined"
            || (node.kind() == "identifier" && self.text(node) == "undefined")
    }

    /// True when `right` is an assignment to `left` (e.g.
    /// `cached ?? (cached = new Stripe(key))` or
    /// `this.stripe || (this.stripe = new Stripe(key))`).
    fn same_lvalue_assigned(&self, left: Node<'t>, right: Node<'t>) -> bool {
        let right = unwrap_expr(right);
        if !matches!(
            right.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            return false;
        }
        let Some(target) = right.child_by_field_name("left").map(unwrap_expr) else {
            return false;
        };
        let left = unwrap_expr(left);
        matches!(left.kind(), "identifier" | "member_expression")
            && target.kind() == left.kind()
            && self.text(target) == self.text(left)
    }

    /// The nearest enclosing `class_body` around `node`, if any.
    fn enclosing_class_body(&self, node: Node<'t>) -> Option<Node<'t>> {
        std::iter::successors(self.parent(node), |n| self.parent(*n))
            .find(|n| n.kind() == "class_body")
    }

    /// The SDK object an expression evaluates to, if any.
    fn value_binding(&self, expr: Node<'t>) -> Option<Binding> {
        self.value_binding_in(expr, 0)
    }

    #[allow(clippy::too_many_lines, reason = "one arm per expression kind")]
    fn value_binding_in(&self, expr: Node<'t>, depth: u8) -> Option<Binding> {
        if depth > 8 {
            return None;
        }
        let expr = unwrap_expr(expr);
        match expr.kind() {
            "new_expression" => self.constructed(expr),
            "call_expression" => {
                if let Some(binding) = self.constructed(expr) {
                    return Some(binding);
                }
                let callee = unwrap_expr(expr.child_by_field_name("function")?);
                match callee.kind() {
                    "identifier" => match self.lookup(self.text(callee), expr)? {
                        Decl::Function(id) => self.returns.get(id).cloned(),
                        Decl::Factory(binding) => Some(binding.clone()),
                        _ => None,
                    },
                    "member_expression" => {
                        if let Some(builder) = self.supabase_builder_binding(expr, callee) {
                            return Some(builder);
                        }
                        if let (Some(object), Some(property)) = (
                            callee.child_by_field_name("object").map(unwrap_expr),
                            callee.child_by_field_name("property"),
                        ) {
                            if object.kind() == "this" {
                                let body = self.enclosing_class_body(expr)?;
                                let id = self
                                    .class_methods
                                    .get(&(body.id(), self.text(property).to_owned()))?;
                                return self.returns.get(id).cloned();
                            }
                            if let Some(spec) = self.require_spec(object) {
                                let method = self.text(property);
                                if let Some(exports) = self.load(&spec) {
                                    return match exports.get(method)? {
                                        Export::Factory(binding) => Some(binding.clone()),
                                        Export::Value(_)
                                        | Export::ObjectFactory(_)
                                        | Export::Type(_) => None,
                                    };
                                }
                                return match unscanned_supabase_import(&spec, method) {
                                    Decl::Factory(binding) => Some(binding),
                                    _ => None,
                                };
                            }
                        }
                        let chain = self.chain(callee)?;
                        if let Some(admin) = self.admin_context(&chain, expr) {
                            return Some(admin);
                        }
                        let [name] = chain.props.as_slice() else {
                            return None;
                        };
                        match self.lookup(chain.root, expr)? {
                            Decl::Module(exports) => match exports.get(*name)? {
                                Export::Factory(binding) => Some(binding.clone()),
                                Export::Value(_) | Export::ObjectFactory(_) | Export::Type(_) => {
                                    None
                                }
                            },
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            "identifier" => match self.lookup(self.text(expr), expr)? {
                Decl::Client(binding) => Some(binding.clone()),
                _ => None,
            },
            "member_expression" => {
                let chain = self.chain(expr)?;
                let (binding, start) = self.bound_receiver(&chain, expr)?;
                Some(binding.member(chain.props[start..].iter().copied()))
            }
            // `old ? stripeOld : stripeNew`, `key ? new Stripe(key) : null`:
            // both sides the same client, or one side null or undefined.
            "ternary_expression" => {
                let side = |field| {
                    let node = unwrap_expr(expr.child_by_field_name(field)?);
                    Some(if self.is_nullish(node) {
                        None
                    } else {
                        Some(self.value_binding_in(node, depth + 1)?)
                    })
                };
                match (side("consequence")?, side("alternative")?) {
                    (Some(a), Some(b)) => merge_bindings(a, &b),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    _ => None,
                }
            }
            // `stripeA ?? stripeB`, `stripeA || stripeB`,
            // `cached ?? (cached = new Stripe(key))`, `stripe ?? null`,
            // `globalForStripe.stripe ?? new Stripe(key)`: an untyped slot
            // falling back to a new client holds that client.
            "binary_expression" => {
                let op = expr.child_by_field_name("operator").map(|o| self.text(o));
                if !matches!(op, Some("??" | "||")) {
                    return None;
                }
                let left = unwrap_expr(expr.child_by_field_name("left")?);
                let right = unwrap_expr(expr.child_by_field_name("right")?);
                let lb = if self.is_nullish(left) {
                    None
                } else {
                    self.value_binding_in(left, depth + 1)
                };
                let rb = if self.is_nullish(right) {
                    None
                } else {
                    self.value_binding_in(right, depth + 1)
                };
                match (lb, rb) {
                    (Some(a), Some(b)) => merge_bindings(a, &b),
                    (Some(a), None) if self.is_nullish(right) => Some(a),
                    (None, Some(b))
                        if self.is_nullish(left)
                            || self.same_lvalue_assigned(left, right)
                            || (matches!(left.kind(), "identifier" | "member_expression")
                                && self.constructed(right).is_some()) =>
                    {
                        Some(b)
                    }
                    _ => None,
                }
            }
            "assignment_expression" => {
                let right = expr.child_by_field_name("right")?;
                self.value_binding_in(right, depth + 1)
            }
            "augmented_assignment_expression" => {
                let op = expr.child_by_field_name("operator").map(|o| self.text(o));
                if !matches!(op, Some("??=" | "||=")) {
                    return None;
                }
                let right = expr.child_by_field_name("right")?;
                self.value_binding_in(right, depth + 1)
            }
            _ => None,
        }
    }

    /// What client a `new ...(...)` or factory call constructs, if any.
    fn constructed(&self, node: Node<'t>) -> Option<Binding> {
        match node.kind() {
            "new_expression" => self.constructed_new(node),
            "call_expression" => self.constructed_call(node),
            _ => None,
        }
    }

    fn constructed_new(&self, node: Node<'t>) -> Option<Binding> {
        let ctor = node.child_by_field_name("constructor")?;
        match ctor.kind() {
            "identifier" => {
                let name = self.text(ctor);
                if self.stripe_ctors.contains(name) {
                    return Some(Binding::new(Handle::StripeClient));
                }
                if let Some(imported) = self.shopify_imports.get(name) {
                    return match imported.as_str() {
                        "RestClient" => Some(Binding::new(Handle::ShopifyRest)),
                        "GraphqlClient" | "StorefrontClient" => {
                            Some(Binding::new(Handle::ShopifyGraphql))
                        }
                        _ => None,
                    };
                }
                if self.supabase_imports.get(name).map(String::as_str) == Some("SupabaseClient") {
                    return Some(Binding::new(Handle::SupabaseClient));
                }
                let undeclared = matches!(self.lookup(name, node), None | Some(Decl::Unknown));
                (name == "Stripe" && self.vendors.stripe && undeclared)
                    .then(|| Binding::by_name(Handle::StripeClient))
            }
            "member_expression" => {
                let chain = self.chain(ctor)?;
                if self.stripe_ctors.contains(chain.root) && chain.props == ["Stripe"] {
                    return Some(Binding::new(Handle::StripeClient));
                }
                if self.supabase_imports.get(chain.root).map(String::as_str) == Some("*")
                    && chain.props == ["SupabaseClient"]
                {
                    return Some(Binding::new(Handle::SupabaseClient));
                }
                // Shopify.Clients.Rest from a default import (API v5).
                let (base, rest) = if self.shopify_imports.contains_key(chain.root) {
                    (Binding::new(Handle::ShopifyApi), &chain.props[..])
                } else {
                    let (binding, start) = self.bound_receiver(&chain, node)?;
                    (binding, &chain.props[start..])
                };
                if base.handle != Handle::ShopifyApi || !base.prefix.is_empty() {
                    return None;
                }
                let handle = match rest {
                    ["clients" | "Clients", "Rest"] => Handle::ShopifyRest,
                    ["clients" | "Clients", "Graphql" | "Storefront"] => Handle::ShopifyGraphql,
                    _ => return None,
                };
                Some(Binding {
                    handle,
                    prefix: Vec::new(),
                    name_only: base.name_only,
                })
            }
            _ => None,
        }
    }

    fn constructed_call(&self, node: Node<'t>) -> Option<Binding> {
        let function = node.child_by_field_name("function")?;
        if function.kind() == "call_expression" {
            // `require('stripe')(key)`
            return self
                .require_spec(function)
                .is_some_and(|m| is_stripe_module(&m))
                .then(|| Binding::new(Handle::StripeClient));
        }
        if function.kind() == "member_expression" {
            if let (Some(object), Some(property)) = (
                function.child_by_field_name("object").map(unwrap_expr),
                function.child_by_field_name("property"),
            ) && let Some(spec) = self.require_spec(object)
            {
                let method = self.text(property);
                if is_supabase_package(&spec) && is_supabase_factory_name(method) {
                    return Some(Binding::new(Handle::SupabaseClient));
                }
                if is_shopify_package(&spec) {
                    let handle = match method {
                        "shopifyApi" => Some(Handle::ShopifyApi),
                        "shopifyApp" => Some(Handle::ShopifyApp),
                        "createAdminRestApiClient" => Some(Handle::ShopifyRestAdmin),
                        "createAdminApiClient"
                        | "createStorefrontApiClient"
                        | "createGraphQLClient" => Some(Handle::ShopifyGraphql),
                        _ => None,
                    };
                    if let Some(handle) = handle {
                        return Some(Binding::new(handle));
                    }
                }
                if is_stripe_module(&spec) && matches!(method, "Stripe" | "default") {
                    return Some(Binding::new(Handle::StripeClient));
                }
                return None;
            }
            let chain = self.chain(function)?;
            if matches!(
                self.supabase_imports.get(chain.root).map(String::as_str),
                Some("*" | "default")
            ) && let [method] = chain.props.as_slice()
                && is_supabase_factory_name(method)
            {
                return Some(Binding::new(Handle::SupabaseClient));
            }
            return None;
        }
        if function.kind() != "identifier" {
            return None;
        }
        let name = self.text(function);
        if self.stripe_ctors.contains(name) {
            return Some(Binding::new(Handle::StripeClient));
        }
        if self
            .supabase_imports
            .get(name)
            .is_some_and(|imported| is_supabase_factory_name(imported))
        {
            return Some(Binding::new(Handle::SupabaseClient));
        }
        let handle = match self.shopify_imports.get(name)?.as_str() {
            "shopifyApi" => Handle::ShopifyApi,
            "shopifyApp" => Handle::ShopifyApp,
            "createAdminRestApiClient" => Handle::ShopifyRestAdmin,
            "createAdminApiClient" | "createStorefrontApiClient" | "createGraphQLClient" => {
                Handle::ShopifyGraphql
            }
            _ => return None,
        };
        Some(Binding::new(handle))
    }

    /// Intermediate Supabase builder calls that return a query, storage or
    /// realtime handle for the next chained method call.
    fn supabase_builder_binding(&self, call: Node<'t>, callee: Node<'t>) -> Option<Binding> {
        let last_prop = callee.child_by_field_name("property").map(|p| self.text(p));
        if !matches!(last_prop, Some("schema" | "from" | "channel" | "on")) {
            return None;
        }
        let (binding, props) = if let Some(chain) = self.chain(callee) {
            let (b, start) = self.bound_receiver(&chain, call)?;
            (b, chain.props[start..].to_vec())
        } else {
            self.call_receiver(callee)?
        };
        if binding.handle != Handle::SupabaseClient {
            return None;
        }
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(props.iter().copied())
            .collect();
        let prefix = match rest.as_slice() {
            ["schema"] => Vec::new(),
            ["from"] => {
                let table = arguments(call)
                    .first()
                    .and_then(|a| self.file.string_value(unwrap_expr(*a)))
                    .filter(|s| !s.is_empty());
                match table {
                    Some(table) => vec!["$from".to_owned(), table],
                    None => vec!["$from".to_owned()],
                }
            }
            ["storage", "from"] => vec!["$storage_bucket".to_owned()],
            ["channel"] | ["$channel", "on"] => vec!["$channel".to_owned()],
            _ => return None,
        };
        Some(Binding {
            handle: Handle::SupabaseClient,
            prefix,
            name_only: binding.name_only,
        })
    }

    /// The text of a plain string literal (`'paymentIntents'`), as a slice of
    /// the source.
    fn literal_text(&self, node: Node<'t>) -> Option<&'a str> {
        if !matches!(node.kind(), "string" | "template_string") {
            return None;
        }
        let parts = named_children(node);
        match parts.as_slice() {
            [] => Some(""),
            [fragment] if fragment.kind() == "string_fragment" => Some(self.text(*fragment)),
            _ => None,
        }
    }

    /// `stripe.webhooks.constructEvent(...)` (or `constructEventAsync`) on a
    /// client that traces back to the SDK.
    fn is_event_source(&self, expr: Node<'t>) -> bool {
        let expr = unwrap_expr(expr);
        if expr.kind() != "call_expression" {
            return false;
        }
        let Some(chain) = expr
            .child_by_field_name("function")
            .and_then(|f| self.chain(f))
        else {
            return false;
        };
        let Some((binding, start)) = self.bound_receiver(&chain, expr) else {
            return false;
        };
        if binding.handle != Handle::StripeClient || binding.name_only {
            return false;
        }
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(chain.props[start..].iter().copied())
            .collect();
        matches!(
            rest.as_slice(),
            ["webhooks", "constructEvent" | "constructEventAsync"]
        )
    }

    /// Remix `authenticate.admin(request)` (`authenticate` from a
    /// `shopifyApp(...)` result) → the Admin API context. Known by name only
    /// when `authenticate` comes from a module the scan cannot read and the
    /// file mentions Shopify.
    fn admin_context(&self, chain: &Chain<'_>, at: Node<'t>) -> Option<Binding> {
        let (base, start) = match self.bound_receiver(chain, at) {
            Some(found) => found,
            None if self.vendors.shopify
                && chain.root == "authenticate"
                && matches!(self.lookup(chain.root, at), None | Some(Decl::Unknown)) =>
            {
                (
                    Binding::by_name(Handle::ShopifyApp).member(["authenticate"]),
                    0,
                )
            }
            None => return None,
        };
        let full = base.member(chain.props[start..].iter().copied());
        (full.handle == Handle::ShopifyApp && full.prefix == ["authenticate", "admin"]).then(|| {
            Binding {
                handle: Handle::ShopifyAdmin,
                prefix: Vec::new(),
                name_only: base.name_only,
            }
        })
    }

    // ---- receivers -------------------------------------------------------

    fn chain(&self, node: Node<'t>) -> Option<Chain<'a>> {
        let (root, props) = self.members(node)?;
        matches!(root.kind(), "identifier" | "this").then(|| Chain {
            root: self.text(root),
            props,
        })
    }

    /// The members read off an expression, outermost last, and the
    /// expression they start from.
    fn members(&self, mut node: Node<'t>) -> Option<(Node<'t>, Vec<&'a str>)> {
        let mut props = Vec::new();
        loop {
            match node.kind() {
                "member_expression" => {
                    props.push(self.text(node.child_by_field_name("property")?));
                    node = node.child_by_field_name("object")?;
                }
                // `stripe['paymentIntents']` is a member; `stripe[resource]`
                // is a member chosen at run time, recorded as `[]`.
                "subscript_expression" => {
                    let index = node.child_by_field_name("index")?;
                    props.push(self.literal_text(index).unwrap_or(DYNAMIC_MEMBER));
                    node = node.child_by_field_name("object")?;
                }
                "await_expression" | "non_null_expression" | "parenthesized_expression" => {
                    node = node.named_child(0)?;
                }
                _ => break,
            }
        }
        props.reverse();
        Some((node, props))
    }

    /// `getStripe().subscriptions.retrieve`, `(old ? a : b).subscriptions.retrieve`,
    /// `(cached ??= new Stripe(k)).subscriptions.retrieve`, `this.getStripe().subscriptions.retrieve`:
    /// members read off any non-identifier/non-`this` expression that evaluates to a client.
    fn call_receiver(&self, function: Node<'t>) -> Option<(Binding, Vec<&'a str>)> {
        let (root, props) = self.members(function)?;
        if props.is_empty() || matches!(root.kind(), "identifier" | "this") {
            return None;
        }
        Some((self.value_binding(root)?, props))
    }

    /// The binding a chain starts from through declarations only, and where
    /// the remaining members begin in `props`.
    fn bound_receiver(&self, chain: &Chain<'_>, at: Node<'t>) -> Option<(Binding, usize)> {
        if chain.root == "this" {
            let first = chain.props.first()?;
            return self
                .this_members
                .get(&format!("this.{first}"))
                .map(|b| (b.clone(), 1));
        }
        match self.lookup(chain.root, at)? {
            Decl::Client(binding) => Some((binding.clone(), 0)),
            Decl::Module(exports) => {
                if let Some(Export::Value(binding)) =
                    chain.props.first().and_then(|first| exports.get(*first))
                {
                    return Some((binding.clone(), 1));
                }
                match exports.get("default") {
                    Some(Export::Value(binding)) => Some((binding.clone(), 0)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// [`Self::bound_receiver`], falling back to Stripe naming conventions
    /// (`stripe.customers.create` with no traceable `stripe`,
    /// `ctx.stripe.customers.create`) as a name-only match.
    fn receiver(&self, chain: &Chain<'_>, at: Node<'t>) -> Option<(Binding, usize)> {
        if let Some(found) = self.bound_receiver(chain, at) {
            return Some(found);
        }
        if !self.vendors.stripe {
            return None;
        }
        if chain.root != "this"
            && matches!(self.lookup(chain.root, at), None | Some(Decl::Unknown))
            && is_stripe_name(chain.root)
            && !self.stripe_ctors.contains(chain.root)
        {
            return Some((Binding::by_name(Handle::StripeClient), 0));
        }
        if matches!(
            self.lookup(chain.root, at),
            Some(Decl::Client(_) | Decl::Function(_) | Decl::Factory(_) | Decl::ObjectFactory(_))
        ) {
            return None;
        }
        chain
            .props
            .iter()
            .position(|name| is_stripe_name(name) && !self.stripe_ctors.contains(*name))
            .map(|i| (Binding::by_name(Handle::StripeClient), i + 1))
    }

    // ---- report ----------------------------------------------------------

    fn report(&mut self) {
        let nodes = std::mem::take(&mut self.nodes);
        // `const stripe = require('stripe')(key)`, as Stripe's Node samples
        // write it, binds Stripe too: their webhook handlers dispatch on
        // `event.type` in the same file.
        if !self.stripe_bound {
            self.stripe_bound = nodes.iter().any(|&node| {
                matches!(node.kind(), "new_expression" | "call_expression")
                    && self
                        .constructed(node)
                        .is_some_and(|b| b.handle == Handle::StripeClient && !b.name_only)
            });
        }
        if self.vendors.http {
            self.find_wrappers(&nodes);
        }
        for node in nodes {
            match node.kind() {
                "new_expression" | "call_expression" => {
                    if is_dead(&self.tree, node, self.file.src) {
                        continue;
                    }
                    if let Some(binding) = self.constructed(node) {
                        self.client_init(node, &binding);
                    } else if node.kind() == "call_expression" {
                        self.call(node);
                    }
                }
                "binary_expression" => {
                    if !is_dead(&self.tree, node, self.file.src) {
                        self.dispatch_comparison(node);
                    }
                }
                "switch_statement" => {
                    if !is_dead(&self.tree, node, self.file.src) {
                        self.dispatch_switch(node);
                    }
                }
                "required_parameter" | "optional_parameter" | "variable_declarator" => {
                    if !is_dead(&self.tree, node, self.file.src) {
                        self.typed_value(node);
                    }
                }
                "as_expression" | "type_assertion" if !is_dead(&self.tree, node, self.file.src) => {
                    self.cast_value(node);
                }
                _ => {}
            }
        }
    }

    // ---- values typed as Stripe objects ----------------------------------

    /// A parameter or variable the code types as a Stripe object
    /// (`subscription: Stripe.Subscription`), or a destructured option whose
    /// declared type names one (`{ subscription }: Options` where `Options`
    /// has `subscription: Stripe.Subscription`). Its reads are reads of that
    /// object as its retrieve call returns it, wherever the value came from.
    #[allow(clippy::too_many_lines, reason = "one arm per binding shape")]
    fn typed_value(&mut self, node: Node<'t>) {
        let (pattern, scope) = if node.kind() == "variable_declarator" {
            (
                node.child_by_field_name("name"),
                enclosing_scope(&self.tree, node),
            )
        } else {
            let Some(function) = self
                .parent(node)
                .and_then(|params| self.parent(params))
                .filter(|f| FUNCTION_KINDS.contains(&f.kind()))
            else {
                return;
            };
            (node.child_by_field_name("pattern"), function)
        };
        let (Some(pattern), Some(annotation)) = (pattern, node.child_by_field_name("type")) else {
            return;
        };
        // (where the name is bound, the name, the property of the value
        // that holds the object, the object type)
        let mut typed: Vec<(Node<'t>, &str, Option<String>, ObjectType)> = Vec::new();
        match pattern.kind() {
            "identifier" => {
                let name = self.text(pattern);
                if let Some(object) = self.object_type(self.text(annotation)) {
                    typed.push((pattern, name, None, object));
                } else {
                    // `props: Props` where `Props` has `invoice: Stripe.Invoice`.
                    for (member, object) in self.member_objects(annotation) {
                        typed.push((pattern, name, Some(member), object));
                    }
                }
            }
            "object_pattern" => {
                let members = self.member_objects(annotation);
                for child in named_children(pattern) {
                    let (key, local) = match child.kind() {
                        "shorthand_property_identifier_pattern" => (child, child),
                        "object_assignment_pattern" => {
                            let Some(left) = child.child_by_field_name("left") else {
                                continue;
                            };
                            (left, left)
                        }
                        "pair_pattern" => {
                            let (Some(key), Some(mut value)) = (
                                child.child_by_field_name("key"),
                                child.child_by_field_name("value"),
                            ) else {
                                continue;
                            };
                            if value.kind() == "assignment_pattern" {
                                let Some(left) = value.child_by_field_name("left") else {
                                    continue;
                                };
                                value = left;
                            }
                            if value.kind() != "identifier" {
                                continue;
                            }
                            (key, value)
                        }
                        _ => continue,
                    };
                    if let Some((_, object)) =
                        members.iter().find(|(name, _)| name == self.text(key))
                    {
                        typed.push((local, self.text(local), None, object.clone()));
                    }
                }
            }
            _ => {}
        }
        for (at, name, member, object) in typed {
            let Some(target) = self.resolve_stripe_object(&object.name) else {
                continue;
            };
            let mut reads = Vec::new();
            self.follow_alias(
                name,
                &FieldPath::root(),
                scope,
                at.end_byte(),
                &mut reads,
                1,
            );
            if let Some(member) = member {
                reads = under(reads, &FieldSegment::Property(member));
            }
            if object.array {
                reads = under(reads, &FieldSegment::Items);
            }
            if reads.is_empty() {
                continue;
            }
            let mut found = Found::new(
                "stripe",
                UsageKind::TypedValue,
                self.file.span(at),
                object.name,
            );
            found.operation = target.into_operation();
            found.response_fields = reads;
            self.out.push(found);
        }
    }

    /// A value cast to a Stripe object type: `(await res.json()) as
    /// Stripe.PaymentMethod`, `<Stripe.Invoice>x`. An event's object
    /// (`event.data.object as Stripe.Invoice`) is checked with its event type
    /// where the enclosing function reads that type; in a handler that gets
    /// the event from a `switch (event.type)` elsewhere, the cast is all
    /// there is.
    fn cast_value(&mut self, node: Node<'t>) {
        let children = named_children(node);
        let (expr, ty) = match node.kind() {
            "as_expression" => (children.first().copied(), children.last().copied()),
            _ => (children.last().copied(), children.first().copied()),
        };
        let (Some(expr), Some(ty)) = (expr, ty) else {
            return;
        };
        let ty = if ty.kind() == "type_arguments" {
            match ty.named_child(0) {
                Some(inner) => inner,
                None => return,
            }
        } else {
            ty
        };
        let Some(object) = self.object_type(self.text(ty)) else {
            return;
        };
        let Some(target) = self.resolve_stripe_object(&object.name) else {
            return;
        };
        // Checked last: it walks the enclosing functions.
        if let Some(subject) = self
            .text(unwrap_expr(expr))
            .trim_end()
            .strip_suffix(".data.object")
            && self.type_read_around(node, subject.trim_end())
        {
            return;
        }
        let mut outer = node;
        while let Some(parent) = self.parent(outer) {
            if matches!(
                parent.kind(),
                "parenthesized_expression" | "non_null_expression"
            ) {
                outer = parent;
            } else {
                break;
            }
        }
        let mut reads = Vec::new();
        self.follow_value(outer, &FieldPath::root(), &mut reads, 1);
        if object.array {
            reads = under(reads, &FieldSegment::Items);
        }
        if reads.is_empty() {
            return;
        }
        let mut found = Found::new(
            "stripe",
            UsageKind::TypedValue,
            self.file.span(node),
            object.name,
        );
        found.operation = target.into_operation();
        found.response_fields = reads;
        self.out.push(found);
    }

    /// The Stripe object type an annotation names: `Stripe.Subscription`,
    /// `Stripe.Checkout.Session`, `Stripe.Invoice | null`, the expandable
    /// `Stripe.Invoice | string` (a property read compiles only on the
    /// object), arrays of them
    /// (`Stripe.Invoice[]`, `Array<Stripe.Invoice>`), a type imported from
    /// the package (`Subscription` from `import type { Subscription } from
    /// 'stripe'`) and aliases of these declared in this file or imported
    /// from another. Events, generics and request parameter types are not
    /// objects read here.
    fn object_type(&self, annotation: &str) -> Option<ObjectType> {
        self.object_type_in(annotation, 0)
    }

    fn object_type_in(&self, annotation: &str, depth: u8) -> Option<ObjectType> {
        if depth > 3 {
            return None;
        }
        let text = annotation.trim_start_matches(':').trim();
        let mut parts = split_top_level(text, '|')
            .into_iter()
            .filter(|p| !matches!(*p, "" | "null" | "undefined" | "string"));
        let ty = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let ty = intersection_base(ty)?;
        let (ty, array) = array_element(ty);
        if let Some(name) = self.stripe_object_name(ty) {
            return Some(ObjectType { name, array });
        }
        if let Some(inner) = self.stripe_response_inner(ty) {
            let found = self.object_type_in(inner, depth + 1)?;
            if found.array && array {
                return None;
            }
            return Some(ObjectType {
                name: found.name,
                array: found.array || array,
            });
        }
        if let Some((generic, args)) = generic_args(ty) {
            // `Omit<Stripe.Subscription, "schedule">`, or a local/imported
            // `type Expanded<T, K> = Omit<T, K> & { … }` applied to one: a
            // read compiles only on the fields the object keeps.
            let first = *args.first()?;
            let keeps_first = KEEPS_FIELDS.contains(&generic)
                || self.generic_alias_keeps_first(generic)
                || self.type_imports.get(generic) == Some(&TypeExport::KeepsFirst);
            if !keeps_first {
                return None;
            }
            let found = self.object_type_in(first, depth + 1)?;
            if found.array && array {
                return None;
            }
            return Some(ObjectType {
                name: found.name,
                array: found.array || array,
            });
        }
        if !ty
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            return None;
        }
        let found = match self.local_type_value(ty) {
            Some(value) => self.object_type_in(value, depth + 1)?,
            None => match self.type_imports.get(ty)? {
                TypeExport::Object(object) => object.clone(),
                TypeExport::Members(_) | TypeExport::KeepsFirst => return None,
            },
        };
        if found.array && array {
            return None;
        }
        Some(ObjectType {
            name: found.name,
            array: found.array || array,
        })
    }

    /// The inner `T` of `Stripe.Response<T>` (or `Response<T>` imported from
    /// `'stripe'`), which preserves every field of `T`.
    fn stripe_response_inner<'s>(&self, ty: &'s str) -> Option<&'s str> {
        let (name, rest) = ty.split_once('<')?;
        let inner = rest.strip_suffix('>')?;
        let name = name.trim();
        let is_stripe_response = if let Some((head, tail)) = name.split_once('.') {
            tail == "Response"
                && (self.stripe_ctors.contains(head)
                    || (head == "Stripe" && (self.vendors.stripe || self.stripe_bound)))
        } else {
            self.stripe_types.get(name).map(String::as_str) == Some("Stripe.Response")
        };
        if !is_stripe_response {
            return None;
        }
        let args = split_top_level(inner, ',');
        (args.len() == 1).then(|| args[0])
    }

    /// Record return-type annotations of every function/method declared in this
    /// file that returns a Stripe object (directly or in a `Promise<...>`).
    fn collect_object_returns(&mut self) {
        let funcs: Vec<(usize, Node<'t>)> =
            self.functions.iter().map(|(&id, &n)| (id, n)).collect();
        for (id, func) in funcs {
            if let Some(ret) = self.return_object_type(func) {
                self.object_returns.insert(id, ret);
            }
        }
    }

    /// The Stripe object named by `function`'s return type annotation:
    /// `(): Stripe.Subscription`, `(): Promise<Stripe.Subscription | null>`,
    /// `(): Promise<Stripe.Response<Stripe.Invoice>>`.
    fn return_object_type(&self, function: Node<'t>) -> Option<ReturnObject> {
        let annotation = function.child_by_field_name("return_type")?;
        let text = self.text(annotation).trim_start_matches(':').trim();
        let non_null = single_non_nullish_type(text)?;
        if let Some((generic, args)) = generic_args(non_null)
            && matches!(generic, "Promise" | "PromiseLike")
            && let [inner] = args.as_slice()
        {
            return Some(ReturnObject {
                object: self.object_type(inner)?,
                promise: true,
            });
        }
        Some(ReturnObject {
            object: self.object_type(text)?,
            promise: false,
        })
    }

    /// Whether `type name<T, …> = …` is its first type parameter with some
    /// fields left out or retyped: `Omit<T, K> & { [P in K]: … }`, `T | null`,
    /// `T | string`, etc.
    fn generic_alias_keeps_first(&self, name: &str) -> bool {
        let Some(declaration) = self
            .type_declaration(name)
            .filter(|d| d.kind() == "type_alias_declaration")
        else {
            return false;
        };
        self.generic_alias_keeps_first_decl(declaration, 0)
    }

    fn generic_alias_keeps_first_decl(&self, declaration: Node<'t>, depth: u8) -> bool {
        if depth > 3 {
            return false;
        }
        let param = declaration
            .child_by_field_name("type_parameters")
            .and_then(|params| named_children(params).into_iter().next())
            .and_then(|param| param.child_by_field_name("name"));
        let Some(value) = declaration.child_by_field_name("value") else {
            return false;
        };
        param.is_some_and(|param| self.keeps_param(self.text(value), self.text(param), depth))
    }

    fn keeps_param(&self, value: &str, param: &str, depth: u8) -> bool {
        if depth > 3 {
            return false;
        }
        let mut parts = split_top_level(value, '|')
            .into_iter()
            .filter(|p| !matches!(*p, "" | "null" | "undefined" | "string"));
        let Some(ty) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let Some(base) = intersection_base(ty) else {
            return false;
        };
        if base == param {
            return true;
        }
        if let Some(inner) = self.stripe_response_inner(base) {
            return self.keeps_param(inner, param, depth + 1);
        }
        generic_args(base).is_some_and(|(generic, args)| {
            let keeps = KEEPS_FIELDS.contains(&generic)
                || self.type_imports.get(generic) == Some(&TypeExport::KeepsFirst)
                || self
                    .type_declaration(generic)
                    .filter(|d| d.kind() == "type_alias_declaration")
                    .is_some_and(|d| self.generic_alias_keeps_first_decl(d, depth + 1));
            keeps
                && args
                    .first()
                    .is_some_and(|a| self.keeps_param(a, param, depth + 1))
        })
    }

    /// `Stripe.Subscription` for one type name: `Stripe.X` through the
    /// package's default import, or a name imported from the package.
    fn stripe_object_name(&self, ty: &str) -> Option<String> {
        let (head, rest) = match ty.split_once('.') {
            Some((head, rest)) => (head, Some(rest)),
            None => (ty, None),
        };
        let full = if let Some(imported) = self.stripe_types.get(head) {
            match rest {
                Some(rest) => format!("{imported}.{rest}"),
                None => imported.clone(),
            }
        } else {
            let known = self.stripe_ctors.contains(head)
                || (head == "Stripe" && (self.vendors.stripe || self.stripe_bound));
            if !known {
                return None;
            }
            format!("Stripe.{}", rest?)
        };
        let rest = full.strip_prefix("Stripe.")?;
        let plain = rest.split('.').all(|s| {
            s.starts_with(|c: char| c.is_ascii_uppercase())
                && s.chars().all(|c| c.is_ascii_alphanumeric())
        });
        if !plain || rest.ends_with("Event") || rest.ends_with("Params") {
            return None;
        }
        Some(full)
    }

    /// The properties of an annotation's object type that are Stripe
    /// objects: an inline `{ a: T }`, a type alias or interface declared in
    /// this file, or one imported from another module of the repository.
    fn member_objects(&self, annotation: Node<'t>) -> Vec<(String, ObjectType)> {
        let local: Vec<(String, ObjectType)> = self
            .type_members(annotation)
            .into_iter()
            .filter_map(|(name, ty)| Some((name.to_owned(), self.object_type(ty)?)))
            .collect();
        if !local.is_empty() {
            return local;
        }
        let Some(ty) = named_children(annotation)
            .into_iter()
            .next()
            .filter(|t| t.kind() == "type_identifier")
        else {
            return Vec::new();
        };
        match self.type_imports.get(self.text(ty)) {
            Some(TypeExport::Members(members)) => members.clone(),
            _ => Vec::new(),
        }
    }

    /// A program-level type alias or interface named `name`, also when
    /// exported.
    fn type_declaration(&self, name: &str) -> Option<Node<'t>> {
        self.type_declarations.get(name).copied()
    }

    /// Every program-level type alias and interface by name, the first of
    /// each name: looked up per annotation, so the program is read once.
    fn find_type_declarations(&mut self) {
        for statement in named_children(self.root) {
            let declaration = if statement.kind() == "export_statement" {
                match statement.child_by_field_name("declaration") {
                    Some(declaration) => declaration,
                    None => continue,
                }
            } else {
                statement
            };
            if !matches!(
                declaration.kind(),
                "type_alias_declaration" | "interface_declaration"
            ) {
                continue;
            }
            if let Some(name) = declaration.child_by_field_name("name") {
                self.type_declarations
                    .entry(self.file.text(name))
                    .or_insert(declaration);
            }
        }
    }

    /// The text of `type name = …` when it is not an object type literal.
    fn local_type_value(&self, name: &str) -> Option<&'a str> {
        let declaration = self.type_declaration(name)?;
        let value = declaration.child_by_field_name("value")?;
        (value.kind() != "object_type").then(|| self.text(value))
    }

    /// What a type declaration exports about Stripe objects.
    fn type_export(&self, declaration: Node<'t>) -> Option<TypeExport> {
        if declaration.kind() == "type_alias_declaration" {
            if declaration.child_by_field_name("type_parameters").is_some() {
                return self
                    .generic_alias_keeps_first_decl(declaration, 0)
                    .then_some(TypeExport::KeepsFirst);
            }
            if let Some(value) = declaration.child_by_field_name("value")
                && value.kind() != "object_type"
            {
                return self.object_type(self.text(value)).map(TypeExport::Object);
            }
        }
        let body = declaration
            .child_by_field_name("value")
            .or_else(|| declaration.child_by_field_name("body"))
            .filter(|b| matches!(b.kind(), "object_type" | "interface_body"))?;
        let members: Vec<(String, ObjectType)> = named_children(body)
            .into_iter()
            .filter(|m| m.kind() == "property_signature")
            .filter_map(|m| {
                let name = m.child_by_field_name("name")?;
                let ty = m.child_by_field_name("type")?;
                Some((self.text(name).to_owned(), self.object_type(self.text(ty))?))
            })
            .collect();
        (!members.is_empty()).then_some(TypeExport::Members(members))
    }

    /// The retrieve operation of a Stripe object type when the indexed spec
    /// defines one, or [`StripeObjectTarget::Schema`] when the type is an
    /// embedded/expandable schema with no standalone retrieve endpoint.
    fn resolve_stripe_object(&self, object: &str) -> Option<StripeObjectTarget> {
        if let Some(op) = self.object_operation(object) {
            return Some(StripeObjectTarget::Operation(op));
        }
        self.index
            .resolve_stripe_schema(object)
            .map(|_| StripeObjectTarget::Schema)
    }

    /// The retrieve operation of a Stripe object type, which the indexed
    /// spec must define: `Stripe.Subscription` → `GET
    /// /v1/subscriptions/{id}`. Nested types that are not resources
    /// (`Stripe.Subscription.Status`) resolve to nothing.
    fn object_operation(&self, object: &str) -> Option<OperationRef> {
        if self.index.is_empty() {
            return None;
        }
        let segments: Vec<String> = object
            .strip_prefix("Stripe.")?
            .split('.')
            .map(|s| {
                let mut chars = s.chars();
                chars.next().map_or_else(String::new, |c| {
                    c.to_ascii_lowercase().to_string() + chars.as_str()
                })
            })
            .collect();
        let (last, namespaces) = segments.split_last()?;
        let mut sdk_path = namespaces.join(".");
        if !sdk_path.is_empty() {
            sdk_path.push('.');
        }
        sdk_path.push_str(&pluralize(last));
        sdk_path.push_str(".retrieve");
        self.index.resolve_stripe(&sdk_path)
    }

    /// Property names and type texts of the object type an annotation
    /// names: an inline `{ a: T }`, or a type alias or interface declared
    /// at the top of this file.
    fn type_members(&self, annotation: Node<'t>) -> Vec<(&'a str, &'a str)> {
        let Some(ty) = named_children(annotation).into_iter().next() else {
            return Vec::new();
        };
        let body = match ty.kind() {
            "object_type" => Some(ty),
            "type_identifier" => self
                .type_declaration(self.text(ty))
                .and_then(|declaration| {
                    declaration
                        .child_by_field_name("value")
                        .or_else(|| declaration.child_by_field_name("body"))
                        .filter(|b| matches!(b.kind(), "object_type" | "interface_body"))
                }),
            _ => None,
        };
        let Some(body) = body else {
            return Vec::new();
        };
        named_children(body)
            .into_iter()
            .filter(|m| m.kind() == "property_signature")
            .filter_map(|m| {
                let name = m.child_by_field_name("name")?;
                let ty = m.child_by_field_name("type")?;
                Some((self.text(name), self.text(ty)))
            })
            .collect()
    }

    fn client_init(&mut self, node: Node<'t>, binding: &Binding) {
        let sdk_path = match node.kind() {
            "new_expression" => node.child_by_field_name("constructor"),
            _ => node.child_by_field_name("function"),
        }
        .map(|n| self.text(n).to_owned())
        .unwrap_or_default();
        let vendor = binding.handle.vendor();
        let mut found = Found::new(
            vendor,
            UsageKind::ClientInit,
            self.file.span(node),
            sdk_path,
        );
        found.name_only = binding.name_only;
        let args = arguments(node);
        let config_at = usize::from(binding.handle == Handle::StripeClient);
        let mut pin = None;
        if vendor != "supabase"
            && let Some(config) = args.get(config_at).and_then(|a| self.object_of(*a))
        {
            self.object_fields(config, &FieldPath::root(), &mut found.arguments, 0);
            pin = self.string_pair(config, "apiVersion").or_else(|| {
                if vendor == "shopify" {
                    self.shopify_version_member(config)
                } else {
                    None
                }
            });
        }
        self.out.push(found);
        if let Some((literal, version)) = pin {
            self.version_pin(vendor, literal, version, binding.name_only);
        }
    }

    fn version_pin(
        &mut self,
        vendor: &'static str,
        literal: Node<'t>,
        version: String,
        name_only: bool,
    ) {
        let mut found = Found::new(
            vendor,
            UsageKind::VersionPin,
            self.file.span(literal),
            version,
        );
        found.name_only = name_only;
        self.out.push(found);
    }

    fn call(&mut self, call: Node<'t>) {
        let Some(function) = call.child_by_field_name("function") else {
            return;
        };
        if self.vendors.http {
            self.http_call(call);
        }
        if function.kind() == "identifier" && self.text(function) == "fetch" {
            if self.vendors.stripe {
                self.raw_fetch(call);
            }
            return;
        }
        let (binding, props) = if let Some(chain) = self.chain(function) {
            let Some((binding, start)) = self.receiver(&chain, call) else {
                self.object_factory_call(call, function);
                return;
            };
            (binding, chain.props[start..].to_vec())
        } else if let Some(found) = self.call_receiver(function) {
            found
        } else {
            self.object_factory_call(call, function);
            return;
        };
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(props.iter().copied())
            .collect();
        match binding.handle {
            Handle::StripeClient => self.stripe_call(call, &rest, binding.name_only),
            Handle::ShopifyRest | Handle::ShopifyRestAdmin => {
                self.shopify_rest_call(call, &rest, binding.handle, binding.name_only);
            }
            Handle::ShopifyGraphql => {
                if let [method @ ("query" | "request")] = rest.as_slice() {
                    let mut found = Found::new(
                        "shopify",
                        UsageKind::Call,
                        self.file.span(call),
                        (*method).to_owned(),
                    );
                    found.name_only = binding.name_only;
                    self.graphql_call(call, *method == "query", &mut found);
                    self.out.push(found);
                }
            }
            Handle::ShopifyAdmin => self.shopify_admin_call(call, &rest, binding.name_only),
            Handle::SupabaseClient => self.supabase_call(call, &rest, binding.name_only),
            Handle::ShopifyApi
            | Handle::ShopifyApp
            | Handle::StripeModule
            | Handle::ShopifyModule
            | Handle::SupabaseModule => {}
        }
    }

    /// A call to a local function, `this.<method>()`, or imported helper whose
    /// declared return type is a Stripe object (`Promise<Stripe.Subscription>`,
    /// `Stripe.Discount`, etc.): record reads from the returned value.
    fn object_factory_call(&mut self, call: Node<'t>, function: Node<'t>) {
        let callee = unwrap_expr(function);
        let ret = match callee.kind() {
            "identifier" => match self.lookup(self.text(callee), call) {
                Some(Decl::Function(id)) => self.object_returns.get(id).cloned(),
                Some(Decl::ObjectFactory(ret)) => Some(ret.clone()),
                _ => None,
            },
            "member_expression" => {
                if let (Some(object), Some(property)) = (
                    callee.child_by_field_name("object").map(unwrap_expr),
                    callee.child_by_field_name("property"),
                ) && object.kind() == "this"
                {
                    self.enclosing_class_body(call).and_then(|body| {
                        let id = self
                            .class_methods
                            .get(&(body.id(), self.text(property).to_owned()))?;
                        self.object_returns.get(id).cloned()
                    })
                } else if let Some(chain) = self.chain(callee)
                    && let [name] = chain.props.as_slice()
                    && let Some(Decl::Module(exports)) = self.lookup(chain.root, call)
                {
                    match exports.get(*name) {
                        Some(Export::ObjectFactory(ret)) => Some(ret.clone()),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        let Some(ret) = ret else {
            return;
        };
        let Some(target) = self.resolve_stripe_object(&ret.object.name) else {
            return;
        };
        let mut reads = self.call_response_fields(call, ret.promise);
        if ret.object.array {
            reads = under(reads, &FieldSegment::Items);
        }
        if reads.is_empty() {
            return;
        }
        let mut found = Found::new(
            "stripe",
            UsageKind::TypedValue,
            self.file.span(call),
            ret.object.name,
        );
        found.operation = target.into_operation();
        found.response_fields = reads;
        self.out.push(found);
    }

    // ---- exports ---------------------------------------------------------

    fn exports(&self) -> Exports {
        let mut out = Exports::new();
        for statement in named_children(self.root) {
            match statement.kind() {
                "export_statement" => self.export_statement(statement, &mut out),
                "expression_statement" => {
                    if let Some(assignment) = statement
                        .named_child(0)
                        .filter(|n| n.kind() == "assignment_expression")
                    {
                        self.commonjs_export(assignment, &mut out);
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn function_export(&self, id: usize) -> Option<Export> {
        self.returns
            .get(&id)
            .cloned()
            .map(Export::Factory)
            .or_else(|| {
                self.object_returns
                    .get(&id)
                    .cloned()
                    .map(Export::ObjectFactory)
            })
            .or_else(|| {
                let function = *self.functions.get(&id)?;
                self.inferred_object_return(function)
                    .map(Export::ObjectFactory)
            })
    }

    /// What a function with no return type annotation returns when every
    /// value it returns is one Stripe SDK call: `return
    /// stripe.subscriptions.retrieve(id)` is `Promise<Stripe.Subscription>`.
    /// Only for exports: callers in this file are followed from the SDK
    /// call itself ([`Self::follow_returned`]).
    fn inferred_object_return(&self, function: Node<'t>) -> Option<ReturnObject> {
        if function.child_by_field_name("return_type").is_some() {
            return None;
        }
        let body = function.child_by_field_name("body")?;
        let mut values = Vec::new();
        // `const s = await stripe...; return s`: names this function
        // declares, with the value when declared once with `const`.
        let mut locals: HashMap<&str, Option<Node<'t>>> = HashMap::new();
        // A parameter of the same name makes the name unknown.
        let params = function
            .child_by_field_name("parameters")
            .map(named_children)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| p.child_by_field_name("pattern"))
            .chain(function.child_by_field_name("parameter"));
        for pattern in params {
            for (_, local) in self.pattern_names(pattern) {
                locals.insert(local, None);
            }
        }
        if body.kind() == "statement_block" {
            let mut stack = vec![body];
            while let Some(node) = stack.pop() {
                if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
                    let is_const = node.child(0).is_some_and(|k| k.kind() == "const");
                    for declarator in named_children(node) {
                        let Some(name) = declarator.child_by_field_name("name") else {
                            continue;
                        };
                        let value = declarator.child_by_field_name("value");
                        let single = (is_const && name.kind() == "identifier")
                            .then_some(value)
                            .flatten();
                        for (_, local) in self.pattern_names(name) {
                            locals
                                .entry(local)
                                .and_modify(|v| *v = None)
                                .or_insert(single);
                        }
                    }
                }
                if node.kind() == "return_statement" {
                    if let Some(value) = node.named_child(0).map(unwrap_expr)
                        && !self.is_nullish(value)
                    {
                        values.push(value);
                    }
                    continue;
                }
                for child in named_children(node) {
                    if !FUNCTION_KINDS.contains(&child.kind()) {
                        stack.push(child);
                    }
                }
            }
        } else {
            values.push(unwrap_expr(body));
        }
        let mut name: Option<String> = None;
        for value in values {
            let value = if value.kind() == "identifier" {
                unwrap_expr((*locals.get(self.text(value))?)?)
            } else {
                value
            };
            let object = self.sdk_call_object(value)?;
            if name.as_ref().is_some_and(|prev| *prev != object) {
                return None;
            }
            name = Some(object);
        }
        Some(ReturnObject {
            object: ObjectType {
                name: name?,
                array: false,
            },
            promise: true,
        })
    }

    /// The Stripe object a `retrieve`, `create` or `update` call on a
    /// client this file declares or imports returns:
    /// `stripe.checkout.sessions.create(...)` → `Stripe.Checkout.Session`.
    /// Only when the spec's retrieve operation for that name is the one
    /// for the call's resource.
    fn sdk_call_object(&self, call: Node<'t>) -> Option<String> {
        if call.kind() != "call_expression" {
            return None;
        }
        let function = call.child_by_field_name("function")?;
        let (binding, props) = if let Some(chain) = self.chain(function) {
            let (binding, start) = self.bound_receiver(&chain, call)?;
            (binding, chain.props[start..].to_vec())
        } else {
            self.call_receiver(function)?
        };
        if binding.handle != Handle::StripeClient || binding.name_only {
            return None;
        }
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(props.iter().copied())
            .collect();
        let (method, resources) = rest.split_last()?;
        if !matches!(*method, "retrieve" | "create" | "update") {
            return None;
        }
        let (last, namespaces) = resources.split_last()?;
        let pascal = |word: &str| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |c| {
                c.to_ascii_uppercase().to_string() + chars.as_str()
            })
        };
        let mut name = String::from("Stripe");
        for part in namespaces
            .iter()
            .copied()
            .chain([singularize(last).as_str()])
        {
            name.push('.');
            name.push_str(&pascal(part));
        }
        let resource = self
            .index
            .resolve_stripe(&format!("{}.retrieve", resources.join(".")))?;
        let object = self.object_operation(&name)?;
        crate::index::same_operation(&resource, &object).then_some(name)
    }

    /// What a program-level name exports as.
    fn export_of_name(&self, name: &str) -> Option<Export> {
        match self.scopes.get(&self.root.id())?.get(name)? {
            Decl::Client(binding) => Some(Export::Value(binding.clone())),
            Decl::Factory(binding) => Some(Export::Factory(binding.clone())),
            Decl::ObjectFactory(ret) => Some(Export::ObjectFactory(ret.clone())),
            Decl::Function(id) => self.function_export(*id),
            _ => None,
        }
    }

    /// The export of an expression: a binding, or a function returning one.
    fn export_of_value(&self, value: Node<'t>) -> Option<Export> {
        let value = unwrap_expr(value);
        if value.kind() == "identifier" {
            return self.export_of_name(self.text(value));
        }
        if FUNCTION_KINDS.contains(&value.kind()) {
            return self.function_export(value.id());
        }
        self.value_binding(value).map(Export::Value)
    }

    fn export_statement(&self, statement: Node<'t>, out: &mut Exports) {
        let is_default = (0..statement.child_count())
            .filter_map(|i| statement.child(i))
            .any(|c| c.kind() == "default");
        let source = statement
            .child_by_field_name("source")
            .and_then(|s| self.file.string_value(s));
        if let Some(declaration) = statement.child_by_field_name("declaration") {
            match declaration.kind() {
                "lexical_declaration" | "variable_declaration" => {
                    for declarator in named_children(declaration) {
                        let Some(name) = declarator.child_by_field_name("name") else {
                            continue;
                        };
                        if name.kind() != "identifier" {
                            continue;
                        }
                        let name = self.text(name);
                        if let Some(export) = self.export_of_name(name) {
                            out.insert(name.to_owned(), export);
                        }
                    }
                }
                "type_alias_declaration" | "interface_declaration" => {
                    if let (Some(name), Some(export)) = (
                        declaration.child_by_field_name("name"),
                        self.type_export(declaration),
                    ) {
                        out.insert(self.text(name).to_owned(), Export::Type(export));
                    }
                }
                _ => {
                    if let Some(export) = self.function_export(declaration.id()) {
                        if let Some(name) = declaration.child_by_field_name("name") {
                            out.insert(self.text(name).to_owned(), export.clone());
                        }
                        if is_default {
                            out.insert("default".to_owned(), export);
                        }
                    }
                }
            }
            return;
        }
        if let Some(value) = statement.child_by_field_name("value") {
            if let Some(export) = self.export_of_value(value) {
                out.insert("default".to_owned(), export);
            }
            return;
        }
        let from = source.as_deref().and_then(|s| self.load(s));
        let clause = named_children(statement)
            .into_iter()
            .find(|c| c.kind() == "export_clause");
        match (clause, &from) {
            (Some(clause), _) => {
                for spec in named_children(clause) {
                    if spec.kind() != "export_specifier" {
                        continue;
                    }
                    let Some(name) = spec.child_by_field_name("name") else {
                        continue;
                    };
                    let exported = spec.child_by_field_name("alias").unwrap_or(name);
                    let export = match (&from, source.is_some()) {
                        (Some(exports), _) => exports.get(self.text(name)).cloned(),
                        (None, false) => self.export_of_name(self.text(name)).or_else(|| {
                            self.type_declaration(self.text(name))
                                .and_then(|d| self.type_export(d))
                                .map(Export::Type)
                        }),
                        (None, true) => None,
                    };
                    if let Some(export) = export {
                        out.insert(self.text(exported).to_owned(), export);
                    }
                }
            }
            (None, Some(exports)) => {
                let namespaced = named_children(statement)
                    .iter()
                    .any(|c| c.kind() == "namespace_export");
                if !namespaced {
                    for (name, export) in exports.iter() {
                        if name != "default" {
                            out.entry(name.clone()).or_insert_with(|| export.clone());
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    /// `module.exports = x`, `module.exports = { a, b: c }`,
    /// `module.exports.a = x`, `exports.a = x`.
    fn commonjs_export(&self, assignment: Node<'t>, out: &mut Exports) {
        let (Some(left), Some(right)) = (
            assignment.child_by_field_name("left"),
            assignment.child_by_field_name("right"),
        ) else {
            return;
        };
        let target = self.text(left);
        if target == "module.exports" {
            let right = unwrap_expr(right);
            if right.kind() == "object" {
                for child in named_children(right) {
                    match child.kind() {
                        "shorthand_property_identifier" => {
                            let name = self.text(child);
                            if let Some(export) = self.export_of_name(name) {
                                out.insert(name.to_owned(), export);
                            }
                        }
                        "pair" => {
                            let (Some(key), Some(value)) = (
                                child.child_by_field_name("key"),
                                child.child_by_field_name("value"),
                            ) else {
                                continue;
                            };
                            if let (Some(name), Some(export)) =
                                (self.key_name(key), self.export_of_value(value))
                            {
                                out.insert(name, export);
                            }
                        }
                        _ => {}
                    }
                }
            } else if let Some(export) = self.export_of_value(right) {
                out.insert("default".to_owned(), export);
            }
            return;
        }
        let name = target
            .strip_prefix("module.exports.")
            .or_else(|| target.strip_prefix("exports."));
        if let (Some(name), Some(export)) = (name, self.export_of_value(right)) {
            out.insert(name.to_owned(), export);
        }
    }

    // ---- calls -----------------------------------------------------------

    fn stripe_call(&mut self, call: Node<'t>, rest: &[&str], name_only: bool) {
        let args = arguments(call);
        match rest {
            [
                "webhooks",
                method @ ("constructEvent" | "constructEventAsync"),
            ] => {
                let mut found = Found::new(
                    "stripe",
                    UsageKind::WebhookHandler,
                    self.file.span(call),
                    format!("webhooks.{method}"),
                );
                found.name_only = name_only;
                self.out.push(found);
            }
            ["rawRequest"] => {
                let mut found = Found::new(
                    "stripe",
                    UsageKind::Call,
                    self.file.span(call),
                    "rawRequest".to_owned(),
                );
                found.name_only = name_only;
                let method = args
                    .first()
                    .and_then(|a| self.file.string_value(*a))
                    .and_then(|m| m.parse::<HttpMethod>().ok());
                let path = args.get(1).and_then(|a| self.file.string_value(*a));
                match (method, path) {
                    (Some(method), Some(path)) => {
                        found.operation = Some(self.index.canonical(OperationRef { method, path }));
                    }
                    // A computed URL: keep the method, so a heuristic match
                    // only considers operations it could be.
                    (Some(method), None) => found.method = Some(method),
                    _ => {}
                }
                if let Some(params) = args.get(2).and_then(|a| self.object_of(*a)) {
                    self.object_fields(params, &FieldPath::root(), &mut found.arguments, 0);
                }
                found.response_fields = self.response_fields(call);
                self.out.push(found);
            }
            [first, _, ..]
                if !matches!(*first, "webhooks" | "errors" | "oauth")
                    && !first.starts_with(|c: char| c.is_ascii_uppercase()) =>
            {
                let sdk_path = rest.join(".");
                let mut found =
                    Found::new("stripe", UsageKind::Call, self.file.span(call), sdk_path);
                found.name_only = name_only;
                found.operation = self.index.resolve_stripe(&found.sdk_path);
                let pins = self.request_params(&args, &mut found.arguments);
                found.response_fields = self.response_fields(call);
                found.response_fields.extend(self.expanded_fields(&args));
                self.out.push(found);
                for (literal, version) in pins {
                    self.version_pin("stripe", literal, version, name_only);
                }
            }
            _ => {}
        }
    }

    /// `fetch('https://api.stripe.com/v1/...')`: a Stripe API call made
    /// without the SDK. The URL must be a string or template literal on the
    /// API host; `${...}` parts become path parameters. The method comes from
    /// a literal `method` option and defaults to GET. With a spec indexed, the
    /// path must be one it defines.
    fn raw_fetch(&mut self, call: Node<'t>) {
        let args = arguments(call);
        let Some(path) = args
            .first()
            .and_then(|a| self.stripe_api_path(unwrap_expr(*a)))
        else {
            return;
        };
        let options = args.get(1).and_then(|a| self.object_of(*a));
        let method = options
            .and_then(|o| self.string_pair(o, "method"))
            .map_or(Some(HttpMethod::Get), |(_, m)| m.parse::<HttpMethod>().ok());
        let Some(method) = method else {
            return;
        };
        let mut found = Found::new(
            "stripe",
            UsageKind::Call,
            self.file.span(call),
            format!("fetch {path}"),
        );
        let op = OperationRef { method, path };
        found.operation = if self.index.is_empty() {
            Some(op)
        } else {
            self.index
                .template(op.method, &op.path)
                .map(|template| OperationRef {
                    method: op.method,
                    path: template.to_owned(),
                })
        };
        found.response_fields = self.body_fields(call);
        self.out.push(found);
    }

    /// The API path of a literal URL on `api.stripe.com`, query removed.
    fn stripe_api_path(&self, node: Node<'t>) -> Option<String> {
        let url = match node.kind() {
            "string" => self.file.string_value(node)?,
            "template_string" => {
                let mut url = String::new();
                for part in named_children(node) {
                    match part.kind() {
                        "string_fragment" | "escape_sequence" => url.push_str(self.text(part)),
                        "template_substitution" => {
                            let name = part
                                .named_child(0)
                                .filter(|e| e.kind() == "identifier")
                                .map_or("param", |e| self.text(e));
                            url.push('{');
                            url.push_str(name);
                            url.push('}');
                        }
                        _ => return None,
                    }
                }
                url
            }
            _ => return None,
        };
        let path = url.strip_prefix("https://api.stripe.com")?;
        let path = path.split(['?', '#']).next().unwrap_or(path);
        (path.starts_with("/v1/") || path.starts_with("/v2/")).then(|| path.to_owned())
    }

    /// Fields read from a fetch response body: `(await res).json()` or
    /// `res.json()` on the variable the response is stored in.
    fn body_fields(&self, call: Node<'t>) -> Vec<FieldUse> {
        self.json_values(call)
            .into_iter()
            .flat_map(|json| self.response_fields(json))
            .collect()
    }

    /// Where a fetch call's response body is: each `res.json()` call on the
    /// response, and `fetch(...).then((r) => r.json())`.
    fn json_values(&self, call: Node<'t>) -> Vec<Node<'t>> {
        let mut expr = call;
        while let Some(parent) = self.parent(expr) {
            if TRANSPARENT.contains(&parent.kind()) {
                expr = parent;
            } else {
                break;
            }
        }
        let Some(parent) = self.parent(expr) else {
            return Vec::new();
        };
        let mut json_calls = Vec::new();
        if parent.kind() == "member_expression" && is_field(parent, "object", expr) {
            json_calls.extend(self.json_call(parent));
            json_calls.extend(self.then_json(parent));
        } else if parent.kind() == "variable_declarator" && is_field(parent, "value", expr) {
            let Some(name) = parent
                .child_by_field_name("name")
                .filter(|n| n.kind() == "identifier")
            else {
                return Vec::new();
            };
            let name = self.text(name);
            let scope = enclosing_scope(&self.tree, parent);
            if !self.step(scope.descendant_count()) {
                return Vec::new();
            }
            for node in preorder(scope) {
                let is_reference = node.kind() == "member_expression"
                    && node.start_byte() >= parent.end_byte()
                    && node
                        .child_by_field_name("object")
                        .is_some_and(|o| o.kind() == "identifier" && self.text(o) == name);
                if is_reference {
                    json_calls.extend(self.json_call(node));
                }
            }
        }
        json_calls
    }

    /// `<response>.then((r) => r.json())`: the `then` call, whose value is
    /// the body.
    fn then_json(&self, member: Node<'t>) -> Option<Node<'t>> {
        if self.text(member.child_by_field_name("property")?) != "then" {
            return None;
        }
        let then_call = self
            .parent(member)
            .filter(|p| p.kind() == "call_expression" && is_field(*p, "function", member))?;
        let callback = unwrap_expr(*arguments(then_call).first()?);
        if callback.kind() != "arrow_function" {
            return None;
        }
        let param = callback.child_by_field_name("parameter").or_else(|| {
            callback
                .child_by_field_name("parameters")
                .and_then(|p| named_children(p).into_iter().next())
                .map(|p| p.child_by_field_name("pattern").unwrap_or(p))
        })?;
        let body = unwrap_expr(callback.child_by_field_name("body")?);
        let json = body.child_by_field_name("function")?;
        let is_json = body.kind() == "call_expression"
            && json.kind() == "member_expression"
            && self.json_call(json).is_some()
            && json
                .child_by_field_name("object")
                .is_some_and(|o| self.text(o) == self.text(param));
        is_json.then_some(then_call)
    }

    /// The call `member()` when `member` is `<x>.json`.
    fn json_call(&self, member: Node<'t>) -> Option<Node<'t>> {
        let property = member.child_by_field_name("property")?;
        if self.text(property) != "json" {
            return None;
        }
        self.parent(member)
            .filter(|p| p.kind() == "call_expression" && is_field(*p, "function", member))
    }

    /// Read the params object into `fields`; return `apiVersion` pins found
    /// in the request-options object.
    fn request_params(
        &self,
        args: &[Node<'t>],
        fields: &mut Vec<FieldUse>,
    ) -> Vec<(Node<'t>, String)> {
        let mut pins = Vec::new();
        let mut have_params = false;
        for &arg in args {
            let Some(object) = self.object_of(arg) else {
                continue;
            };
            let keys = self.object_keys(object);
            let options = !keys.is_empty()
                && keys
                    .iter()
                    .all(|k| REQUEST_OPTION_KEYS.contains(&k.as_str()));
            if options || have_params {
                pins.extend(self.string_pair(object, "apiVersion"));
                continue;
            }
            have_params = true;
            self.object_fields(object, &FieldPath::root(), fields, 0);
        }
        pins
    }

    /// `expand: ['payment_intent', 'latest_invoice.payment_intent']`: each
    /// string names a response field the request asks Stripe to expand, and
    /// expanding a field the API version no longer has fails the request
    /// (2025-03-31.basil removed `invoice.payment_intent`, which Stripe's own
    /// samples expand on every subscription they create).
    fn expanded_fields(&self, args: &[Node<'t>]) -> Vec<FieldUse> {
        let mut out = Vec::new();
        for &arg in args {
            let Some(object) = self.object_of(arg) else {
                continue;
            };
            let Some(list) = self.pair_value(object, "expand").map(unwrap_expr) else {
                continue;
            };
            if list.kind() != "array" {
                continue;
            }
            for element in named_children(list) {
                if !self.step(1) {
                    return out;
                }
                let Some(value) = self.file.string_value(element) else {
                    continue;
                };
                // Build in a single allocation and cap segment depth (Stripe
                // caps `expand` at 4 levels; cap at 16 for generous safety).
                let segments: Vec<_> = value
                    .split('.')
                    .filter(|s| !s.is_empty())
                    .take(16)
                    .map(prop)
                    .collect();
                let path = FieldPath::from_iter(segments);
                if path != FieldPath::root() && !self.record(&mut out, path, element) {
                    return out;
                }
            }
        }
        out
    }

    /// An object literal argument, or the object literal a `const` bound
    /// earlier in an enclosing scope.
    fn object_of(&self, node: Node<'t>) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        match node.kind() {
            "object" => Some(node),
            "identifier" => self.const_object(node),
            _ => None,
        }
    }

    fn const_object(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(ident);
        let mut scope = self.parent(ident);
        while let Some(s) = scope {
            let mut found = None;
            let children = named_children(s);
            if !self.step(children.len()) {
                return None;
            }
            for child in children {
                if child.end_byte() > ident.start_byte() {
                    break;
                }
                let declaration = if child.kind() == "export_statement" {
                    child.child_by_field_name("declaration").unwrap_or(child)
                } else {
                    child
                };
                if !matches!(
                    declaration.kind(),
                    "lexical_declaration" | "variable_declaration"
                ) {
                    continue;
                }
                for declarator in named_children(declaration) {
                    let (Some(n), Some(v)) = (
                        declarator.child_by_field_name("name"),
                        declarator.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    let v = unwrap_expr(v);
                    if n.kind() == "identifier" && self.text(n) == name && v.kind() == "object" {
                        found = Some(v);
                    }
                }
            }
            if found.is_some() {
                return found;
            }
            scope = self.parent(s);
        }
        None
    }

    fn key_name(&self, key: Node<'t>) -> Option<String> {
        match key.kind() {
            "property_identifier" | "identifier" | "number" => Some(self.text(key).to_owned()),
            "string" => self.file.string_value(key),
            _ => None,
        }
    }

    fn object_keys(&self, object: Node<'t>) -> Vec<String> {
        named_children(object)
            .into_iter()
            .filter_map(|child| match child.kind() {
                "pair" => child
                    .child_by_field_name("key")
                    .and_then(|k| self.key_name(k)),
                "shorthand_property_identifier" => Some(self.text(child).to_owned()),
                _ => None,
            })
            .collect()
    }

    /// The string literal value of `key` in an object literal.
    /// `apiVersion: ApiVersion.April26` in a Shopify config: the member and
    /// the version it names (`2026-04`).
    fn shopify_version_member(&self, config: Node<'t>) -> Option<(Node<'t>, String)> {
        let value = unwrap_expr(self.pair_value(config, "apiVersion")?);
        if value.kind() != "member_expression" {
            return None;
        }
        let object = value.child_by_field_name("object")?;
        if self.text(object).rsplit('.').next() != Some("ApiVersion") {
            return None;
        }
        let member = self.text(value.child_by_field_name("property")?);
        shopify_api_version(member).map(|version| (value, version))
    }

    fn string_pair(&self, object: Node<'t>, key: &str) -> Option<(Node<'t>, String)> {
        let value = self.pair_value(object, key)?;
        let value = unwrap_expr(value);
        self.file.string_value(value).map(|v| (value, v))
    }

    fn pair_value(&self, object: Node<'t>, key: &str) -> Option<Node<'t>> {
        named_children(object).into_iter().find_map(|child| {
            if child.kind() != "pair" {
                return None;
            }
            let k = child.child_by_field_name("key")?;
            if self.key_name(k).as_deref() == Some(key) {
                child.child_by_field_name("value")
            } else {
                None
            }
        })
    }

    /// Every key of an object literal, nested, as field uses under `base`.
    fn object_fields(
        &self,
        object: Node<'t>,
        base: &FieldPath,
        out: &mut Vec<FieldUse>,
        depth: u8,
    ) {
        let children = named_children(object);
        if depth > MAX_OBJECT_DEPTH || !self.step(children.len() + 1) {
            return;
        }
        for child in children {
            match child.kind() {
                "pair" => {
                    let Some(key) = child.child_by_field_name("key") else {
                        continue;
                    };
                    let Some(name) = self.key_name(key) else {
                        continue;
                    };
                    let path = base.child(prop(&name));
                    if !self.record(out, path.clone(), key) {
                        return;
                    }
                    if let Some(value) = child.child_by_field_name("value") {
                        self.value_fields(value, &path, out, depth + 1);
                    }
                }
                "shorthand_property_identifier" => {
                    let path = base.child(prop(self.text(child)));
                    if !self.record(out, path, child) {
                        return;
                    }
                }
                "spread_element" => {
                    if let Some(inner) = child.named_child(0).and_then(|n| self.object_of(n)) {
                        self.object_fields(inner, base, out, depth + 1);
                    }
                }
                _ => {}
            }
        }
    }

    fn value_fields(&self, value: Node<'t>, path: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        if !self.step(1) {
            return;
        }
        let value = unwrap_expr(value);
        match value.kind() {
            "object" => self.object_fields(value, path, out, depth),
            "array" => {
                // Every element is looked at: a spread visits the array once
                // per path to it.
                if !self.step(value.named_child_count()) {
                    return;
                }
                let items = path.child(FieldSegment::Items);
                for element in named_children(value) {
                    let element = unwrap_expr(element);
                    if element.kind() == "object" {
                        self.object_fields(element, &items, out, depth);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- response fields -------------------------------------------------

    /// Properties read from a call's result in the same function scope.
    /// `call(...).catch(cb)` resolves to the call's result when it succeeds,
    /// so reads go on past the `.catch`.
    fn response_fields(&self, call: Node<'t>) -> Vec<FieldUse> {
        self.call_response_fields(call, false)
    }

    /// Like [`Self::response_fields`]; when `require_promise_unwrap` is true
    /// (for a call whose return type is `Promise<T>`), reads are recorded only
    /// when the promise is unwrapped via `await` or `.then(cb)`.
    fn call_response_fields(&self, call: Node<'t>, require_promise_unwrap: bool) -> Vec<FieldUse> {
        let mut out = Vec::new();
        let mut expr = call;
        let mut saw_await = false;
        while let Some(parent) = self.parent(expr) {
            if TRANSPARENT.contains(&parent.kind()) {
                if parent.kind() == "await_expression" {
                    saw_await = true;
                }
                expr = parent;
            } else if parent.kind() == "member_expression"
                && is_field(parent, "object", expr)
                && parent
                    .child_by_field_name("property")
                    .is_some_and(|p| self.text(p) == "catch")
                && let Some(catch_call) = self
                    .parent(parent)
                    .filter(|p| p.kind() == "call_expression" && is_field(*p, "function", parent))
            {
                expr = catch_call;
            } else {
                break;
            }
        }
        if let Some(member) = self.parent(expr) {
            let is_then = member.kind() == "member_expression"
                && is_field(member, "object", expr)
                && member
                    .child_by_field_name("property")
                    .is_some_and(|p| self.text(p) == "then");
            if is_then {
                if let Some(then_call) = self
                    .parent(member)
                    .filter(|p| is_field(*p, "function", member))
                    && let Some(callback) = arguments(then_call).first()
                {
                    self.callback(*callback, &FieldPath::root(), &mut out, 0);
                }
                return out;
            }
        }
        if require_promise_unwrap && !saw_await {
            return out;
        }
        self.follow_value(expr, &FieldPath::root(), &mut out, 0);
        out
    }

    /// A value with shape `base` sits at `expr`: record the properties read
    /// from it and follow it into variables it is stored in.
    fn follow_value(&self, expr: Node<'t>, base: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        if depth > MAX_ALIAS_DEPTH || !self.step(1) {
            return;
        }
        // `access_chain` copies `base`.
        if !self.out.budget.path(base) {
            return;
        }
        let (path, top) = self.access_chain(expr, base);
        if top != expr && !self.record(out, path.clone(), top) {
            return;
        }
        // `inv.lines.data.map((line) => line.plan)`: the callback's first
        // parameter is one element of the array.
        if let Some(callback) = self.element_callback(top) {
            self.callback(callback, &path.child(FieldSegment::Items), out, depth + 1);
            return;
        }
        let mut holder = top;
        while let Some(parent) = self.parent(holder) {
            if TRANSPARENT.contains(&parent.kind()) {
                holder = parent;
            } else {
                break;
            }
        }
        let Some(parent) = self.parent(holder) else {
            return;
        };
        match parent.kind() {
            "variable_declarator" if is_field(parent, "value", holder) => {
                if let Some(name) = parent.child_by_field_name("name") {
                    let scope = binding_scope(&self.tree, parent);
                    self.bind_pattern(name, &path, scope, parent.end_byte(), out, depth + 1);
                }
            }
            "assignment_expression" if is_field(parent, "right", holder) => {
                if let Some(left) = parent.child_by_field_name("left") {
                    let scope = enclosing_scope(&self.tree, parent);
                    self.bind_pattern(
                        unwrap_expr(left),
                        &path,
                        scope,
                        parent.end_byte(),
                        out,
                        depth + 1,
                    );
                }
            }
            "for_in_statement" if is_field(parent, "right", holder) => {
                let is_of = parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "of");
                if let (true, Some(left)) = (is_of, parent.child_by_field_name("left")) {
                    let items = path.child(FieldSegment::Items);
                    self.bind_pattern(left, &items, parent, left.end_byte(), out, depth + 1);
                }
            }
            "return_statement" => {
                let function = std::iter::successors(self.parent(parent), |n| self.parent(*n))
                    .find(|n| FUNCTION_KINDS.contains(&n.kind()));
                if let Some(function) = function {
                    self.follow_returned(function, &path, out, depth + 1);
                }
            }
            "arrow_function" if is_field(parent, "body", holder) => {
                self.follow_returned(parent, &path, out, depth + 1);
            }
            _ => {}
        }
    }

    /// A function or class method this file declares returns a value with shape
    /// `base` (`return stripe.subscriptions.retrieve(id)`): follow it from each
    /// call of that function (or `this.<method>()` inside its class).
    fn follow_returned(
        &self,
        function: Node<'t>,
        base: &FieldPath,
        out: &mut Vec<FieldUse>,
        depth: u8,
    ) {
        if depth > MAX_ALIAS_DEPTH || !self.functions.contains_key(&function.id()) {
            return;
        }
        let method_target = if function.kind() == "method_definition" && !is_getter(function) {
            let body = self.parent(function).filter(|p| p.kind() == "class_body");
            let name = function.child_by_field_name("name").map(|n| self.text(n));
            body.zip(name)
        } else {
            None
        };
        let search_root = method_target.map_or(self.root, |(body, _)| body);
        let mut stack = vec![search_root];
        while let Some(node) = stack.pop() {
            if !self.step(1) {
                return;
            }
            if node.kind() == "call_expression"
                && let Some(callee) = node.child_by_field_name("function")
            {
                let matches = if let Some((body, method_name)) = method_target {
                    let callee = unwrap_expr(callee);
                    callee.kind() == "member_expression"
                        && callee
                            .child_by_field_name("object")
                            .map(unwrap_expr)
                            .is_some_and(|o| o.kind() == "this")
                        && callee
                            .child_by_field_name("property")
                            .is_some_and(|p| self.text(p) == method_name)
                        && self.enclosing_class_body(node).map(|b| b.id()) == Some(body.id())
                } else {
                    callee.kind() == "identifier"
                        && self.lookup(self.text(callee), node)
                            == Some(&Decl::Function(function.id()))
                };
                if matches {
                    self.follow_value(node, base, out, depth);
                }
            }
            stack.extend(named_children(node));
        }
    }

    /// The callback of an array method called on `array`
    /// (`array.map(cb)`, `array.forEach(cb)`, `array?.filter(cb)`), whose
    /// first parameter is one element.
    fn element_callback(&self, array: Node<'t>) -> Option<Node<'t>> {
        let member = self.parent(array)?;
        if member.kind() != "member_expression"
            || !is_field(member, "object", array)
            || !is_call_function(&self.tree, member)
        {
            return None;
        }
        let method = self.text(member.child_by_field_name("property")?);
        if !ARRAY_ELEMENT_METHODS.contains(&method) {
            return None;
        }
        arguments(self.parent(member)?).first().copied()
    }

    /// Member and subscript reads applied to `expr`, stopping before a method call.
    fn access_chain(&self, expr: Node<'t>, base: &FieldPath) -> (FieldPath, Node<'t>) {
        let mut path = base.clone();
        let mut current = expr;
        let mut top = expr;
        while let Some(parent) = self.parent(current) {
            match parent.kind() {
                "member_expression" if is_field(parent, "object", current) => {
                    if is_call_function(&self.tree, parent) {
                        break;
                    }
                    let Some(property) = parent.child_by_field_name("property") else {
                        break;
                    };
                    path = path.child(prop(self.text(property)));
                    current = parent;
                    top = parent;
                }
                "subscript_expression" if is_field(parent, "object", current) => {
                    if is_call_function(&self.tree, parent) {
                        break;
                    }
                    let segment = parent
                        .child_by_field_name("index")
                        .and_then(|i| self.file.string_value(i))
                        .map_or(FieldSegment::Items, |name| prop(&name));
                    path = path.child(segment);
                    current = parent;
                    top = parent;
                }
                "non_null_expression" | "parenthesized_expression" => current = parent,
                _ => break,
            }
        }
        (path, top)
    }

    /// Bind a declaration target (`pi`, `{ charges }`) to a value of shape `path`.
    fn bind_pattern(
        &self,
        pattern: Node<'t>,
        path: &FieldPath,
        scope: Node<'t>,
        after: usize,
        out: &mut Vec<FieldUse>,
        depth: u8,
    ) {
        match pattern.kind() {
            "identifier" => self.follow_alias(self.text(pattern), path, scope, after, out, depth),
            "object_pattern" => self.destructure(pattern, path, scope, after, out, depth),
            _ => {}
        }
    }

    fn destructure(
        &self,
        pattern: Node<'t>,
        base: &FieldPath,
        scope: Node<'t>,
        after: usize,
        out: &mut Vec<FieldUse>,
        depth: u8,
    ) {
        let children = named_children(pattern);
        if !self.step(children.len()) {
            return;
        }
        for child in children {
            match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = self.text(child);
                    let path = base.child(prop(name));
                    if !self.record(out, path.clone(), child) {
                        return;
                    }
                    self.follow_alias(name, &path, scope, after, out, depth);
                }
                "object_assignment_pattern" => {
                    let Some(left) = child.child_by_field_name("left") else {
                        continue;
                    };
                    if left.kind() == "shorthand_property_identifier_pattern" {
                        let name = self.text(left);
                        let path = base.child(prop(name));
                        if !self.record(out, path.clone(), left) {
                            return;
                        }
                        self.follow_alias(name, &path, scope, after, out, depth);
                    }
                }
                "pair_pattern" => {
                    let (Some(key), Some(value)) = (
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    let Some(name) = self.key_name(key) else {
                        continue;
                    };
                    let path = base.child(prop(&name));
                    if !self.record(out, path.clone(), key) {
                        return;
                    }
                    let value = if value.kind() == "assignment_pattern" {
                        value.child_by_field_name("left").unwrap_or(value)
                    } else {
                        value
                    };
                    self.bind_pattern(value, &path, scope, after, out, depth);
                }
                "rest_pattern" => {
                    if let Some(id) = child.named_child(0).filter(|n| n.kind() == "identifier") {
                        self.follow_alias(self.text(id), base, scope, after, out, depth);
                    }
                }
                _ => {}
            }
        }
    }

    /// Follow every later reference to `name` inside `scope`, skipping nested
    /// functions that declare a parameter of the same name.
    fn follow_alias(
        &self,
        name: &str,
        path: &FieldPath,
        scope: Node<'t>,
        after: usize,
        out: &mut Vec<FieldUse>,
        depth: u8,
    ) {
        if depth > MAX_ALIAS_DEPTH {
            return;
        }
        let mut stack = vec![scope];
        while let Some(node) = stack.pop() {
            if !self.step(1) {
                return;
            }
            if node.end_byte() <= after {
                continue;
            }
            if node != scope
                && FUNCTION_KINDS.contains(&node.kind())
                && self.declares_parameter(node, name)
            {
                continue;
            }
            // `case 'b': { const obj = other(); obj.x }` after
            // `case 'a': { const obj = event.data.object; }`: another `obj`.
            if node != scope && node.start_byte() >= after && self.declares_in_block(node, name) {
                continue;
            }
            if node.kind() == "identifier"
                && node.start_byte() >= after
                && self.text(node) == name
                && !self
                    .parent(node)
                    .is_some_and(|p| p.kind() == "variable_declarator" && is_field(p, "name", node))
            {
                self.follow_value(node, path, out, depth);
                continue;
            }
            for child in crate::source::children(node).into_iter().rev() {
                stack.push(child);
            }
        }
    }

    /// `block` declares `name` with `const` or `let` (directly, or in a
    /// `case` of a switch body), or as a `for` loop's variable.
    fn declares_in_block(&self, block: Node<'t>, name: &str) -> bool {
        let declares = |declaration: Node<'t>| {
            if !self.step(1) {
                return false;
            }
            if declaration.kind() != "lexical_declaration" {
                return false;
            }
            for d in named_children(declaration) {
                if !self.step(1) {
                    return false;
                }
                if let Some(n) = d.child_by_field_name("name") {
                    let names = self.pattern_names(n);
                    if !self.step(names.len().max(1)) {
                        return false;
                    }
                    if names.iter().any(|(_, l)| *l == name) {
                        return true;
                    }
                }
            }
            false
        };
        match block.kind() {
            "statement_block" => named_children(block).into_iter().any(declares),
            "switch_body" => named_children(block)
                .into_iter()
                .flat_map(named_children)
                .any(declares),
            "for_statement" => block
                .child_by_field_name("initializer")
                .is_some_and(declares),
            "for_in_statement" => block.child_by_field_name("left").is_some_and(|l| {
                let names = self.pattern_names(l);
                self.step(names.len().max(1)) && names.iter().any(|(_, n)| *n == name)
            }),
            _ => false,
        }
    }

    fn declares_parameter(&self, function: Node<'t>, name: &str) -> bool {
        if !self.step(1) {
            return false;
        }
        if let Some(param) = function.child_by_field_name("parameter") {
            return self.text(param) == name;
        }
        let Some(params) = function.child_by_field_name("parameters") else {
            return false;
        };
        named_children(params).into_iter().any(|p| {
            if !self.step(1) {
                return false;
            }
            let target = p.child_by_field_name("pattern").unwrap_or(p);
            target.kind() == "identifier" && self.text(target) == name
        })
    }

    /// `.then(pi => ...)`, `.then(function (pi) {...})`, `.then(({ charges }) => ...)`.
    fn callback(&self, callback: Node<'t>, base: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        let callback = unwrap_expr(callback);
        if !matches!(
            callback.kind(),
            "arrow_function" | "function_expression" | "function"
        ) {
            return;
        }
        if let Some(param) = callback.child_by_field_name("parameter") {
            self.follow_alias(
                self.text(param),
                base,
                callback,
                param.end_byte(),
                out,
                depth,
            );
            return;
        }
        let Some(first) = callback
            .child_by_field_name("parameters")
            .and_then(|p| named_children(p).into_iter().next())
        else {
            return;
        };
        let target = first.child_by_field_name("pattern").unwrap_or(first);
        self.bind_pattern(target, base, callback, first.end_byte(), out, depth);
    }

    // ---- webhooks --------------------------------------------------------

    /// `x` in `x.type` or `x['type']`.
    fn type_read_object(&self, node: Node<'t>) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        let is_type = match node.kind() {
            "member_expression" => node
                .child_by_field_name("property")
                .is_some_and(|p| self.text(p) == "type"),
            "subscript_expression" => node
                .child_by_field_name("index")
                .and_then(|i| self.file.string_value(i))
                .is_some_and(|v| v == "type"),
            _ => false,
        };
        if is_type {
            node.child_by_field_name("object").map(unwrap_expr)
        } else {
            None
        }
    }

    /// An event-name literal compared with `subject.type`. It resolves when
    /// `subject` is a verified event (`constructEvent(...)` result or typed
    /// `Stripe.Event`) or the indexed spec lists the name as a webhook
    /// event; anything else (a Redux action, a message bus envelope) is a
    /// name-only match.
    fn event_literal(
        &mut self,
        literal: Node<'t>,
        subject: Node<'t>,
        branch: Option<(Node<'t>, usize)>,
    ) {
        let Some(name) = self.file.string_value(literal).filter(|v| is_event_name(v)) else {
            return;
        };
        let verified = subject.kind() == "identifier"
            && matches!(self.lookup(self.text(subject), subject), Some(Decl::Event));
        let mut found = Found::new(
            "stripe",
            UsageKind::WebhookHandler,
            self.file.span(literal),
            name,
        );
        found.name_only = !verified && !self.index.knows_event(&found.sdk_path);
        // The event's object is the resource the event names, as the
        // retrieve call returns it: `invoice.payment_succeeded` carries an
        // invoice. Reads of `event.data.object` in the branch are reads of
        // that response.
        if verified && let Some((branch, from)) = branch {
            found.operation = self.event_object_operation(&found.sdk_path);
            if found.operation.is_some() {
                found.response_fields = self.event_object_reads(branch, from, self.text(subject));
            }
        }
        self.out.push(found);
    }

    /// The retrieve operation of the object an event carries:
    /// `customer.subscription.updated` → `GET /v1/subscriptions/{id}`,
    /// `checkout.session.completed` → `GET /v1/checkout/sessions/{session}`.
    /// Only with a spec indexed, which must define it.
    fn event_object_operation(&self, event: &str) -> Option<OperationRef> {
        if self.index.is_empty() {
            return None;
        }
        let (object, _action) = event.rsplit_once('.')?;
        let segments: Vec<&str> = object.split('.').collect();
        let (last, namespaces) = segments.split_last()?;
        let plural = pluralize(last);
        let mut candidates = Vec::new();
        if !namespaces.is_empty() {
            candidates.push(format!("{}.{plural}.retrieve", namespaces.join(".")));
        }
        candidates.push(format!("{plural}.retrieve"));
        candidates
            .iter()
            .find_map(|sdk_path| self.index.resolve_stripe(sdk_path))
    }

    /// Fields read from `subject.data.object` in `branch` from byte `from`
    /// on: directly, or through a name bound before it in a block that
    /// encloses it, as Stripe's own samples do (`const dataObject =
    /// event.data.object;` above `switch (event.type)`, then
    /// `dataObject['subscription']` in a case). Also bound that way:
    /// `const { object } = event.data`, `let o; o = event.data.object`,
    /// and `const { data } = event` (then `data.object`).
    fn event_object_reads(&self, branch: Node<'t>, from: usize, subject: &str) -> Vec<FieldUse> {
        let mut objects: Vec<&str> = Vec::new();
        let mut datas: Vec<&str> = Vec::new();
        let function = enclosing_scope(&self.tree, branch);
        let encloses = |scope: Node<'t>| {
            scope.start_byte() <= branch.start_byte() && branch.end_byte() <= scope.end_byte()
        };
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            // The function is walked once per branch: charged.
            if !self.step(1) {
                return Vec::new();
            }
            if node.start_byte() >= from
                || (node != function && FUNCTION_KINDS.contains(&node.kind()))
            {
                continue;
            }
            match node.kind() {
                "variable_declarator" if encloses(binding_scope(&self.tree, node)) => {
                    if let (Some(pattern), Some(value)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value").map(unwrap_expr),
                    ) {
                        let is_subject =
                            value.kind() == "identifier" && self.text(value) == subject;
                        match pattern.kind() {
                            "identifier" if self.is_event_object(value, subject) => {
                                objects.push(self.text(pattern));
                            }
                            "identifier" if self.is_event_data(value, subject) => {
                                datas.push(self.text(pattern));
                            }
                            "object_pattern" => {
                                for (key, local) in self.pattern_names(pattern) {
                                    if key == "object" && self.is_event_data(value, subject) {
                                        objects.push(local);
                                    } else if key == "data" && is_subject {
                                        datas.push(local);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "assignment_expression" => {
                    let left = node.child_by_field_name("left").map(unwrap_expr);
                    let right = node.child_by_field_name("right").map(unwrap_expr);
                    if let (Some(left), Some(right)) = (left, right)
                        && left.kind() == "identifier"
                        && self.is_event_object(right, subject)
                        && encloses(block_of(&self.tree, node))
                    {
                        objects.push(self.text(left));
                    }
                }
                _ => {}
            }
            stack.extend(named_children(node));
        }
        let mut out = Vec::new();
        let mut stack = vec![branch];
        while let Some(node) = stack.pop() {
            // Branches nest and an `||` of tests shares one: charged too.
            if !self.step(1) {
                break;
            }
            if node.end_byte() <= from {
                continue;
            }
            if node.kind() == "member_expression" && node.start_byte() >= from {
                let through_data = node
                    .child_by_field_name("property")
                    .is_some_and(|p| self.text(p) == "object")
                    && node
                        .child_by_field_name("object")
                        .map(unwrap_expr)
                        .is_some_and(|d| d.kind() == "identifier" && datas.contains(&self.text(d)));
                if through_data || self.is_event_object(node, subject) {
                    self.follow_value(node, &FieldPath::root(), &mut out, 0);
                    continue;
                }
            }
            stack.extend(named_children(node));
        }
        objects.sort_unstable();
        objects.dedup();
        for name in objects {
            self.follow_alias(name, &FieldPath::root(), branch, from, &mut out, 1);
        }
        out.sort_by(|a, b| (a.span.bytes, &a.path).cmp(&(b.span.bytes, &b.path)));
        out.dedup();
        out
    }

    /// `subject.data`.
    fn is_event_data(&self, node: Node<'t>, subject: &str) -> bool {
        let node = unwrap_expr(node);
        node.kind() == "member_expression"
            && node
                .child_by_field_name("property")
                .is_some_and(|p| self.text(p) == "data")
            && node
                .child_by_field_name("object")
                .map(unwrap_expr)
                .is_some_and(|s| s.kind() == "identifier" && self.text(s) == subject)
    }

    /// `subject.data.object`.
    fn is_event_object(&self, node: Node<'t>, subject: &str) -> bool {
        let member = |n: Node<'t>, name: &str| {
            n.kind() == "member_expression"
                && n.child_by_field_name("property")
                    .is_some_and(|p| self.text(p) == name)
        };
        let node = unwrap_expr(node);
        member(node, "object")
            && node
                .child_by_field_name("object")
                .map(unwrap_expr)
                .is_some_and(|data| {
                    member(data, "data")
                        && data
                            .child_by_field_name("object")
                            .map(unwrap_expr)
                            .is_some_and(|s| s.kind() == "identifier" && self.text(s) == subject)
                })
    }

    /// The statements that run when `comparison` (`event.type === '...'`)
    /// holds: the `if` consequence it is the condition of, also through
    /// parentheses, `&&`, and `||` with other tests of the same event's
    /// type (`event.type === 'a' || event.type === 'b'`).
    fn guarded_branch(&self, comparison: Node<'t>, subject: &str) -> Option<Node<'t>> {
        let mut node = comparison;
        // Whether `node` is a type test or an `||` of them, once known. At
        // an `||` only the other side is then checked: checking the whole
        // `||` again at each level made long chains cubic.
        let mut is_test = None;
        let mut tests = TypeTests {
            remaining: MAX_TYPE_TESTS,
            names: HashMap::new(),
        };
        while let Some(parent) = self.parent(node) {
            match parent.kind() {
                "parenthesized_expression" => node = parent,
                "binary_expression" => {
                    match parent.child_by_field_name("operator").map(|op| op.kind()) {
                        Some("&&") => {
                            node = parent;
                            is_test = Some(false);
                        }
                        Some("||") => {
                            let node_is_test = match is_test {
                                Some(known) => known,
                                None => self.is_type_test(node, subject, &mut tests),
                            };
                            let (left, right) = (
                                parent.child_by_field_name("left"),
                                parent.child_by_field_name("right"),
                            );
                            let other = if left == Some(node) { right } else { left };
                            if !(node_is_test
                                && other.is_some_and(|o| self.is_type_test(o, subject, &mut tests)))
                            {
                                return None;
                            }
                            node = parent;
                            is_test = Some(true);
                        }
                        _ => return None,
                    }
                }
                "if_statement" if is_field(parent, "condition", node) => {
                    return parent.child_by_field_name("consequence");
                }
                _ => return None,
            }
        }
        None
    }

    /// `subject.type === '...'`, or several joined by `||`. Each test looked
    /// at uses one of `tests.remaining`; when none are left the answer is no.
    fn is_type_test(&self, node: Node<'t>, subject: &str, tests: &mut TypeTests<'a>) -> bool {
        let node = unwrap_expr(node);
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return false;
        };
        if node.kind() != "binary_expression" {
            return false;
        }
        match node.child_by_field_name("operator").map(|op| op.kind()) {
            Some("||") => {
                self.is_type_test(left, subject, tests) && self.is_type_test(right, subject, tests)
            }
            Some("===" | "==") => {
                let Some(remaining) = tests.remaining.checked_sub(1) else {
                    return false;
                };
                tests.remaining = remaining;
                [left, right]
                    .into_iter()
                    .any(|side| self.reads_type(side, subject, tests))
            }
            _ => false,
        }
    }

    /// Whether `side` of a test reads `subject`'s type. A bare name is
    /// looked up once per chain (see [`TypeTests::names`]).
    fn reads_type(&self, side: Node<'t>, subject: &str, tests: &mut TypeTests<'a>) -> bool {
        let reads = || {
            self.type_subject(side)
                .is_some_and(|s| self.text(s) == subject)
        };
        let bare = unwrap_expr(side);
        if bare.kind() == "identifier" {
            *tests.names.entry(self.text(bare)).or_insert_with(reads)
        } else {
            reads()
        }
    }

    /// `if (event.type !== 'invoice.paid') return;`: the rest of the block
    /// runs only for that event. The block and where the rest starts.
    fn after_early_return(&self, comparison: Node<'t>) -> Option<(Node<'t>, usize)> {
        let mut node = comparison;
        let mut parent = self.parent(node)?;
        while parent.kind() == "parenthesized_expression" {
            node = parent;
            parent = self.parent(parent)?;
        }
        if parent.kind() != "if_statement"
            || !is_field(parent, "condition", node)
            || parent.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let exits = |s: Node<'t>| {
            matches!(
                s.kind(),
                "return_statement" | "throw_statement" | "continue_statement" | "break_statement"
            )
        };
        let consequence = parent.child_by_field_name("consequence")?;
        let leaves = exits(consequence)
            || (consequence.kind() == "statement_block"
                && named_children(consequence)
                    .last()
                    .is_some_and(|s| exits(*s)));
        if !leaves {
            return None;
        }
        Some((self.parent(parent)?, parent.end_byte()))
    }

    /// A function around `node` (or the program, outside any function) reads
    /// `subject.type`, `subject['type']` or destructures `type` from
    /// `subject`, so the event-type checks cover `subject.data.object`.
    fn type_read_around(&self, node: Node<'t>, subject: &str) -> bool {
        let mut inside_any = false;
        let mut current = self.parent(node);
        while let Some(scope) = current {
            let function = FUNCTION_KINDS.contains(&scope.kind());
            inside_any |= function;
            let root = self.parent(scope).is_none();
            if (function || (root && !inside_any)) && self.reads_type_of(scope, subject) {
                return true;
            }
            current = self.parent(scope);
        }
        false
    }

    /// Whether `scope` reads `subject`'s type; also true, the file marked as
    /// analysed in part, when walking it would pass the budget (the cast is
    /// then left to the event-type checks rather than reported twice).
    fn reads_type_of(&self, scope: Node<'t>, subject: &str) -> bool {
        if !self.step(scope.descendant_count()) {
            return true;
        }
        let mut stack = vec![scope];
        while let Some(node) = stack.pop() {
            if self
                .type_read_object(node)
                .is_some_and(|object| self.text(object) == subject)
            {
                return true;
            }
            if node.kind() == "variable_declarator"
                && let (Some(pattern), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value").map(unwrap_expr),
                )
                && pattern.kind() == "object_pattern"
                && self.text(value) == subject
                && self
                    .pattern_names(pattern)
                    .iter()
                    .any(|(key, _)| *key == "type")
            {
                return true;
            }
            stack.extend(crate::source::children(node));
        }
        false
    }

    /// The event whose type `node` reads: `x` in `x.type`, or `event` for
    /// `type` from `const { type } = event`.
    fn type_subject(&self, node: Node<'t>) -> Option<Node<'t>> {
        if let Some(object) = self.type_read_object(node) {
            return Some(object);
        }
        let node = unwrap_expr(node);
        if node.kind() != "identifier" {
            return None;
        }
        let name = self.text(node);
        let mut scope = self.parent(node);
        while let Some(s) = scope {
            let children = named_children(s);
            if !self.step(children.len()) {
                return None;
            }
            for child in children {
                if !matches!(child.kind(), "lexical_declaration" | "variable_declaration") {
                    continue;
                }
                for declarator in named_children(child) {
                    let (Some(pattern), Some(value)) = (
                        declarator.child_by_field_name("name"),
                        declarator.child_by_field_name("value").map(unwrap_expr),
                    ) else {
                        continue;
                    };
                    if pattern.kind() == "object_pattern"
                        && value.kind() == "identifier"
                        && self
                            .pattern_names(pattern)
                            .iter()
                            .any(|(key, local)| *key == "type" && *local == name)
                    {
                        return Some(value);
                    }
                }
            }
            scope = self.parent(s);
        }
        None
    }

    /// `event.type === 'payment_intent.succeeded'`, and
    /// `event.type !== '...'` before an early return.
    fn dispatch_comparison(&mut self, node: Node<'t>) {
        if !self.stripe_bound {
            return;
        }
        let operator = node.child_by_field_name("operator").map(|op| op.kind());
        let is_equality = matches!(operator, Some("===" | "==" | "!==" | "!="));
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if !is_equality {
            return;
        }
        let (literal, subject) = if let Some(subject) = self.type_subject(left) {
            (right, subject)
        } else if let Some(subject) = self.type_subject(right) {
            (left, subject)
        } else {
            return;
        };
        let branch = if matches!(operator, Some("===" | "==")) {
            self.guarded_branch(node, self.text(subject))
                .map(|b| (b, b.start_byte()))
        } else {
            self.after_early_return(node)
        };
        self.event_literal(literal, subject, branch);
    }

    /// `switch (event.type) { case 'invoice.paid': ... }`.
    fn dispatch_switch(&mut self, node: Node<'t>) {
        if !self.stripe_bound {
            return;
        }
        let Some(subject) = node
            .child_by_field_name("value")
            .and_then(|v| v.named_child(0))
            .and_then(|v| self.type_subject(v))
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        for case in named_children(body) {
            if case.kind() == "switch_case"
                && let Some(value) = case.child_by_field_name("value")
            {
                self.event_literal(value, subject, Some((case, case.start_byte())));
            }
        }
    }

    // ---- Shopify ---------------------------------------------------------

    fn shopify_rest_call(
        &mut self,
        call: Node<'t>,
        rest: &[&str],
        handle: Handle,
        name_only: bool,
    ) {
        let [method] = rest else {
            return;
        };
        let http = match *method {
            "get" => HttpMethod::Get,
            "post" => HttpMethod::Post,
            "put" => HttpMethod::Put,
            "delete" => HttpMethod::Delete,
            _ => return,
        };
        let args = arguments(call);
        let mut found = Found::new(
            "shopify",
            UsageKind::Call,
            self.file.span(call),
            (*method).to_owned(),
        );
        found.name_only = name_only;
        let (path, options) = if handle == Handle::ShopifyRest {
            let options = args.first().and_then(|a| self.object_of(*a));
            (options.and_then(|o| self.pair_value(o, "path")), options)
        } else {
            (
                args.first().copied(),
                args.get(1).and_then(|a| self.object_of(*a)),
            )
        };
        if let Some(path) = path.and_then(|p| self.path_literal(unwrap_expr(p))) {
            found.operation = Some(shopify_rest_operation(http, &path));
        }
        if let Some(options) = options {
            for key in ["data", "query", "searchParams"] {
                if let Some(value) = self.pair_value(options, key) {
                    self.value_fields(value, &FieldPath::root(), &mut found.arguments, 0);
                }
            }
        }
        self.out.push(found);
    }

    /// Calls on the Remix Admin API context: `admin.graphql(query)` and
    /// `admin.rest.resources.<Resource>.<all|find|count|delete>({ ... })`.
    fn shopify_admin_call(&mut self, call: Node<'t>, rest: &[&str], name_only: bool) {
        let args = arguments(call);
        let mut found = Found::new(
            "shopify",
            UsageKind::Call,
            self.file.span(call),
            rest.join("."),
        );
        found.name_only = name_only;
        match rest {
            ["admin", "graphql"] => self.graphql_call(call, false, &mut found),
            ["admin", "rest", "resources", resource, method] => {
                let has_id = args
                    .first()
                    .and_then(|a| self.object_of(*a))
                    .is_some_and(|o| self.object_keys(o).iter().any(|k| k == "id"));
                let (verb, has_id) = match *method {
                    "all" => ("find", false),
                    "find" => ("find", has_id),
                    "count" => ("count", false),
                    "delete" => ("delete", true),
                    _ => return,
                };
                found.operation = shopify_resource_operation(resource, verb, has_id);
            }
            _ => return,
        }
        self.out.push(found);
    }

    // ---- Supabase --------------------------------------------------------

    fn supabase_call(&mut self, call: Node<'t>, rest: &[&str], name_only: bool) {
        let args = arguments(call);
        let sdk_path = match rest {
            [
                "$from",
                table,
                op @ ("select" | "insert" | "update" | "upsert" | "delete"),
            ] => {
                format!("from.{table}.{op}")
            }
            [
                "$from",
                op @ ("select" | "insert" | "update" | "upsert" | "delete"),
            ] => {
                format!("from.{op}")
            }
            ["rpc"] => {
                let fn_name = args
                    .first()
                    .and_then(|a| self.file.string_value(unwrap_expr(*a)))
                    .filter(|s| !s.is_empty());
                match fn_name {
                    Some(name) => format!("rpc.{name}"),
                    None => "rpc".to_owned(),
                }
            }
            ["auth" | "functions", _, ..] => rest.join("."),
            ["$storage_bucket", method] => format!("storage.{method}"),
            ["storage", method] if *method != "from" => format!("storage.{method}"),
            [
                "$channel",
                method @ ("on" | "subscribe" | "unsubscribe" | "send" | "track" | "untrack"),
            ] => format!("realtime.{method}"),
            [method @ ("removeChannel" | "removeAllChannels" | "getChannels")] => {
                format!("realtime.{method}")
            }
            _ => return,
        };
        let mut found = Found::new("supabase", UsageKind::Call, self.file.span(call), sdk_path);
        found.name_only = name_only;
        self.out.push(found);
    }

    /// Attach the GraphQL document a call sends: `admin.graphql(doc, { variables })`,
    /// `client.request(doc, { variables })`, or the older
    /// `client.query({ data: doc })` / `client.query({ data: { query: doc, variables } })`.
    fn graphql_call(&self, call: Node<'t>, legacy: bool, found: &mut Found) {
        let args = arguments(call);
        let (document, variables) = if legacy {
            let data = args
                .first()
                .and_then(|a| self.object_of(*a))
                .and_then(|o| self.pair_value(o, "data"));
            match data {
                Some(data) => match self.object_of(data) {
                    Some(o) => (self.pair_value(o, "query"), self.pair_value(o, "variables")),
                    None => (Some(data), None),
                },
                None => (None, None),
            }
        } else {
            (
                args.first().copied(),
                args.get(1)
                    .and_then(|o| self.object_of(*o))
                    .and_then(|o| self.pair_value(o, "variables")),
            )
        };
        let Some(literal) = document.and_then(|d| self.graphql_document(d, 0)) else {
            return;
        };
        let Some(declared) = graphql::attach(&self.file, &self.out.graphql, literal, found) else {
            return;
        };
        let Some(variables) = variables.and_then(|v| self.object_of(v)) else {
            return;
        };
        for child in named_children(variables) {
            let (name, key, value) = match child.kind() {
                "pair" => {
                    let (Some(key), Some(value)) = (
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    let Some(name) = self.key_name(key) else {
                        continue;
                    };
                    (
                        name,
                        key,
                        self.object_of(value).or(Some(unwrap_expr(value))),
                    )
                }
                "shorthand_property_identifier" => {
                    (self.text(child).to_owned(), child, self.const_object(child))
                }
                _ => continue,
            };
            let Some(ty) = graphql::variable_type(&declared, &name) else {
                continue;
            };
            let root = gitgo_graphql::variable_root(ty);
            match value {
                Some(object) if object.kind() == "object" => {
                    if !self.record(&mut found.arguments, root.clone(), key) {
                        return;
                    }
                    self.object_fields(object, &root, &mut found.arguments, 0);
                }
                Some(array) if array.kind() == "array" => {
                    // A list variable: each object item is checked like an
                    // object value.
                    let items = root.child(FieldSegment::Items);
                    for element in named_children(array) {
                        let element = unwrap_expr(element);
                        if element.kind() == "object"
                            && !self.record(&mut found.arguments, items.clone(), element)
                        {
                            return;
                        }
                    }
                    self.value_fields(array, &root, &mut found.arguments, 0);
                }
                _ => {}
            }
            if let Some(value) = value {
                self.open_objects(value, &root, &mut found.arguments, 0);
            }
        }
    }

    /// Mark each object in a GraphQL variable value that has members the scan
    /// cannot see (a spread of an unknown value, a computed key) with
    /// `<...>`, so fields it may hold are not reported missing.
    fn open_objects(&self, value: Node<'t>, path: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        if depth > MAX_OBJECT_DEPTH || !self.step(1) {
            return;
        }
        let value = unwrap_expr(value);
        match value.kind() {
            "object" => {
                let mut open = false;
                let children = named_children(value);
                if !self.step(children.len()) {
                    return;
                }
                for child in children {
                    match child.kind() {
                        "pair" => {
                            let name = child
                                .child_by_field_name("key")
                                .and_then(|k| self.key_name(k));
                            match (name, child.child_by_field_name("value")) {
                                (Some(name), Some(inner)) => {
                                    self.open_objects(
                                        inner,
                                        &path.child(prop(&name)),
                                        out,
                                        depth + 1,
                                    );
                                }
                                (None, _) => open = true,
                                (Some(_), None) => {}
                            }
                        }
                        "spread_element" => {
                            match child.named_child(0).and_then(|n| self.object_of(n)) {
                                Some(inner) => self.open_objects(inner, path, out, depth + 1),
                                None => open = true,
                            }
                        }
                        _ => {}
                    }
                }
                if open {
                    let marker = FieldSegment::Variant(gitgo_graphql::OPEN_OBJECT.to_owned());
                    self.record(out, path.child(marker), value);
                }
            }
            "array" => {
                let items = path.child(FieldSegment::Items);
                for element in named_children(value) {
                    self.open_objects(element, &items, out, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// The string or template literal holding a GraphQL document: written in
    /// place, tagged with `gql` or `graphql`, or bound to a name in an
    /// enclosing scope.
    fn graphql_document(&self, node: Node<'t>, depth: u8) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        match node.kind() {
            "string" | "template_string" => Some(node),
            "call_expression" => node
                .child_by_field_name("arguments")
                .filter(|a| a.kind() == "template_string"),
            "identifier" if depth < 2 => self
                .const_value(node)
                .and_then(|v| self.graphql_document(v, depth + 1)),
            _ => None,
        }
    }

    /// The value a `const`, `let` or `var` in an enclosing scope binds
    /// `ident`'s name to, wherever in that scope it is declared.
    fn const_value(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(ident);
        let mut scope = self.parent(ident);
        while let Some(s) = scope {
            let children = named_children(s);
            if !self.step(children.len()) {
                return None;
            }
            for child in children {
                let declaration = if child.kind() == "export_statement" {
                    child.child_by_field_name("declaration").unwrap_or(child)
                } else {
                    child
                };
                if !matches!(
                    declaration.kind(),
                    "lexical_declaration" | "variable_declaration"
                ) {
                    continue;
                }
                for declarator in named_children(declaration) {
                    if let (Some(n), Some(v)) = (
                        declarator.child_by_field_name("name"),
                        declarator.child_by_field_name("value"),
                    ) && n.kind() == "identifier"
                        && self.text(n) == name
                    {
                        return Some(v);
                    }
                }
            }
            scope = self.parent(s);
        }
        None
    }

    /// A string path, or a template literal with `${...}` replaced by `{id}`.
    fn path_literal(&self, node: Node<'t>) -> Option<String> {
        match node.kind() {
            "string" => self.file.string_value(node),
            "template_string" => {
                let mut path = String::new();
                for child in named_children(node) {
                    match child.kind() {
                        "template_substitution" => path.push_str("{id}"),
                        _ => path.push_str(self.text(child)),
                    }
                }
                Some(path)
            }
            _ => None,
        }
    }
}

/// Where a declarator's names are visible: the enclosing block for `const`
/// and `let`, the function for `var`.
fn binding_scope<'t>(tree: &Tree<'t>, declarator: Node<'t>) -> Node<'t> {
    match tree.parent(declarator) {
        Some(declaration) if declaration.kind() == "lexical_declaration" => {
            block_of(tree, declaration)
        }
        _ => enclosing_scope(tree, declarator),
    }
}

/// The innermost block, switch body, loop, function or program containing
/// `node`.
fn block_of<'t>(tree: &Tree<'t>, node: Node<'t>) -> Node<'t> {
    let mut current = node;
    while let Some(parent) = tree.parent(current) {
        if matches!(
            parent.kind(),
            "statement_block" | "switch_body" | "for_statement" | "for_in_statement" | "program"
        ) || FUNCTION_KINDS.contains(&parent.kind())
        {
            return parent;
        }
        current = parent;
    }
    current
}

/// The innermost function (or the whole program) containing `node`.
fn enclosing_scope<'t>(tree: &Tree<'t>, node: Node<'t>) -> Node<'t> {
    let mut current = node;
    while let Some(parent) = tree.parent(current) {
        if FUNCTION_KINDS.contains(&parent.kind()) {
            return parent;
        }
        current = parent;
    }
    current
}

/// True when a `method_definition` is a JS/TS getter (`get stripe() { ... }`).
fn is_getter(node: Node<'_>) -> bool {
    (0..node.child_count())
        .filter_map(|i| node.child(i))
        .any(|c| !c.is_named() && c.kind() == "get")
}

/// Merge two SDK bindings that represent alternative branches of the same
/// expression (`cond ? a : b`, `a ?? b`, multiple `return` statements).
fn merge_bindings(a: Binding, b: &Binding) -> Option<Binding> {
    (a.handle == b.handle && a.prefix == b.prefix).then_some(Binding {
        name_only: a.name_only || b.name_only,
        ..a
    })
}

/// Strip `| null | undefined` from a union type; returns `Some(ty)` only when
/// exactly one non-nullish branch remains.
fn single_non_nullish_type(text: &str) -> Option<&str> {
    let mut parts = split_top_level(text, '|')
        .into_iter()
        .filter(|p| !matches!(*p, "" | "null" | "undefined"));
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

/// Generic types whose first argument's fields a read can still reach.
const KEEPS_FIELDS: [&str; 6] = [
    "Omit",
    "Pick",
    "Partial",
    "Required",
    "Readonly",
    "NonNullable",
];

/// The one member of an intersection that is not an object literal type:
/// `Stripe.Subscription & { team: Team }` → `Stripe.Subscription`. A type
/// that is no intersection is itself.
fn intersection_base(ty: &str) -> Option<&str> {
    let mut named = split_top_level(ty, '&')
        .into_iter()
        .filter(|p| !p.starts_with('{'));
    let base = named.next()?;
    named.next().is_none().then_some(base)
}

/// `Name<A, B>` → (`Name`, [`A`, `B`]).
fn generic_args(ty: &str) -> Option<(&str, Vec<&str>)> {
    let (name, rest) = ty.split_once('<')?;
    let inner = rest.strip_suffix('>')?;
    let name = name.trim();
    let plain = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    plain.then(|| (name, split_top_level(inner, ',')))
}

/// `text` split at `sep` outside brackets and quotes, each part trimmed.
fn split_top_level(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start, mut quote, mut prev) = (0i32, 0, None, ' ');
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '<' | '(' | '[' | '{') => depth += 1,
            (None, '>') if prev == '=' => {}
            (None, '>' | ')' | ']' | '}') => depth -= 1,
            (None, c) if c == sep && depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
        prev = c;
    }
    parts.push(text[start..].trim());
    parts
}

fn array_element(ty: &str) -> (&str, bool) {
    let ty = ty.strip_prefix("readonly ").map_or(ty, str::trim);
    if let Some(inner) = ty.strip_suffix("[]") {
        let inner = inner.trim();
        let inner = inner
            .strip_prefix('(')
            .and_then(|i| i.strip_suffix(')'))
            .unwrap_or(inner);
        return (inner.trim(), true);
    }
    for wrapper in ["Array<", "ReadonlyArray<"] {
        if let Some(inner) = ty.strip_prefix(wrapper).and_then(|i| i.strip_suffix('>')) {
            return (inner.trim(), true);
        }
    }
    (ty, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::parse;

    #[test]
    fn only_shopify_packages_are_shopify_imports() {
        for package in [
            "@shopify/shopify-api",
            "@shopify/shopify-app-remix/server",
            "shopify-api-node",
        ] {
            assert!(is_shopify_package(package), "{package}");
        }
        // Path aliases and other scopes name the repository's own modules.
        for module in [
            "~/shopify.server",
            "@/lib/shopify",
            "@acme/shopify",
            "./shopify.server",
        ] {
            assert!(!is_shopify_package(module), "{module}");
        }
    }

    #[test]
    fn shopify_api_version_members() {
        assert_eq!(shopify_api_version("October24").as_deref(), Some("2024-10"));
        assert_eq!(shopify_api_version("January26").as_deref(), Some("2026-01"));
        assert_eq!(shopify_api_version("Unstable").as_deref(), Some("unstable"));
        for other in ["October", "October2024", "May24", "July2x", "unstable"] {
            assert_eq!(shopify_api_version(other), None, "{other}");
        }
    }

    #[test]
    fn import_specifiers_map_to_repository_files() {
        let found = module_candidates("web/app/api/route.ts", "../../lib/stripe");
        assert_eq!(found.first().map(String::as_str), Some("web/lib/stripe.ts"));
        assert!(found.contains(&"web/lib/stripe/index.ts".to_owned()));
        let esm = module_candidates("src/a.ts", "./client.js");
        assert!(esm.contains(&"src/client.js".to_owned()));
        assert!(esm.contains(&"src/client.ts".to_owned()));
        let alias = module_candidates("app/page.tsx", "@/lib/stripe");
        assert!(alias.contains(&"lib/stripe.ts".to_owned()));
        assert!(alias.contains(&"src/lib/stripe.ts".to_owned()));
        let nested = module_candidates("web/app/api/refunds/route.ts", "@/lib/clients");
        let at = |path: &str| nested.iter().position(|c| c == path);
        assert!(at("web/app/lib/clients.ts") < at("web/lib/clients/index.ts"));
        assert!(at("web/lib/clients/index.ts") < at("lib/clients.ts"));
        assert!(at("lib/clients.ts").is_some());
        assert_eq!(
            module_candidates("src/a.ts", "stripe"),
            Vec::<String>::new()
        );
        // documenso: `packages/ee` imports the client from the `@documenso/lib`
        // workspace package.
        let workspace = module_candidates(
            "packages/ee/server-only/stripe/get-invoices.ts",
            "@documenso/lib/server-only/stripe",
        );
        assert!(workspace.contains(&"packages/lib/server-only/stripe/index.ts".to_owned()));
        assert!(workspace.contains(&"packages/lib/src/server-only/stripe.ts".to_owned()));
        let entry = module_candidates("apps/web/a.ts", "@acme/billing");
        assert!(entry.contains(&"packages/billing/src/index.ts".to_owned()));
        assert!(entry.contains(&"packages/billing/index.ts".to_owned()));
        assert!(
            module_candidates("src/a.ts", "@/")
                .iter()
                .all(|c| !c.starts_with("packages/"))
        );
        assert_eq!(
            module_candidates("src/a.ts", "@scope/../x"),
            Vec::<String>::new()
        );
        assert_eq!(
            module_candidates("a.ts", "../outside"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn unreachable_code_is_dead() {
        let src = "function f() {\n  return 1;\n  g();\n}\nif (false) { h(); }\nif (true) {} else { k(); }\nm();\n";
        let tree = parse(Language::TypeScript, src).unwrap();
        let parents = Tree::new(tree.root_node());
        let calls: Vec<(String, bool)> = preorder(tree.root_node())
            .into_iter()
            .filter(|n| n.kind() == "call_expression")
            .map(|n| (src[n.byte_range()].to_owned(), is_dead(&parents, n, src)))
            .collect();
        assert_eq!(
            calls,
            [
                ("g()".to_owned(), true),
                ("h()".to_owned(), true),
                ("k()".to_owned(), true),
                ("m()".to_owned(), false),
            ]
        );
    }

    #[test]
    fn detects_supabase_client_and_chained_calls() {
        let src = r"
import { createClient } from '@supabase/supabase-js';

const supabase = createClient<Database>(process.env.SUPABASE_URL!, process.env.SUPABASE_KEY!);

export async function sync(table: string, fnName: string, file: Blob) {
  await supabase.from('products').upsert({ id: 'p1' }).select();
  await supabase.from('prices').select('*').eq('active', true).single();
  await supabase.from(table).delete().eq('id', 1);
  await supabase.rpc('get_stats', { days: 7 });
  await supabase.rpc(fnName);
  await supabase.auth.getUser();
  await supabase.auth.admin.deleteUser('u1');
  await supabase.storage.from('avatars').upload('a.png', file);
  await supabase.functions.invoke('send-email', { body: { ok: true } });
  const ch = supabase.channel('room1').on('postgres_changes', { event: '*' }, () => {});
  supabase.removeChannel(ch);
}
";
        let usages = crate::detect(
            Language::TypeScript,
            "src/admin.ts",
            src,
            &OperationIndex::new(),
        );
        let pairs: Vec<(&str, UsageKind, &str)> = usages
            .iter()
            .map(|u| (u.vendor.as_str(), u.kind, u.sdk_path.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("supabase", UsageKind::ClientInit, "createClient"),
                ("supabase", UsageKind::Call, "from.products.upsert"),
                ("supabase", UsageKind::Call, "from.prices.select"),
                ("supabase", UsageKind::Call, "from.delete"),
                ("supabase", UsageKind::Call, "rpc.get_stats"),
                ("supabase", UsageKind::Call, "rpc"),
                ("supabase", UsageKind::Call, "auth.getUser"),
                ("supabase", UsageKind::Call, "auth.admin.deleteUser"),
                ("supabase", UsageKind::Call, "storage.upload"),
                ("supabase", UsageKind::Call, "functions.invoke"),
                ("supabase", UsageKind::Call, "realtime.on"),
                ("supabase", UsageKind::Call, "realtime.removeChannel"),
            ]
        );
    }

    #[test]
    fn detects_supabase_ssr_typed_params_and_ignores_unrelated_create_client() {
        let src = r"
import { createServerClient, createBrowserClient } from '@supabase/ssr';
import type { SupabaseClient } from '@supabase/supabase-js';
import { createClient as createLocalClient } from '@/utils/supabase/server';

export function makeServer(cookies: any) {
  return createServerClient(url, key, { cookies });
}

export function makeBrowser() {
  return createBrowserClient(url, key);
}

export async function typedHelper(db: SupabaseClient<Database>) {
  await db.from('customers').insert({ id: '1' });
}

export async function viaWrapper() {
  const client = await createLocalClient();
  await client.from('subscriptions').update({ status: 'active' }).eq('id', 'sub_1');
  await client.auth.getSession();
}
";
        let usages = crate::detect(
            Language::TypeScript,
            "app/page.ts",
            src,
            &OperationIndex::new(),
        );
        let paths: Vec<(UsageKind, &str)> = usages
            .iter()
            .filter(|u| u.vendor == "supabase")
            .map(|u| (u.kind, u.sdk_path.as_str()))
            .collect();
        assert_eq!(
            paths,
            vec![
                (UsageKind::ClientInit, "createServerClient"),
                (UsageKind::ClientInit, "createBrowserClient"),
                (UsageKind::Call, "from.customers.insert"),
                (UsageKind::Call, "from.subscriptions.update"),
                (UsageKind::Call, "auth.getSession"),
            ]
        );

        // Unrelated `createClient` (e.g. Redis) must NOT be reported as Supabase.
        let redis = r"
import { createClient } from 'redis';
const client = createClient();
await client.connect();
";
        let redis_usages = crate::detect(
            Language::TypeScript,
            "src/cache.ts",
            redis,
            &OperationIndex::new(),
        );
        assert!(redis_usages.is_empty(), "{redis_usages:?}");
    }

    #[test]
    fn supabase_unscanned_import_await_member_and_require_create_client() {
        // Non-local packages and config/url/key/options constants are NOT Supabase clients.
        let ignored = r"
import { createServerClient } from 'third-party-pkg';
import { supabaseClient } from 'mock-supabase-helper';
import { supabaseConfig, supabaseUrl, supabaseKey, supabaseOptions } from '@/lib/supabase';
export async function noop() {
  const c = createServerClient();
  await c.from('t').select('*');
  await supabaseClient.from('t').select('*');
  supabaseConfig.from('t').select('*');
  supabaseUrl.from('t').select('*');
  supabaseKey.from('t').select('*');
  supabaseOptions.from('t').select('*');
}
";
        let ignored_usages = crate::detect(
            Language::TypeScript,
            "src/noop.ts",
            ignored,
            &OperationIndex::new(),
        );
        assert!(ignored_usages.is_empty(), "{ignored_usages:?}");

        // `(await createClient()).from(...)` unwraps await_expression inside members().
        let awaited = r"
import { createClient } from '@/utils/supabase/server';
export async function load() {
  await (await createClient()).from('orders').select('*');
  await (await createClient()).auth.getUser();
}
";
        let awaited_usages = crate::detect(
            Language::TypeScript,
            "app/orders/page.ts",
            awaited,
            &OperationIndex::new(),
        );
        let awaited_paths: Vec<(UsageKind, &str)> = awaited_usages
            .iter()
            .map(|u| (u.kind, u.sdk_path.as_str()))
            .collect();
        assert_eq!(
            awaited_paths,
            vec![
                (UsageKind::Call, "from.orders.select"),
                (UsageKind::Call, "auth.getUser"),
            ]
        );

        // `require(spec).createClient(...)` works for `@supabase/supabase-js` and ignores `redis`.
        let cjs = r"
const sb = require('@supabase/supabase-js').createClient(url, key);
const r = require('redis').createClient();
async function run() {
  await sb.from('items').select('*');
  await require('@supabase/supabase-js').createClient(url, key).from('logs').insert({ ok: true });
  await r.connect();
}
";
        let cjs_usages = crate::detect(
            Language::JavaScript,
            "scripts/sync.cjs",
            cjs,
            &OperationIndex::new(),
        );
        let cjs_paths: Vec<(UsageKind, &str)> = cjs_usages
            .iter()
            .map(|u| (u.kind, u.sdk_path.as_str()))
            .collect();
        assert_eq!(
            cjs_paths,
            vec![
                (
                    UsageKind::ClientInit,
                    "require('@supabase/supabase-js').createClient"
                ),
                (UsageKind::Call, "from.items.select"),
                (
                    UsageKind::ClientInit,
                    "require('@supabase/supabase-js').createClient"
                ),
                (UsageKind::Call, "from.logs.insert"),
            ]
        );
    }
}
