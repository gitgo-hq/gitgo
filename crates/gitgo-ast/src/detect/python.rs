//! Python detection.
//!
//! Bindings are scoped by function (and module), as Python scopes them. A
//! name holds an SDK object when it is the imported `stripe` or `shopify`
//! module (or a class or namespace imported from one), a `StripeClient(...)`
//! value, an alias or member of another binding, the result of a function
//! that returns one, a parameter annotated `StripeClient` or one every
//! same-file caller passes a client to, or an import of a repository module
//! that exports one.

mod http;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use gitgo_core::{FieldPath, FieldSegment, FieldUse, Language, OperationRef, UsageKind};
use tree_sitter::Node;

use super::{
    Binding, Collector, Context, Export, Exports, Found, Handle, Modules, join_path, parent_dir,
    shopify_resource_operation, under,
};
use crate::graphql;
use crate::index::OperationIndex;
use crate::prefilter::Vendors;
use crate::source::{SourceFile, Tree, is_event_name, is_field, named_children, preorder, prop};

/// Keyword arguments of module-style Stripe calls that configure the request
/// rather than form its body.
const REQUEST_OPTION_KWARGS: [&str; 5] = [
    "api_key",
    "idempotency_key",
    "stripe_account",
    "stripe_version",
    "stripe_context",
];

/// Stripe module classes whose methods never call the API.
const NON_RESOURCE_CLASSES: [&str; 6] = [
    "Webhook",
    "WebhookSignature",
    "StripeClient",
    "StripeObject",
    "ListObject",
    "SearchResultObject",
];

const SCOPE_KINDS: [&str; 2] = ["function_definition", "lambda"];

const MAX_ALIAS_DEPTH: u8 = 4;
const MAX_OBJECT_DEPTH: u8 = 12;
const MAX_SUPABASE_CHAIN_DEPTH: usize = 32;
/// Rounds of binding propagation (aliases of aliases, clients passed on).
const BINDING_ROUNDS: usize = 4;
/// The most event-type tests an `or` chain may join for the branch it
/// guards to be inferred. Each test in a chain climbs the whole chain, so
/// the work grows with the square of its length; handlers test a few
/// types, and a chain of hundreds is generated or hostile.
const MAX_TYPE_TESTS: usize = 64;

/// What inferring the branch one `or` chain of type tests guards may still
/// look at.
struct TypeTests<'a> {
    /// Tests left to look at, from [`MAX_TYPE_TESTS`].
    remaining: usize,
    /// Whether a bare name compared in the chain reads an event's type, as
    /// `t` does after `t = event.type`. Every test in one chain sits in the
    /// same scope after the same statements, so the answer holds for each
    /// use of the name, and finding it walks the whole function.
    names: HashMap<&'a str, bool>,
}

/// What a declared name holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decl {
    Client(Binding),
    /// `import app.billing as billing`.
    Module(Arc<Exports>),
    /// A function defined in this file, by node id.
    Function(usize),
    /// An imported function that returns an SDK object.
    Factory(Binding),
    /// A verified Stripe webhook event: the result of
    /// `stripe.Webhook.construct_event(...)` or `client.construct_event(...)`,
    /// or annotated `stripe.Event`.
    Event,
    /// Declared, value unknown.
    Unknown,
    /// Declared with a value or type that is not an SDK object.
    Other,
}

pub(super) fn detect(file: SourceFile<'_>, root: Node<'_>, cx: &Context<'_>, out: &mut Collector) {
    let mut py = Py::analyse(file, root, cx, out);
    py.report();
}

/// What the module defines at top level that holds an SDK object.
pub(super) fn exports(file: SourceFile<'_>, root: Node<'_>, cx: &Context<'_>) -> Exports {
    let mut sink = Collector::new(Language::Python);
    let py = Py::analyse(file, root, cx, &mut sink);
    py.exports()
}

struct Py<'a, 't, 'o> {
    file: SourceFile<'a>,
    root: Node<'t>,
    nodes: Vec<Node<'t>>,
    /// Parents and dead code, for walking up the tree.
    tree: Tree<'t>,
    vendors: Vendors,
    index: &'o OperationIndex,
    modules: &'o Modules,
    /// Local names of `stripe.StripeClient`.
    client_ctors: HashSet<String>,
    /// Local names of `supabase.create_client`.
    supabase_ctors: HashSet<String>,
    /// Scope node id → declared names.
    scopes: HashMap<usize, HashMap<String, Decl>>,
    functions: HashMap<usize, Node<'t>>,
    /// Function node id → what it returns, when that is an SDK object.
    returns: HashMap<usize, Binding>,
    /// `self.x` attributes (and class attributes) holding an SDK object.
    self_members: HashMap<String, Binding>,
    /// The file imports the Stripe SDK, directly or through a module.
    stripe_bound: bool,
    /// Scope node id → name → each `name = x.type` in that scope, in order,
    /// as (end of the assignment, start and end of `x`). Built once per
    /// scope: comparisons look a name up here instead of walking the scope.
    type_reads: RefCell<HashMap<usize, Rc<TypeReads>>>,
    /// Plain-HTTP (`requests`/`httpx`) client bindings and wrapper table.
    http: http::HttpState<'t>,
    out: &'o mut Collector,
}

type TypeReads = HashMap<String, Vec<(usize, usize, usize)>>;

struct Chain<'a> {
    root: &'a str,
    props: Vec<&'a str>,
}

enum SupabaseStep<'a, 't> {
    Attr(&'a str),
    Call(Node<'t>),
}

fn is_capitalized(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
}

fn is_stripe_client_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("stripe_client") || lower.ends_with("stripeclient")
}

/// How a function binds a name (`Py::function_binding`).
enum NameBinding<'x> {
    /// The function does not bind it: an enclosing scope decides.
    Unbound,
    /// Every binding assigns a string literal; the first one.
    Document(Node<'x>),
    /// A parameter, or a binding to something other than a string literal.
    Other,
}

fn unwrap_expr(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "await" | "parenthesized_expression") {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// `stripe = None`, the usual fallback of an optional import
/// (`try: import stripe` / `except ImportError: stripe = None`). It does not
/// replace the imported module for the code that runs.
fn is_none_fallback(assignment: Node<'_>) -> bool {
    assignment
        .child_by_field_name("right")
        .is_some_and(|right| right.kind() == "none")
}

fn is_call_function(tree: &Tree<'_>, node: Node<'_>) -> bool {
    tree.parent(node)
        .is_some_and(|p| p.kind() == "call" && is_field(p, "function", node))
}

/// Positional and keyword arguments of a call.
fn call_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .filter(|a| a.kind() == "argument_list")
        .map(|a| {
            named_children(a)
                .into_iter()
                .filter(|n| n.kind() != "comment")
                .collect()
        })
        .unwrap_or_default()
}

/// An identifier that names something rather than reading a variable:
/// `x.<name>`, `f(<name>=...)`, `def <name>`.
fn is_name_position(tree: &Tree<'_>, node: Node<'_>) -> bool {
    let Some(parent) = tree.parent(node) else {
        return false;
    };
    match parent.kind() {
        "attribute" => is_field(parent, "attribute", node),
        "keyword_argument" | "function_definition" | "class_definition" => {
            is_field(parent, "name", node)
        }
        _ => false,
    }
}

fn enclosing_scope<'t>(tree: &Tree<'t>, node: Node<'t>) -> Node<'t> {
    let mut current = node;
    while let Some(parent) = tree.parent(current) {
        if SCOPE_KINDS.contains(&parent.kind()) {
            return parent;
        }
        current = parent;
    }
    current
}

/// The nodes of `scope` in document order, less those of the functions and
/// lambdas in it: the code whose enclosing scope is `scope`.
fn own_nodes(scope: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if node != scope && SCOPE_KINDS.contains(&node.kind()) {
            continue;
        }
        out.push(node);
        stack.extend(crate::source::children(node).into_iter().rev());
    }
    out
}

fn is_scope(node: Node<'_>) -> bool {
    node.kind() == "module" || SCOPE_KINDS.contains(&node.kind())
}

/// The scope a declaration at `node` belongs to (never `node` itself).
fn scope_of<'t>(tree: &Tree<'t>, node: Node<'t>) -> Node<'t> {
    tree.scope_above(node, is_scope).unwrap_or(node)
}

/// True when `node` sits directly in a class body (`class A: x = ...`).
fn in_class_body(tree: &Tree<'_>, node: Node<'_>) -> bool {
    let mut current = tree.parent(node);
    while let Some(parent) = current {
        match parent.kind() {
            "expression_statement" | "block" | "decorated_definition" => {
                current = tree.parent(parent);
            }
            "class_definition" => return true,
            _ => return false,
        }
    }
    false
}

/// `False`, `True`, `None`, `0` or `1` conditions, through parentheses.
fn constant_truth(condition: Node<'_>, src: &str) -> Option<bool> {
    let mut node = condition;
    while node.kind() == "parenthesized_expression" {
        node = node.named_child(0)?;
    }
    match node.kind() {
        "false" | "none" => Some(false),
        "true" => Some(true),
        "integer" => match src.get(node.byte_range())? {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        },
        _ => None,
    }
}

/// Code that cannot run: after `return`, `raise`, `break` or `continue` in
/// the same block, or under `if False:` / `while False:`. Stops at the
/// enclosing function, which may still be called.
fn is_dead<'t>(tree: &Tree<'t>, node: Node<'t>, src: &str) -> bool {
    tree.is_dead(node, |parent, current| {
        match parent.kind() {
            "block" | "module" => {
                let after_exit = tree.after_exit(parent, current, |s| {
                    matches!(
                        s.kind(),
                        "return_statement"
                            | "raise_statement"
                            | "break_statement"
                            | "continue_statement"
                    )
                });
                if after_exit {
                    return Some(true);
                }
            }
            "if_statement" | "while_statement" => {
                let truth = parent
                    .child_by_field_name("condition")
                    .and_then(|c| constant_truth(c, src));
                let body = if parent.kind() == "if_statement" {
                    "consequence"
                } else {
                    "body"
                };
                if truth == Some(false) && is_field(parent, body, current) {
                    return Some(true);
                }
                if truth == Some(true)
                    && parent.kind() == "if_statement"
                    && matches!(current.kind(), "else_clause" | "elif_clause")
                {
                    return Some(true);
                }
            }
            _ => {}
        }
        SCOPE_KINDS.contains(&parent.kind()).then_some(false)
    })
}

/// Files a module import may name: `app.billing` → `app/billing.py`,
/// `app/billing/__init__.py` (also under `src/`); `.billing` from
/// `app/views.py` → `app/billing.py`.
pub(super) fn module_candidates(from: &str, module: &str, level: usize) -> Vec<String> {
    let path = module.replace('.', "/");
    if level == 0 {
        if path.is_empty() {
            return Vec::new();
        }
        return vec![
            format!("{path}.py"),
            format!("{path}/__init__.py"),
            format!("src/{path}.py"),
            format!("src/{path}/__init__.py"),
        ];
    }
    // One `.` is the file's own directory; each more is one directory up.
    // Above the repository root nothing is a file of it, so the climb ends
    // there whatever the level (`from <500,000 dots> import x`).
    let mut base = parent_dir(from);
    for _ in 1..level {
        if base.is_empty() {
            return Vec::new();
        }
        base = parent_dir(base);
    }
    if path.is_empty() {
        return vec![join_path(base, "__init__.py")];
    }
    let joined = join_path(base, &path);
    vec![format!("{joined}.py"), format!("{joined}/__init__.py")]
}

impl<'a, 't, 'o> Py<'a, 't, 'o> {
    fn analyse(
        file: SourceFile<'a>,
        root: Node<'t>,
        cx: &'o Context<'o>,
        out: &'o mut Collector,
    ) -> Self {
        let mut py = Py {
            file,
            root,
            nodes: preorder(root),
            tree: Tree::new(root),
            vendors: cx.vendors,
            index: cx.index,
            modules: cx.modules,
            client_ctors: HashSet::new(),
            supabase_ctors: HashSet::new(),
            scopes: HashMap::new(),
            functions: HashMap::new(),
            returns: HashMap::new(),
            self_members: HashMap::new(),
            stripe_bound: false,
            type_reads: RefCell::new(HashMap::new()),
            http: http::HttpState::default(),
            out,
        };
        let nodes = py.nodes.clone();
        for &node in &nodes {
            match node.kind() {
                "import_statement" => py.import(node),
                "import_from_statement" => py.import_from(node),
                _ => {}
            }
        }
        for &node in &nodes {
            py.declare(node);
        }
        for _ in 0..BINDING_ROUNDS {
            let mut changed = false;
            for &node in &nodes {
                changed |= py.classify(node);
            }
            if !changed {
                break;
            }
        }
        py
    }

    fn text(&self, node: Node<'t>) -> &'a str {
        self.file.text(node)
    }

    fn parent(&self, node: Node<'t>) -> Option<Node<'t>> {
        self.tree.parent(node)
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

    fn push_found(&mut self, mut found: Found, name_only: bool) {
        found.name_only = name_only;
        self.out.push(found);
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

    fn lookup(&self, name: &str, at: Node<'t>) -> Option<&Decl> {
        // From scope to scope: only scopes declare names.
        let mut node = if is_scope(at) {
            Some(at)
        } else {
            self.tree.scope_above(at, is_scope)
        };
        while let Some(n) = node {
            if let Some(decl) = self.scopes.get(&n.id()).and_then(|s| s.get(name)) {
                return Some(decl);
            }
            node = self.tree.scope_above(n, is_scope);
        }
        None
    }

    fn load(&self, module: &str, level: usize) -> Option<Arc<Exports>> {
        let candidates = module_candidates(self.file.path, module, level);
        if candidates.is_empty() {
            return None;
        }
        self.modules.load(&candidates)
    }

    fn export_decl(&mut self, export: Option<&Export>) -> Option<Decl> {
        let (decl, binding) = match export? {
            Export::Value(binding) => (Decl::Client(binding.clone()), binding),
            Export::Factory(binding) => (Decl::Factory(binding.clone()), binding),
            Export::ObjectFactory(_) | Export::Type(_) => return None,
        };
        if binding.handle.vendor() == "stripe" {
            self.stripe_bound = true;
        }
        Some(decl)
    }

    /// A repository module bound to a name (`import billing`, `from app
    /// import billing`). It binds Stripe when it holds a Stripe object, as
    /// importing that object by name does.
    fn module_decl(&mut self, exports: Option<Arc<Exports>>) -> Decl {
        let Some(exports) = exports else {
            return Decl::Unknown;
        };
        let stripe = exports.values().any(|export| {
            matches!(export, Export::Value(b) | Export::Factory(b) if b.handle.vendor() == "stripe")
        });
        if stripe {
            self.stripe_bound = true;
        }
        Decl::Module(exports)
    }

    /// `(imported, local)` for each name of an import statement.
    fn imported_names(&self, node: Node<'t>) -> Vec<(&'a str, &'a str)> {
        let mut cursor = node.walk();
        let names: Vec<Node<'t>> = node.children_by_field_name("name", &mut cursor).collect();
        names
            .into_iter()
            .filter_map(|name| match name.kind() {
                "aliased_import" => Some((
                    self.text(name.child_by_field_name("name")?),
                    self.text(name.child_by_field_name("alias")?),
                )),
                _ => Some((self.text(name), self.text(name))),
            })
            .collect()
    }

    /// `import stripe`, `import shopify as shop`, `import app.billing as billing`.
    fn import(&mut self, node: Node<'t>) {
        let scope = scope_of(&self.tree, node);
        for (module, local) in self.imported_names(node) {
            let top = module.split('.').next().unwrap_or(module);
            let aliased = module != local;
            let decl = if top == "stripe" {
                self.stripe_bound = true;
                Decl::Client(Binding::new(Handle::StripeModule))
            } else if top == "shopify" {
                Decl::Client(Binding::new(Handle::ShopifyModule))
            } else if module == "supabase" || module == "supabase.client" {
                // `import supabase`, `import supabase as sb`, `import supabase.client`.
                // Only the SDK package itself: `import app.supabase` is a local module.
                Decl::Client(Binding::new(Handle::SupabaseModule))
            } else if aliased || top == module {
                // `import billing` binds the module itself; `import
                // app.billing` binds only the package `app`.
                let exports = self.load(module, 0);
                self.module_decl(exports)
            } else {
                Decl::Unknown
            };
            let local = if aliased { local } else { top };
            self.declare_in(scope, local, decl);
        }
    }

    /// `from stripe import StripeClient`, `from stripe import PaymentIntent as PI`,
    /// `from shopify import Product`, `from .client import client`.
    fn import_from(&mut self, node: Node<'t>) {
        let Some(module_node) = node.child_by_field_name("module_name") else {
            return;
        };
        let scope = scope_of(&self.tree, node);
        let (module, level) = if module_node.kind() == "relative_import" {
            let mut level = 0;
            let mut name = "";
            for child in named_children(module_node) {
                match child.kind() {
                    "import_prefix" => level = self.text(child).matches('.').count(),
                    "dotted_name" => name = self.text(child),
                    _ => {}
                }
            }
            (name, level)
        } else {
            (self.text(module_node), 0)
        };
        let names = self.imported_names(node);
        let mut segments = module.split('.');
        let top = segments.next().unwrap_or_default();
        let sub: Vec<&str> = segments.collect();
        if level == 0 && top == "stripe" {
            self.stripe_bound = true;
            for (imported, local) in names {
                let decl = if imported == "StripeClient" {
                    self.client_ctors.insert(local.to_owned());
                    Decl::Other
                } else {
                    Decl::Client(
                        Binding::new(Handle::StripeModule)
                            .member(sub.iter().copied().chain([imported])),
                    )
                };
                self.declare_in(scope, local, decl);
            }
            return;
        }
        if level == 0 && top == "shopify" {
            for (imported, local) in names {
                let decl = Decl::Client(
                    Binding::new(Handle::ShopifyModule)
                        .member(sub.iter().copied().chain([imported])),
                );
                self.declare_in(scope, local, decl);
            }
            return;
        }
        if level == 0 && top == "supabase" {
            // `from supabase import create_client [as make]` and
            // `from supabase.client import create_client [as make]`.
            let is_client_module = sub.is_empty() || sub == ["client"];
            for (imported, local) in names {
                let decl = if imported == "create_client" && is_client_module {
                    self.supabase_ctors.insert(local.to_owned());
                    Decl::Other
                } else if imported == "client" && sub.is_empty() {
                    Decl::Client(Binding::new(Handle::SupabaseModule).member(["client"]))
                } else {
                    Decl::Other
                };
                self.declare_in(scope, local, decl);
            }
            return;
        }
        let exports = self.load(module, level);
        for (imported, local) in names {
            let export = exports.as_ref().and_then(|e| e.get(imported)).cloned();
            let decl = if let Some(decl) = self.export_decl(export.as_ref()) {
                decl
            } else {
                // `from app import billing`: a submodule.
                let submodule = if module.is_empty() {
                    imported.to_owned()
                } else {
                    format!("{module}.{imported}")
                };
                let exports = self.load(&submodule, level);
                self.module_decl(exports)
            };
            self.declare_in(scope, local, decl);
        }
    }

    /// Record every declared name with what is known before propagation.
    fn declare(&mut self, node: Node<'t>) {
        match node.kind() {
            "assignment" => {
                let Some(left) = node.child_by_field_name("left") else {
                    return;
                };
                if in_class_body(&self.tree, node) {
                    return;
                }
                let scope = scope_of(&self.tree, node);
                if left.kind() != "identifier" {
                    if matches!(
                        left.kind(),
                        "pattern_list" | "tuple_pattern" | "list_pattern"
                    ) {
                        for name in named_children(left) {
                            if name.kind() == "identifier" {
                                self.declare_in(scope, self.text(name), Decl::Unknown);
                            }
                        }
                    }
                    return;
                }
                let decl = if let Some(annotation) = node.child_by_field_name("type") {
                    self.typed_decl(annotation)
                } else {
                    match node.child_by_field_name("right").map(unwrap_expr) {
                        Some(v) if v.kind() == "lambda" => {
                            self.functions.insert(v.id(), v);
                            Decl::Function(v.id())
                        }
                        Some(v)
                            if matches!(
                                v.kind(),
                                "string"
                                    | "integer"
                                    | "float"
                                    | "list"
                                    | "dictionary"
                                    | "tuple"
                                    | "set"
                                    | "true"
                                    | "false"
                                    | "none"
                                    | "list_comprehension"
                                    | "dictionary_comprehension"
                            ) =>
                        {
                            Decl::Other
                        }
                        _ => Decl::Unknown,
                    }
                };
                let imported = matches!(
                    self.scopes
                        .get(&scope.id())
                        .and_then(|s| s.get(self.text(left))),
                    Some(Decl::Client(_) | Decl::Module(_))
                );
                if !imported {
                    self.declare_in(scope, self.text(left), decl);
                } else if !is_none_fallback(node) {
                    // `import stripe` and later `stripe = theme.pattern`: the
                    // name holds one of two values, so it no longer traces
                    // back to the SDK. Propagation restores the binding when
                    // the new value is itself an SDK object.
                    self.declare_in(scope, self.text(left), Decl::Unknown);
                }
            }
            "function_definition" => {
                self.functions.insert(node.id(), node);
                if let Some(name) = node.child_by_field_name("name")
                    && !in_class_body(&self.tree, node)
                {
                    self.declare_in(
                        scope_of(&self.tree, node),
                        self.text(name),
                        Decl::Function(node.id()),
                    );
                }
                self.declare_parameters(node);
            }
            "lambda" => {
                self.functions.insert(node.id(), node);
                self.declare_parameters(node);
            }
            "class_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.declare_in(scope_of(&self.tree, node), self.text(name), Decl::Other);
                }
            }
            "for_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let scope = scope_of(&self.tree, node);
                    if left.kind() == "identifier" {
                        self.declare_in(scope, self.text(left), Decl::Other);
                    }
                }
            }
            _ => {}
        }
    }

    fn declare_parameters(&mut self, function: Node<'t>) {
        let Some(params) = function.child_by_field_name("parameters") else {
            return;
        };
        for param in named_children(params) {
            let (name, annotation) = match param.kind() {
                "identifier" => (Some(param), None),
                "typed_parameter" => (param.named_child(0), param.child_by_field_name("type")),
                "default_parameter" => (param.child_by_field_name("name"), None),
                "typed_default_parameter" => (
                    param.child_by_field_name("name"),
                    param.child_by_field_name("type"),
                ),
                _ => (None, None),
            };
            let Some(name) = name.filter(|n| n.kind() == "identifier") else {
                continue;
            };
            let name = self.text(name);
            let decl = match annotation {
                Some(annotation) => self.typed_decl(annotation),
                None if matches!(name, "self" | "cls") => Decl::Other,
                None => Decl::Unknown,
            };
            self.declare_in(function, name, decl);
        }
    }

    /// What an annotation says a name holds: `StripeClient`,
    /// `stripe.StripeClient`, `Optional[StripeClient]`, `"StripeClient"`.
    fn typed_decl(&self, annotation: Node<'t>) -> Decl {
        let text = self.text(annotation);
        let tokens: Vec<&str> = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|t| !t.is_empty())
            .collect();
        for token in &tokens {
            if self.is_event_type(token, annotation) {
                return Decl::Event;
            }
            if self.client_ctors.contains(*token) {
                return Decl::Client(Binding::new(Handle::StripeClient));
            }
            if let Some((module, "StripeClient")) = token.rsplit_once('.') {
                let bound = matches!(
                    self.lookup(module, annotation),
                    Some(Decl::Client(b)) if b.handle == Handle::StripeModule && b.prefix.is_empty()
                );
                if bound {
                    return Decl::Client(Binding::new(Handle::StripeClient));
                }
            }
        }
        if self.vendors.stripe
            && tokens
                .iter()
                .any(|t| *t == "StripeClient" || t.ends_with(".StripeClient"))
        {
            return Decl::Client(Binding::by_name(Handle::StripeClient));
        }
        if tokens.iter().any(|t| matches!(*t, "Any" | "typing.Any")) {
            return Decl::Unknown;
        }
        Decl::Other
    }

    // ---- propagation -----------------------------------------------------

    fn classify(&mut self, node: Node<'t>) -> bool {
        match node.kind() {
            "assignment" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return false;
                };
                if left.kind() == "identifier"
                    && !in_class_body(&self.tree, node)
                    && self.is_event_source(right)
                {
                    return self.declare_in(
                        scope_of(&self.tree, node),
                        self.text(left),
                        Decl::Event,
                    );
                }
                let Some(binding) = self.value_binding(right) else {
                    return false;
                };
                if in_class_body(&self.tree, node) && left.kind() == "identifier" {
                    return self.set_member(format!("self.{}", self.text(left)), binding);
                }
                match left.kind() {
                    "identifier" => self.declare_in(
                        scope_of(&self.tree, node),
                        self.text(left),
                        Decl::Client(binding),
                    ),
                    "attribute" => {
                        let object = left.child_by_field_name("object");
                        let attribute = left.child_by_field_name("attribute");
                        match (object, attribute) {
                            (Some(o), Some(a))
                                if o.kind() == "identifier"
                                    && matches!(self.text(o), "self" | "cls") =>
                            {
                                self.set_member(format!("self.{}", self.text(a)), binding)
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                }
            }
            "call" => self.propagate_arguments(node),
            "function_definition" | "lambda" => {
                let Some(binding) = self.returned_binding(node) else {
                    return false;
                };
                if self.returns.get(&node.id()) == Some(&binding) {
                    return false;
                }
                self.returns.insert(node.id(), binding);
                true
            }
            _ => false,
        }
    }

    fn set_member(&mut self, key: String, binding: Binding) -> bool {
        if self.self_members.get(&key) == Some(&binding) {
            return false;
        }
        self.self_members.insert(key, binding);
        true
    }

    /// `charge(client, id)` calling a same-file `def charge(api, id)`: the
    /// unannotated `api` holds what the caller passes.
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
        let mut position = 0;
        for arg in call_arguments(call) {
            let (param, value) = if arg.kind() == "keyword_argument" {
                let (Some(name), Some(value)) = (
                    arg.child_by_field_name("name"),
                    arg.child_by_field_name("value"),
                ) else {
                    continue;
                };
                (Some(self.text(name)), value)
            } else {
                position += 1;
                (params.get(position - 1).copied().flatten(), arg)
            };
            let Some(param) = param else {
                continue;
            };
            let Some(binding) = self.value_binding(value) else {
                continue;
            };
            let current = self.scopes.get(&id).and_then(|s| s.get(param));
            if matches!(current, Some(Decl::Unknown)) {
                changed |= self.declare_in(function, param, Decl::Client(binding));
            }
        }
        changed
    }

    fn parameter_names(&self, function: Node<'t>) -> Vec<Option<&'a str>> {
        let Some(params) = function.child_by_field_name("parameters") else {
            return Vec::new();
        };
        named_children(params)
            .into_iter()
            .filter(|p| p.kind() != "comment")
            .map(|p| {
                let name = match p.kind() {
                    "identifier" => Some(p),
                    "typed_parameter" => p.named_child(0),
                    "default_parameter" | "typed_default_parameter" => {
                        p.child_by_field_name("name")
                    }
                    _ => None,
                };
                name.filter(|n| n.kind() == "identifier")
                    .map(|n| self.text(n))
            })
            .collect()
    }

    fn returned_binding(&self, function: Node<'t>) -> Option<Binding> {
        let body = function.child_by_field_name("body")?;
        if function.kind() == "lambda" {
            return self.value_binding(body);
        }
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            if node.kind() == "return_statement" {
                if let Some(value) = node.named_child(0)
                    && let Some(binding) = self.value_binding(value)
                {
                    return Some(binding);
                }
                continue;
            }
            for child in named_children(node) {
                if !matches!(
                    child.kind(),
                    "function_definition" | "lambda" | "class_definition"
                ) {
                    stack.push(child);
                }
            }
        }
        None
    }

    fn value_binding(&self, expr: Node<'t>) -> Option<Binding> {
        let expr = unwrap_expr(expr);
        match expr.kind() {
            "call" => {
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
                    "attribute" => {
                        if let Some(chain) = self.chain(callee)
                            && let [name] = chain.props.as_slice()
                            && let Some(Decl::Module(exports)) = self.lookup(chain.root, expr)
                        {
                            return match exports.get(*name)? {
                                Export::Factory(binding) => Some(binding.clone()),
                                Export::Value(_) | Export::ObjectFactory(_) | Export::Type(_) => {
                                    None
                                }
                            };
                        }
                        if let Some((binding, path)) = self.supabase_path(callee)
                            && path == ["schema"]
                        {
                            return Some(Binding {
                                handle: Handle::SupabaseClient,
                                prefix: Vec::new(),
                                name_only: binding.name_only,
                            });
                        }
                        None
                    }
                    _ => None,
                }
            }
            "identifier" => match self.lookup(self.text(expr), expr)? {
                Decl::Client(binding) => Some(binding.clone()),
                _ => None,
            },
            "attribute" => {
                let chain = self.chain(expr)?;
                let (binding, start) = self.bound_receiver(&chain, expr)?;
                Some(binding.member(chain.props[start..].iter().copied()))
            }
            _ => None,
        }
    }

    /// `StripeClient(...)`, `stripe.StripeClient(...)`, `shopify.GraphQL()`,
    /// `create_client(...)`, `supabase.create_client(...)`.
    fn constructed(&self, call: Node<'t>) -> Option<Binding> {
        let function = unwrap_expr(call.child_by_field_name("function")?);
        match function.kind() {
            "identifier" => {
                let name = self.text(function);
                if self.supabase_ctors.contains(name) {
                    return Some(Binding::new(Handle::SupabaseClient));
                }
                self.client_ctors
                    .contains(name)
                    .then(|| Binding::new(Handle::StripeClient))
            }
            "attribute" => {
                let chain = self.chain(function)?;
                let (base, start) = self.receiver(&chain, call)?;
                let path: Vec<&str> = base
                    .prefix
                    .iter()
                    .map(String::as_str)
                    .chain(chain.props[start..].iter().copied())
                    .collect();
                let handle = match (base.handle, path.as_slice()) {
                    (Handle::StripeModule, ["StripeClient"]) => Handle::StripeClient,
                    (Handle::ShopifyModule, ["GraphQL"]) => Handle::ShopifyGraphql,
                    (Handle::SupabaseModule, ["create_client"] | ["client", "create_client"]) => {
                        Handle::SupabaseClient
                    }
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

    /// The text of a plain string literal (`"PaymentIntent"`), as a slice of
    /// the source.
    fn literal_text(&self, node: Node<'t>) -> Option<&'a str> {
        if node.kind() != "string" {
            return None;
        }
        let parts: Vec<Node<'t>> = named_children(node)
            .into_iter()
            .filter(|n| !matches!(n.kind(), "string_start" | "string_end"))
            .collect();
        match parts.as_slice() {
            [] => Some(""),
            [content] if content.kind() == "string_content" => Some(self.text(*content)),
            _ => None,
        }
    }

    /// `stripe.Event` (or `Event` imported from `stripe`) in an annotation.
    fn is_event_type(&self, token: &str, at: Node<'t>) -> bool {
        let (module, name) = token.rsplit_once('.').unwrap_or(("", token));
        if name != "Event" {
            return false;
        }
        let event_binding = |decl: Option<&Decl>, prefix: &[&str]| {
            matches!(
                decl,
                Some(Decl::Client(b)) if b.handle == Handle::StripeModule && b.prefix == prefix
            )
        };
        if module.is_empty() {
            event_binding(self.lookup(name, at), &["Event"])
        } else {
            event_binding(self.lookup(module, at), &[])
        }
    }

    /// `stripe.Webhook.construct_event(...)` or `client.construct_event(...)`
    /// on a receiver that traces back to the SDK.
    fn is_event_source(&self, expr: Node<'t>) -> bool {
        let expr = unwrap_expr(expr);
        if expr.kind() != "call" {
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
        if binding.name_only {
            return false;
        }
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(chain.props[start..].iter().copied())
            .collect();
        matches!(
            (binding.handle, rest.as_slice()),
            (Handle::StripeModule, ["Webhook", "construct_event"])
                | (Handle::StripeClient, ["construct_event"])
        )
    }

    // ---- receivers -------------------------------------------------------

    fn chain(&self, mut node: Node<'t>) -> Option<Chain<'a>> {
        let mut props = Vec::new();
        loop {
            match node.kind() {
                "attribute" => {
                    props.push(self.text(node.child_by_field_name("attribute")?));
                    node = node.child_by_field_name("object")?;
                }
                // `getattr(stripe, "PaymentIntent")` names a member.
                "call" => {
                    let function = node.child_by_field_name("function")?;
                    if function.kind() != "identifier" || self.text(function) != "getattr" {
                        return None;
                    }
                    let args = call_arguments(node);
                    let [object, name] = args.as_slice() else {
                        return None;
                    };
                    props.push(self.literal_text(*name)?);
                    node = *object;
                }
                "identifier" => break,
                _ => return None,
            }
        }
        props.reverse();
        Some(Chain {
            root: self.text(node),
            props,
        })
    }

    fn bound_receiver(&self, chain: &Chain<'_>, at: Node<'t>) -> Option<(Binding, usize)> {
        if matches!(chain.root, "self" | "cls") {
            let first = chain.props.first()?;
            return self
                .self_members
                .get(&format!("self.{first}"))
                .map(|b| (b.clone(), 1));
        }
        match self.lookup(chain.root, at)? {
            Decl::Client(binding) => Some((binding.clone(), 0)),
            Decl::Module(exports) => match chain.props.first().and_then(|f| exports.get(*f)) {
                Some(Export::Value(binding)) => Some((binding.clone(), 1)),
                _ => None,
            },
            _ => None,
        }
    }

    /// [`Self::bound_receiver`], falling back to naming conventions (`stripe`
    /// or `shopify` never imported, `stripe_client`, `self.stripe_client`)
    /// as a name-only match.
    fn receiver(&self, chain: &Chain<'_>, at: Node<'t>) -> Option<(Binding, usize)> {
        if let Some(found) = self.bound_receiver(chain, at) {
            return Some(found);
        }
        if matches!(chain.root, "self" | "cls") {
            let first = chain.props.first()?;
            return (self.vendors.stripe && is_stripe_client_name(first))
                .then(|| (Binding::by_name(Handle::StripeClient), 1));
        }
        if !matches!(self.lookup(chain.root, at), None | Some(Decl::Unknown)) {
            return None;
        }
        let handle = if self.vendors.stripe && chain.root == "stripe" {
            Handle::StripeModule
        } else if self.vendors.stripe && is_stripe_client_name(chain.root) {
            Handle::StripeClient
        } else if self.vendors.shopify && chain.root == "shopify" {
            Handle::ShopifyModule
        } else {
            return None;
        };
        Some((Binding::by_name(handle), 0))
    }

    // ---- report ----------------------------------------------------------

    fn report(&mut self) {
        let nodes = std::mem::take(&mut self.nodes);
        if self.vendors.http {
            self.init_http(&nodes);
        }
        for node in nodes {
            if !matches!(
                node.kind(),
                "assignment"
                    | "call"
                    | "comparison_operator"
                    | "match_statement"
                    | "function_definition"
            ) || is_dead(&self.tree, node, self.file.src)
            {
                continue;
            }
            match node.kind() {
                "assignment" => {
                    self.module_setting(node);
                    self.typed_assignment(node);
                }
                "function_definition" => self.typed_parameters(node),
                "call" => self.call(node),
                "comparison_operator" => self.dispatch_comparison(node),
                _ => self.dispatch_match(node),
            }
        }
    }

    /// `stripe.api_key = ...` and `stripe.api_version = '...'`.
    fn module_setting(&mut self, assignment: Node<'t>) {
        let Some(left) = assignment.child_by_field_name("left") else {
            return;
        };
        let Some(chain) = self.chain(left) else {
            return;
        };
        let Some((binding, start)) = self.receiver(&chain, assignment) else {
            return;
        };
        if binding.handle != Handle::StripeModule || !binding.prefix.is_empty() {
            return;
        }
        match &chain.props[start..] {
            ["api_key"] => self.push_found(
                Found::new(
                    "stripe",
                    UsageKind::ClientInit,
                    self.file.span(assignment),
                    "api_key".to_owned(),
                ),
                binding.name_only,
            ),
            ["api_version"] => {
                let Some(right) = assignment.child_by_field_name("right") else {
                    return;
                };
                if let Some(version) = self.file.string_value(right) {
                    self.version_pin("stripe", right, version, binding.name_only);
                }
            }
            _ => {}
        }
    }

    fn call(&mut self, call: Node<'t>) {
        if self.vendors.http && self.http_call(call) {
            return;
        }
        let Some(raw_function) = call.child_by_field_name("function") else {
            return;
        };
        let function = unwrap_expr(raw_function);
        if let Some(binding) = self.constructed(call) {
            if binding.handle == Handle::StripeClient {
                self.stripe_client_init(call, function, binding.name_only);
            } else if binding.handle == Handle::SupabaseClient {
                self.push_found(
                    Found::new(
                        "supabase",
                        UsageKind::ClientInit,
                        self.file.span(call),
                        "createClient".to_owned(),
                    ),
                    binding.name_only,
                );
            }
            return;
        }
        if function.kind() == "attribute"
            && let Some((binding, path)) = self.supabase_path(function)
        {
            self.supabase_call(call, &path, binding.name_only);
            return;
        }
        if function.kind() == "attribute" {
            // `shopify.GraphQL().execute(...)`
            let object = function.child_by_field_name("object");
            let attribute = function.child_by_field_name("attribute");
            if let (Some(object), Some(attribute)) = (object, attribute)
                && object.kind() == "call"
                && self.text(attribute) == "execute"
            {
                if let Some(binding) = self
                    .constructed(object)
                    .filter(|b| b.handle == Handle::ShopifyGraphql)
                {
                    self.graphql_execute(call, binding.name_only);
                }
                return;
            }
        }
        let Some(chain) = self.chain(function) else {
            return;
        };
        let Some((binding, start)) = self.receiver(&chain, call) else {
            return;
        };
        let rest: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(chain.props[start..].iter().copied())
            .collect();
        match binding.handle {
            Handle::StripeModule => self.stripe_module_call(call, &rest, binding.name_only),
            Handle::StripeClient => self.stripe_client_call(call, &rest, binding.name_only),
            Handle::ShopifyModule => self.shopify_call(call, &rest, binding.name_only),
            Handle::ShopifyGraphql => {
                if rest == ["execute"] {
                    self.graphql_execute(call, binding.name_only);
                }
            }
            Handle::ShopifyApi
            | Handle::ShopifyRest
            | Handle::ShopifyRestAdmin
            | Handle::ShopifyApp
            | Handle::ShopifyAdmin
            | Handle::SupabaseClient
            | Handle::SupabaseModule => {}
        }
    }

    /// First positional argument or matching keyword argument of `call`, when it
    /// is a plain string literal.
    fn call_string_arg(&self, call: Node<'t>, keywords: &[&str]) -> Option<&'a str> {
        let args = call_arguments(call);
        let positional = args.iter().copied().find(|a| {
            !matches!(
                a.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        });
        let node = positional.or_else(|| {
            args.iter()
                .find(|a| {
                    a.kind() == "keyword_argument"
                        && a.child_by_field_name("name")
                            .is_some_and(|n| keywords.contains(&self.text(n)))
                })
                .and_then(|a| a.child_by_field_name("value"))
        })?;
        self.literal_text(unwrap_expr(node))
    }

    /// Path of a Supabase client expression, relative to the client:
    /// `sb` → `[]`, `sb.auth` → `["auth"]`, `sb.table("orders")` /
    /// `sb.from_("orders")` → `["table:orders"]`,
    /// `sb.storage.from_("avatars")` → `["storage", "bucket:avatars"]`.
    ///
    /// Unwinds iteratively up to [`MAX_SUPABASE_CHAIN_DEPTH`], preserves
    /// `binding.prefix` on aliases (`auth = sb.auth`, `storage = sb.storage`),
    /// resolves module exports (`db.sb.table(...)`) and inline
    /// `create_client(...)` / `supabase.create_client(...)` / `get_client()`
    /// via [`Self::value_binding`], and carries paths only through Supabase
    /// builder calls (`schema`, `table`, `from_`, `storage.from_`).
    fn supabase_path(&self, node: Node<'t>) -> Option<(Binding, Vec<String>)> {
        let mut steps: Vec<SupabaseStep<'a, 't>> = Vec::new();
        let mut cur = unwrap_expr(node);
        let base = loop {
            if let Some(binding) = self.value_binding(cur) {
                if binding.handle == Handle::SupabaseClient {
                    break binding;
                }
                return None;
            }
            if steps.len() >= MAX_SUPABASE_CHAIN_DEPTH {
                return None;
            }
            match cur.kind() {
                "attribute" => {
                    let attr = self.text(cur.child_by_field_name("attribute")?);
                    steps.push(SupabaseStep::Attr(attr));
                    cur = unwrap_expr(cur.child_by_field_name("object")?);
                }
                "call" => {
                    let function = unwrap_expr(cur.child_by_field_name("function")?);
                    if function.kind() != "attribute" {
                        return None;
                    }
                    steps.push(SupabaseStep::Call(cur));
                    cur = function;
                }
                _ => return None,
            }
        };
        let mut path = base.prefix.clone();
        for step in steps.into_iter().rev() {
            match step {
                SupabaseStep::Attr(attr) => path.push(attr.to_owned()),
                SupabaseStep::Call(call_node) => match path.as_slice() {
                    [method] if method == "schema" => {
                        path.pop();
                    }
                    [method] if matches!(method.as_str(), "table" | "from_") => {
                        let target = self
                            .call_string_arg(call_node, &["table_name", "table"])
                            .unwrap_or("");
                        *path.last_mut()? = format!("table:{target}");
                    }
                    [ns, method] if ns == "storage" && method == "from_" => {
                        let target = self.call_string_arg(call_node, &["id"]).unwrap_or("");
                        *path.last_mut()? = format!("bucket:{target}");
                    }
                    _ => return None,
                },
            }
        }
        Some((base, path))
    }

    /// One Supabase call. Shape mirrors the JS side: `from.<table>.<op>`,
    /// `rpc.<name>`, `auth.<method>`, `auth.admin.<method>`,
    /// `functions.<method>`, `storage.<method>`.
    fn supabase_call(&mut self, call: Node<'t>, path: &[String], name_only: bool) {
        let parts: Vec<&str> = path.iter().map(String::as_str).collect();
        let sdk_path = match parts.as_slice() {
            [table, op]
                if table.starts_with("table:")
                    && matches!(*op, "select" | "insert" | "upsert" | "update" | "delete") =>
            {
                match &table["table:".len()..] {
                    "" => format!("from.{op}"),
                    name => format!("from.{name}.{op}"),
                }
            }
            ["rpc"] => {
                let name = self
                    .call_string_arg(call, &["fn"])
                    .filter(|s| !s.is_empty());
                match name {
                    Some(name) => format!("rpc.{name}"),
                    None => "rpc".to_owned(),
                }
            }
            ["auth" | "functions", _] | ["auth", "admin", _] => parts.join("."),
            ["storage", bucket, method] if bucket.starts_with("bucket:") => {
                format!("storage.{method}")
            }
            ["storage", method] if *method != "from_" => format!("storage.{method}"),
            _ => return,
        };
        self.push_found(
            Found::new("supabase", UsageKind::Call, self.file.span(call), sdk_path),
            name_only,
        );
    }

    fn graphql_execute(&mut self, call: Node<'t>, name_only: bool) {
        let mut found = Found::new(
            "shopify",
            UsageKind::Call,
            self.file.span(call),
            "GraphQL.execute".to_owned(),
        );
        self.graphql_document(call, &mut found);
        self.push_found(found, name_only);
    }

    /// Attach the document `execute(query, variables=None, ...)` sends, and
    /// the fields of a variables dict literal.
    fn graphql_document(&self, call: Node<'t>, found: &mut Found) {
        let args = call_arguments(call);
        let keyword = |name: &str| {
            args.iter()
                .find(|a| {
                    a.kind() == "keyword_argument"
                        && a.child_by_field_name("name")
                            .is_some_and(|n| self.text(n) == name)
                })
                .and_then(|a| a.child_by_field_name("value"))
        };
        let positional: Vec<Node<'t>> = args
            .iter()
            .copied()
            .filter(|a| a.kind() != "keyword_argument")
            .collect();
        let document = positional.first().copied().or_else(|| keyword("query"));
        let variables = positional.get(1).copied().or_else(|| keyword("variables"));
        let Some(literal) = document.and_then(|d| self.string_node(d)) else {
            return;
        };
        let Some(declared) = graphql::attach(&self.file, &self.out.graphql, literal, found) else {
            return;
        };
        let Some(dict) = variables.and_then(|v| self.dict_of(v)) else {
            return;
        };
        for pair in named_children(dict) {
            if pair.kind() != "pair" {
                continue;
            }
            let (Some(key), Some(value)) = (
                pair.child_by_field_name("key"),
                pair.child_by_field_name("value"),
            ) else {
                continue;
            };
            let Some(name) = self.file.string_value(key) else {
                continue;
            };
            let Some(ty) = graphql::variable_type(&declared, &name) else {
                continue;
            };
            let root = gitgo_graphql::variable_root(ty);
            if let Some(inner) = self.dict_of(value) {
                if !self.record(&mut found.arguments, root.clone(), key) {
                    return;
                }
                self.dict_fields(inner, &root, &mut found.arguments, 0);
                self.open_dicts(inner, &root, &mut found.arguments, 0);
            } else {
                let list = unwrap_expr(value);
                if matches!(list.kind(), "list" | "tuple") {
                    // A list variable: each dict item is checked like a
                    // dict value.
                    let items = root.child(FieldSegment::Items);
                    for element in named_children(list) {
                        if element.kind() == "dictionary"
                            && !self.record(&mut found.arguments, items.clone(), element)
                        {
                            return;
                        }
                    }
                }
                self.value_fields(value, &root, &mut found.arguments, 0);
                self.open_dicts(value, &root, &mut found.arguments, 0);
            }
        }
    }

    /// Mark each dict in a GraphQL variable value that has members the scan
    /// cannot see (`**unknown`, a key that is not a string literal) with
    /// `<...>`, so fields it may hold are not reported missing.
    fn open_dicts(&self, value: Node<'t>, path: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        if depth > MAX_OBJECT_DEPTH || !self.step(1) {
            return;
        }
        let value = unwrap_expr(value);
        match value.kind() {
            "dictionary" => {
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
                                .and_then(|k| self.file.string_value(k));
                            match (name, child.child_by_field_name("value")) {
                                (Some(name), Some(inner)) => {
                                    self.open_dicts(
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
                        "dictionary_splat" => {
                            match child.named_child(0).and_then(|n| self.dict_of(n)) {
                                Some(inner) => self.open_dicts(inner, path, out, depth + 1),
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
            "list" | "tuple" => {
                let items = path.child(FieldSegment::Items);
                for element in named_children(value) {
                    self.open_dicts(element, &items, out, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// A string literal, or the string literal a name holds where it is
    /// read. In a function, any binding of the name (a parameter, an
    /// assignment in any block, a `for` or `with ... as` target) makes it
    /// local: only plain assignments of string literals give a document.
    /// Outside functions, an assignment among the statements of an
    /// enclosing block counts, wherever it is in that block (a module
    /// constant may follow the function that reads it). Class bodies do not
    /// enclose the methods in them.
    fn string_node(&self, node: Node<'t>) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        if node.kind() == "string" {
            return Some(node);
        }
        if node.kind() != "identifier" {
            return None;
        }
        let name = self.text(node);
        let mut ancestors = Vec::new();
        let mut scope = self.parent(node);
        while let Some(s) = scope {
            ancestors.push(s);
            scope = self.parent(s);
        }
        // Blocks up to the outermost function are covered by the functions'
        // own bindings.
        let functions_end = ancestors
            .iter()
            .rposition(|s| s.kind() == "function_definition")
            .map_or(0, |i| i + 1);
        for (i, s) in ancestors.iter().enumerate() {
            if s.kind() == "function_definition" {
                // `function_binding` walks the function's body.
                if !self.step(s.descendant_count()) {
                    return None;
                }
                match self.function_binding(*s, name) {
                    NameBinding::Unbound => continue,
                    NameBinding::Document(string) => return Some(string),
                    NameBinding::Other => return None,
                }
            }
            let class_body = s.kind() == "block"
                && self
                    .parent(*s)
                    .is_some_and(|p| p.kind() == "class_definition");
            if i < functions_end || (functions_end > 0 && class_body) {
                continue;
            }
            let children = named_children(*s);
            if !self.step(children.len()) {
                return None;
            }
            for child in children {
                if child.kind() != "expression_statement" {
                    continue;
                }
                let Some(assignment) = child.named_child(0).filter(|n| n.kind() == "assignment")
                else {
                    continue;
                };
                if let (Some(left), Some(right)) = (
                    assignment.child_by_field_name("left"),
                    assignment.child_by_field_name("right"),
                ) && left.kind() == "identifier"
                    && self.text(left) == name
                {
                    return (right.kind() == "string").then_some(right);
                }
            }
        }
        None
    }

    /// How function `function` binds `name`.
    fn function_binding(&self, function: Node<'t>, name: &str) -> NameBinding<'t> {
        if let Some(parameters) = function.child_by_field_name("parameters") {
            for parameter in named_children(parameters) {
                let bound = match parameter.kind() {
                    "identifier" => Some(parameter),
                    "default_parameter" | "typed_default_parameter" => {
                        parameter.child_by_field_name("name")
                    }
                    _ => parameter.named_child(0),
                };
                if bound.is_some_and(|b| self.binds(b, name)) {
                    return NameBinding::Other;
                }
            }
        }
        let mut string = None;
        let mut stack: Vec<Node<'t>> = function.child_by_field_name("body").into_iter().collect();
        while let Some(n) = stack.pop() {
            let target = match n.kind() {
                // Their own scopes.
                "function_definition" | "class_definition" | "lambda" => continue,
                "assignment" => {
                    if let (Some(left), Some(right)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) && left.kind() == "identifier"
                        && self.text(left) == name
                        && right.kind() == "string"
                    {
                        string = string.or(Some(right));
                        None
                    } else {
                        n.child_by_field_name("left")
                    }
                }
                "augmented_assignment" | "for_statement" => n.child_by_field_name("left"),
                "named_expression" => n.child_by_field_name("name"),
                "as_pattern" => n.child_by_field_name("alias"),
                _ => None,
            };
            if target.is_some_and(|t| self.binds(t, name)) {
                return NameBinding::Other;
            }
            stack.extend(named_children(n));
        }
        string.map_or(NameBinding::Unbound, NameBinding::Document)
    }

    /// True when pattern `pattern` (a name, or a tuple or list of them)
    /// binds `name`.
    fn binds(&self, pattern: Node<'t>, name: &str) -> bool {
        match pattern.kind() {
            "identifier" => self.text(pattern) == name,
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "tuple"
            | "list"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "parenthesized_expression"
            | "as_pattern_target" => named_children(pattern)
                .into_iter()
                .any(|p| self.binds(p, name)),
            _ => false,
        }
    }

    fn stripe_client_init(&mut self, call: Node<'t>, function: Node<'t>, name_only: bool) {
        let mut found = Found::new(
            "stripe",
            UsageKind::ClientInit,
            self.file.span(call),
            self.text(function).to_owned(),
        );
        let mut pin = None;
        for arg in call_arguments(call) {
            if arg.kind() != "keyword_argument" {
                continue;
            }
            let (Some(name), Some(value)) = (
                arg.child_by_field_name("name"),
                arg.child_by_field_name("value"),
            ) else {
                continue;
            };
            let name_text = self.text(name);
            self.record(
                &mut found.arguments,
                FieldPath::root().child(prop(name_text)),
                name,
            );
            if name_text == "stripe_version" {
                pin = self.file.string_value(value).map(|v| (value, v));
            }
        }
        self.push_found(found, name_only);
        if let Some((literal, version)) = pin {
            self.version_pin("stripe", literal, version, name_only);
        }
    }

    fn version_pin(
        &mut self,
        vendor: &'static str,
        literal: Node<'t>,
        version: String,
        name_only: bool,
    ) {
        self.push_found(
            Found::new(
                vendor,
                UsageKind::VersionPin,
                self.file.span(literal),
                version,
            ),
            name_only,
        );
    }

    // ---- exports ---------------------------------------------------------

    fn exports(&self) -> Exports {
        let mut out = Exports::new();
        let Some(names) = self.scopes.get(&self.root.id()) else {
            return out;
        };
        for (name, decl) in names {
            let export = match decl {
                Decl::Client(binding) => Export::Value(binding.clone()),
                Decl::Factory(binding) => Export::Factory(binding.clone()),
                Decl::Function(id) => match self.returns.get(id) {
                    Some(binding) => Export::Factory(binding.clone()),
                    None => continue,
                },
                _ => continue,
            };
            out.insert(name.clone(), export);
        }
        out
    }

    // ---- calls -----------------------------------------------------------

    /// `stripe.PaymentIntent.create(...)`, `stripe.checkout.Session.create(...)`,
    /// `stripe.Webhook.construct_event(...)`.
    fn stripe_module_call(&mut self, call: Node<'t>, props: &[&str], name_only: bool) {
        match props {
            ["Webhook", "construct_event"] => {
                self.push_found(
                    Found::new(
                        "stripe",
                        UsageKind::WebhookHandler,
                        self.file.span(call),
                        "Webhook.construct_event".to_owned(),
                    ),
                    name_only,
                );
            }
            [namespaces @ .., class, method]
                if is_capitalized(class)
                    && !NON_RESOURCE_CLASSES.contains(class)
                    && method.starts_with(|c: char| c.is_ascii_lowercase())
                    && !method.starts_with("construct")
                    && namespaces.iter().all(|n| !is_capitalized(n)) =>
            {
                let sdk_path = props.join(".");
                let mut found =
                    Found::new("stripe", UsageKind::Call, self.file.span(call), sdk_path);
                found.operation = self.index.resolve_stripe(&found.sdk_path);
                let mut pins = Vec::new();
                let mut expanded = Vec::new();
                for arg in call_arguments(call) {
                    match arg.kind() {
                        "keyword_argument" => {
                            let (Some(name), Some(value)) = (
                                arg.child_by_field_name("name"),
                                arg.child_by_field_name("value"),
                            ) else {
                                continue;
                            };
                            let name_text = self.text(name);
                            if name_text == "expand" {
                                expanded.extend(self.expanded_fields(value));
                            }
                            if name_text == "stripe_version" {
                                pins.extend(self.file.string_value(value).map(|v| (value, v)));
                            }
                            if REQUEST_OPTION_KWARGS.contains(&name_text) {
                                continue;
                            }
                            let path = FieldPath::root().child(prop(name_text));
                            if !self.record(&mut found.arguments, path.clone(), name) {
                                continue;
                            }
                            self.value_fields(value, &path, &mut found.arguments, 0);
                        }
                        "dictionary_splat" => {
                            if let Some(dict) = arg.named_child(0).and_then(|n| self.dict_of(n)) {
                                self.dict_fields(dict, &FieldPath::root(), &mut found.arguments, 0);
                            }
                        }
                        "dictionary" => {
                            self.dict_fields(arg, &FieldPath::root(), &mut found.arguments, 0);
                        }
                        _ => {}
                    }
                }
                found.response_fields = self.response_fields(call);
                found.response_fields.extend(expanded);
                self.push_found(found, name_only);
                for (literal, version) in pins {
                    self.version_pin("stripe", literal, version, name_only);
                }
            }
            _ => {}
        }
    }

    /// `client.payment_intents.create(params={...})`,
    /// `client.v1.payment_intents.retrieve(...)`, `client.construct_event(...)`.
    fn stripe_client_call(&mut self, call: Node<'t>, rest: &[&str], name_only: bool) {
        if rest == ["construct_event"] {
            self.push_found(
                Found::new(
                    "stripe",
                    UsageKind::WebhookHandler,
                    self.file.span(call),
                    "construct_event".to_owned(),
                ),
                name_only,
            );
            return;
        }
        let service = match rest.first() {
            Some(&"v1" | &"v2") => &rest[1..],
            _ => rest,
        };
        if service.len() < 2
            || service.iter().any(|s| is_capitalized(s))
            || service.first() == Some(&"webhooks")
        {
            return;
        }
        let mut found = Found::new(
            "stripe",
            UsageKind::Call,
            self.file.span(call),
            rest.join("."),
        );
        found.operation = self.index.resolve_stripe(&found.sdk_path);
        for arg in call_arguments(call) {
            match arg.kind() {
                "keyword_argument" => {
                    let (Some(name), Some(value)) = (
                        arg.child_by_field_name("name"),
                        arg.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    if self.text(name) == "params"
                        && let Some(dict) = self.dict_of(value)
                    {
                        self.dict_fields(dict, &FieldPath::root(), &mut found.arguments, 0);
                    }
                }
                "dictionary" => {
                    self.dict_fields(arg, &FieldPath::root(), &mut found.arguments, 0);
                }
                _ => {}
            }
        }
        found.response_fields = self.response_fields(call);
        self.push_found(found, name_only);
    }

    /// `expand=['payment_intent', 'latest_invoice.payment_intent']`: each
    /// string names a response field the request asks Stripe to expand;
    /// expanding one the API version no longer has fails the request.
    fn expanded_fields(&self, list: Node<'t>) -> Vec<FieldUse> {
        if !matches!(list.kind(), "list" | "tuple") {
            return Vec::new();
        }
        let mut out = Vec::new();
        for element in named_children(list) {
            if !self.step(1) {
                return out;
            }
            let Some(value) = self.file.string_value(element) else {
                continue;
            };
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
        out
    }

    /// `shopify.Product.find()`, `shopify.Session.setup(...)`, `shopify.Session(...)`.
    fn shopify_call(&mut self, call: Node<'t>, props: &[&str], name_only: bool) {
        if !self.vendors.shopify {
            return;
        }
        let args = call_arguments(call);
        match props {
            ["Session"]
            | ["Session", "setup"]
            | [
                "ShopifyResource",
                "activate_session" | "set_site" | "set_user" | "set_password",
            ] => {
                let mut found = Found::new(
                    "shopify",
                    UsageKind::ClientInit,
                    self.file.span(call),
                    props.join("."),
                );
                let mut pin = None;
                for (position, arg) in args.iter().enumerate() {
                    if arg.kind() == "keyword_argument" {
                        let (Some(name), Some(value)) = (
                            arg.child_by_field_name("name"),
                            arg.child_by_field_name("value"),
                        ) else {
                            continue;
                        };
                        self.record(
                            &mut found.arguments,
                            FieldPath::root().child(prop(self.text(name))),
                            name,
                        );
                        if matches!(self.text(name), "version" | "api_version") {
                            pin = self.file.string_value(value).map(|v| (value, v));
                        }
                    } else if props == ["Session"] && position == 1 {
                        pin = self.file.string_value(*arg).map(|v| (*arg, v));
                    }
                }
                self.push_found(found, name_only);
                if let Some((literal, version)) = pin {
                    self.version_pin("shopify", literal, version, name_only);
                }
            }
            [class, method]
                if is_capitalized(class)
                    && *class != "GraphQL"
                    && method.starts_with(|c: char| c.is_ascii_lowercase()) =>
            {
                let has_id = args
                    .first()
                    .is_some_and(|a| !matches!(a.kind(), "keyword_argument" | "dictionary"));
                let mut found = Found::new(
                    "shopify",
                    UsageKind::Call,
                    self.file.span(call),
                    props.join("."),
                );
                found.operation = shopify_resource_operation(class, method, has_id);
                for arg in &args {
                    match arg.kind() {
                        "keyword_argument" => {
                            if let Some(name) = arg.child_by_field_name("name") {
                                self.record(
                                    &mut found.arguments,
                                    FieldPath::root().child(prop(self.text(name))),
                                    name,
                                );
                            }
                        }
                        "dictionary" => {
                            self.dict_fields(*arg, &FieldPath::root(), &mut found.arguments, 0);
                        }
                        _ => {}
                    }
                }
                self.push_found(found, name_only);
            }
            _ => {}
        }
    }

    // ---- request fields --------------------------------------------------

    /// A dict literal, or the dict literal a name was assigned earlier in an
    /// enclosing scope.
    fn dict_of(&self, node: Node<'t>) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        match node.kind() {
            "dictionary" => Some(node),
            "identifier" => self.assigned_dict(node),
            _ => None,
        }
    }

    fn assigned_dict(&self, ident: Node<'t>) -> Option<Node<'t>> {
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
                if child.kind() != "expression_statement" {
                    continue;
                }
                let Some(assignment) = child.named_child(0).filter(|n| n.kind() == "assignment")
                else {
                    continue;
                };
                let (Some(left), Some(right)) = (
                    assignment.child_by_field_name("left"),
                    assignment.child_by_field_name("right"),
                ) else {
                    continue;
                };
                if left.kind() == "identifier"
                    && self.text(left) == name
                    && right.kind() == "dictionary"
                {
                    found = Some(right);
                }
            }
            if found.is_some() {
                return found;
            }
            scope = self.parent(s);
        }
        None
    }

    fn dict_fields(&self, dict: Node<'t>, base: &FieldPath, out: &mut Vec<FieldUse>, depth: u8) {
        let children = named_children(dict);
        if depth > MAX_OBJECT_DEPTH || !self.step(children.len() + 1) {
            return;
        }
        for child in children {
            match child.kind() {
                "pair" => {
                    let Some(key) = child.child_by_field_name("key") else {
                        continue;
                    };
                    let Some(name) = self.file.string_value(key) else {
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
                "dictionary_splat" => {
                    if let Some(inner) = child.named_child(0).and_then(|n| self.dict_of(n)) {
                        self.dict_fields(inner, base, out, depth + 1);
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
            "dictionary" => self.dict_fields(value, path, out, depth),
            "list" | "tuple" => {
                // Every element is looked at: a splat visits the list once
                // per path to it.
                if !self.step(value.named_child_count()) {
                    return;
                }
                let items = path.child(FieldSegment::Items);
                for element in named_children(value) {
                    if element.kind() == "dictionary" {
                        self.dict_fields(element, &items, out, depth);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- response fields -------------------------------------------------

    fn response_fields(&self, call: Node<'t>) -> Vec<FieldUse> {
        let mut out = Vec::new();
        let mut expr = call;
        while let Some(parent) = self.parent(expr) {
            if matches!(parent.kind(), "await" | "parenthesized_expression") {
                expr = parent;
            } else {
                break;
            }
        }
        self.follow_value(expr, &FieldPath::root(), &mut out, 0);
        out
    }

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
        let mut holder = top;
        while let Some(parent) = self.parent(holder) {
            if matches!(parent.kind(), "await" | "parenthesized_expression") {
                holder = parent;
            } else {
                break;
            }
        }
        let Some(parent) = self.parent(holder) else {
            return;
        };
        match parent.kind() {
            "assignment" if is_field(parent, "right", holder) => {
                if let Some(left) = parent
                    .child_by_field_name("left")
                    .filter(|l| l.kind() == "identifier")
                {
                    let scope = enclosing_scope(&self.tree, parent);
                    self.follow_alias(
                        self.text(left),
                        &path,
                        scope,
                        parent.end_byte(),
                        out,
                        depth + 1,
                    );
                }
            }
            "for_statement" if is_field(parent, "right", holder) => {
                if let Some(left) = parent
                    .child_by_field_name("left")
                    .filter(|l| l.kind() == "identifier")
                {
                    let scope = enclosing_scope(&self.tree, parent);
                    let items = path.child(FieldSegment::Items);
                    self.follow_alias(
                        self.text(left),
                        &items,
                        scope,
                        left.end_byte(),
                        out,
                        depth + 1,
                    );
                }
            }
            // `[inv.subscription for inv in invoices.data]`: the body comes
            // before the clause, so reads are searched from the start of the
            // comprehension, and only inside it.
            "for_in_clause" if is_field(parent, "right", holder) => {
                if let (Some(left), Some(comprehension)) = (
                    parent
                        .child_by_field_name("left")
                        .filter(|l| l.kind() == "identifier"),
                    self.parent(parent),
                ) {
                    let items = path.child(FieldSegment::Items);
                    self.follow_alias(
                        self.text(left),
                        &items,
                        comprehension,
                        comprehension.start_byte(),
                        out,
                        depth + 1,
                    );
                }
            }
            _ => {}
        }
    }

    /// Attribute, subscript and `.get("key")` reads applied to `expr`.
    fn access_chain(&self, expr: Node<'t>, base: &FieldPath) -> (FieldPath, Node<'t>) {
        let mut path = base.clone();
        let mut current = expr;
        let mut top = expr;
        while let Some(parent) = self.parent(current) {
            match parent.kind() {
                "attribute" if is_field(parent, "object", current) => {
                    let Some(attribute) = parent.child_by_field_name("attribute") else {
                        break;
                    };
                    let name = self.text(attribute);
                    if is_call_function(&self.tree, parent) {
                        let Some(call) = self.parent(parent) else {
                            break;
                        };
                        let key = (name == "get")
                            .then(|| call_arguments(call).first().copied())
                            .flatten()
                            .and_then(|k| self.file.string_value(k));
                        let Some(key) = key else {
                            break;
                        };
                        path = path.child(prop(&key));
                        current = call;
                        top = call;
                        continue;
                    }
                    path = path.child(prop(name));
                    current = parent;
                    top = parent;
                }
                "subscript" if is_field(parent, "value", current) => {
                    let segment = parent
                        .child_by_field_name("subscript")
                        .and_then(|s| self.file.string_value(s))
                        .map_or(FieldSegment::Items, |name| prop(&name));
                    path = path.child(segment);
                    current = parent;
                    top = parent;
                }
                "parenthesized_expression" => current = parent,
                _ => break,
            }
        }
        (path, top)
    }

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
                && SCOPE_KINDS.contains(&node.kind())
                && self.declares_parameter(node, name)
            {
                continue;
            }
            if node.kind() == "identifier"
                && node.start_byte() >= after
                && self.text(node) == name
                && !is_name_position(&self.tree, node)
            {
                self.follow_value(node, path, out, depth);
                continue;
            }
            for child in crate::source::children(node).into_iter().rev() {
                stack.push(child);
            }
        }
    }

    fn declares_parameter(&self, function: Node<'t>, name: &str) -> bool {
        if !self.step(1) {
            return false;
        }
        let Some(params) = function.child_by_field_name("parameters") else {
            return false;
        };
        named_children(params).into_iter().any(|p| {
            if !self.step(1) {
                return false;
            }
            let target = match p.kind() {
                "identifier" => Some(p),
                "default_parameter" | "typed_default_parameter" => p.child_by_field_name("name"),
                "typed_parameter" => p.named_child(0),
                _ => None,
            };
            target.is_some_and(|t| t.kind() == "identifier" && self.text(t) == name)
        })
    }

    // ---- values typed as Stripe objects ----------------------------------

    /// Parameters annotated with a Stripe object type
    /// (`def sync(subscription: stripe.Subscription)`).
    fn typed_parameters(&mut self, function: Node<'t>) {
        let (Some(params), Some(body)) = (
            function.child_by_field_name("parameters"),
            function.child_by_field_name("body"),
        ) else {
            return;
        };
        for param in named_children(params) {
            let (name, annotation) = match param.kind() {
                "typed_parameter" => (param.named_child(0), param.child_by_field_name("type")),
                "typed_default_parameter" => (
                    param.child_by_field_name("name"),
                    param.child_by_field_name("type"),
                ),
                _ => continue,
            };
            if let (Some(name), Some(annotation)) =
                (name.filter(|n| n.kind() == "identifier"), annotation)
            {
                self.typed_value(name, annotation, function, body.start_byte());
            }
        }
    }

    /// `sub: stripe.Subscription = ...`.
    fn typed_assignment(&mut self, assignment: Node<'t>) {
        if let (Some(left), Some(annotation)) = (
            assignment
                .child_by_field_name("left")
                .filter(|l| l.kind() == "identifier"),
            assignment.child_by_field_name("type"),
        ) {
            self.typed_value(
                left,
                annotation,
                enclosing_scope(&self.tree, assignment),
                assignment.end_byte(),
            );
        }
    }

    /// Reads of `name` after `after` in `scope` are reads of the object its
    /// annotation names, as its retrieve call returns it.
    fn typed_value(&mut self, name: Node<'t>, annotation: Node<'t>, scope: Node<'t>, after: usize) {
        let Some((class, list)) = self.object_type(annotation) else {
            return;
        };
        let operation = self.index.resolve_stripe(&format!("{class}.retrieve"));
        if operation.is_none() && self.index.resolve_stripe_schema(&class).is_none() {
            return;
        }
        let mut reads = Vec::new();
        self.follow_alias(
            self.text(name),
            &FieldPath::root(),
            scope,
            after,
            &mut reads,
            1,
        );
        if list {
            reads = under(reads, &FieldSegment::Items);
        }
        if reads.is_empty() {
            return;
        }
        let mut found = Found::new("stripe", UsageKind::TypedValue, self.file.span(name), class);
        found.operation = operation;
        found.response_fields = reads;
        self.push_found(found, false);
    }

    /// The Stripe class an annotation names and whether it is a list of
    /// them: `stripe.Subscription`, `Subscription` imported from `stripe`,
    /// `stripe.checkout.Session`, inside `Optional[...]`, `... | None` or
    /// quotes, or as `list[...]`, `List[...]`, `Sequence[...]`.
    fn object_type(&self, annotation: Node<'t>) -> Option<(String, bool)> {
        let text = self.text(annotation);
        let (ty, list) = match py_unwrap(text).and_then(|ty| py_list(ty)) {
            Some(inner) => (py_unwrap(inner)?, true),
            None => (py_unwrap(text)?, false),
        };
        let mut segments = ty.split('.');
        let head = segments.next()?;
        let rest: Vec<&str> = segments.collect();
        let Some(Decl::Client(binding)) = self.lookup(head, annotation) else {
            return None;
        };
        if binding.handle != Handle::StripeModule || binding.name_only {
            return None;
        }
        let props: Vec<&str> = binding
            .prefix
            .iter()
            .map(String::as_str)
            .chain(rest)
            .collect();
        let (class, namespaces) = props.split_last()?;
        let resource = is_capitalized(class)
            && class.chars().all(|c| c.is_ascii_alphanumeric())
            && !NON_RESOURCE_CLASSES.contains(class)
            && *class != "Event"
            && namespaces.iter().all(|n| !is_capitalized(n));
        resource.then(|| (props.join("."), list))
    }

    // ---- webhooks --------------------------------------------------------

    /// `event` in `event.type`, `event["type"]` or `event.get("type")`.
    fn type_read_object(&self, node: Node<'t>) -> Option<Node<'t>> {
        match node.kind() {
            "attribute" => node
                .child_by_field_name("attribute")
                .is_some_and(|a| self.text(a) == "type")
                .then(|| node.child_by_field_name("object"))
                .flatten(),
            "subscript" => node
                .child_by_field_name("subscript")
                .and_then(|s| self.file.string_value(s))
                .is_some_and(|v| v == "type")
                .then(|| node.child_by_field_name("value"))
                .flatten(),
            "call" => {
                let function = node
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "attribute")?;
                let is_get = function
                    .child_by_field_name("attribute")
                    .is_some_and(|a| self.text(a) == "get")
                    && call_arguments(node)
                        .first()
                        .and_then(|a| self.file.string_value(*a))
                        .is_some_and(|v| v == "type");
                is_get
                    .then(|| function.child_by_field_name("object"))
                    .flatten()
            }
            _ => None,
        }
    }

    /// The event whose type `node` reads: `event.type` and the like, or a
    /// name assigned one earlier in the same function (`event_type =
    /// event["type"]`).
    fn type_subject(&self, node: Node<'t>) -> Option<Node<'t>> {
        let node = unwrap_expr(node);
        if let Some(subject) = self.type_read_object(node) {
            return Some(subject);
        }
        if node.kind() != "identifier" {
            return None;
        }
        let name = self.text(node);
        let scope = enclosing_scope(&self.tree, node);
        let reads = self.type_reads_in(scope)?;
        let named = reads.get(name).map_or(&[][..], Vec::as_slice);
        if !self.step(named.len()) {
            return None;
        }
        let subjects: Vec<Node<'t>> = named
            .iter()
            .filter(|&&(end, _, _)| end <= node.start_byte())
            .filter_map(|&(_, start, end)| scope.descendant_for_byte_range(start, end))
            .collect();
        // Stripe's samples set it from the verified event in one branch and
        // from the raw request body in the other: the verified one decides.
        subjects
            .iter()
            .rev()
            .find(|s| {
                s.kind() == "identifier"
                    && matches!(self.lookup(self.text(**s), **s), Some(Decl::Event))
            })
            .or(subjects.last())
            .copied()
    }

    /// [`Self::type_reads`] for `scope`, walking it the first time (charged
    /// to the budget; `None` when it ran out).
    fn type_reads_in(&self, scope: Node<'t>) -> Option<Rc<TypeReads>> {
        if let Some(reads) = self.type_reads.borrow().get(&scope.id()) {
            return Some(Rc::clone(reads));
        }
        if !self.step(scope.descendant_count()) {
            return None;
        }
        let mut reads = TypeReads::new();
        for a in own_nodes(scope) {
            if a.kind() != "assignment" {
                continue;
            }
            let Some(left) = a
                .child_by_field_name("left")
                .filter(|l| l.kind() == "identifier")
            else {
                continue;
            };
            let subject = a
                .child_by_field_name("right")
                .and_then(|right| self.type_read_object(unwrap_expr(right)));
            if let Some(subject) = subject {
                reads.entry(self.text(left).to_owned()).or_default().push((
                    a.end_byte(),
                    subject.start_byte(),
                    subject.end_byte(),
                ));
            }
        }
        let reads = Rc::new(reads);
        self.type_reads
            .borrow_mut()
            .insert(scope.id(), Rc::clone(&reads));
        Some(reads)
    }

    /// An event-name literal compared with `subject.type`. It resolves when
    /// `subject` is a verified event (`construct_event(...)` result or
    /// annotated `stripe.Event`) or the indexed spec lists the name as a
    /// webhook event; otherwise it is a name-only match. In `branch` (the
    /// code that runs for that event, from byte `from`), reads of the
    /// event's object are reads of the object the event names.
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
        let name_only = !verified && !self.index.knows_event(&name);
        let mut found = Found::new(
            "stripe",
            UsageKind::WebhookHandler,
            self.file.span(literal),
            name,
        );
        if verified && let Some((branch, from)) = branch {
            found.operation = self.event_object_operation(&found.sdk_path);
            if found.operation.is_some() {
                found.response_fields = self.event_object_reads(branch, from, self.text(subject));
            }
        }
        self.push_found(found, name_only);
    }

    /// The retrieve operation of the object an event carries:
    /// `customer.subscription.updated` → `Subscription.retrieve`,
    /// `checkout.session.completed` → `checkout.Session.retrieve`.
    fn event_object_operation(&self, event: &str) -> Option<OperationRef> {
        if self.index.is_empty() {
            return None;
        }
        let (object, _action) = event.rsplit_once('.')?;
        let segments: Vec<&str> = object.split('.').collect();
        let (last, namespaces) = segments.split_last()?;
        let class: String = last
            .split('_')
            .map(|word| {
                let mut chars = word.chars();
                chars.next().map_or_else(String::new, |c| {
                    c.to_ascii_uppercase().to_string() + chars.as_str()
                })
            })
            .collect();
        let mut candidates = Vec::new();
        if !namespaces.is_empty() {
            candidates.push(format!("{}.{class}.retrieve", namespaces.join(".")));
        }
        candidates.push(format!("{class}.retrieve"));
        candidates
            .iter()
            .find_map(|sdk_path| self.index.resolve_stripe(sdk_path))
    }

    /// The name and path an expression reads: `event["data"]["object"]` →
    /// (`event`, `data.object`); also attributes and `.get("key")`.
    fn read_path(&self, expr: Node<'t>) -> Option<(&'a str, FieldPath)> {
        let expr = unwrap_expr(expr);
        match expr.kind() {
            "identifier" => Some((self.text(expr), FieldPath::root())),
            "attribute" => {
                let attribute = self.text(expr.child_by_field_name("attribute")?);
                let (base, path) = self.read_path(expr.child_by_field_name("object")?)?;
                Some((base, path.child(prop(attribute))))
            }
            "subscript" => {
                let key = self
                    .file
                    .string_value(expr.child_by_field_name("subscript")?)?;
                let (base, path) = self.read_path(expr.child_by_field_name("value")?)?;
                Some((base, path.child(prop(&key))))
            }
            "call" => {
                let function = expr
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "attribute")?;
                if self.text(function.child_by_field_name("attribute")?) != "get" {
                    return None;
                }
                let key = call_arguments(expr)
                    .first()
                    .and_then(|a| self.file.string_value(*a))?;
                let (base, path) = self.read_path(function.child_by_field_name("object")?)?;
                Some((base, path.child(prop(&key))))
            }
            _ => None,
        }
    }

    /// Fields read from `subject`'s `data.object` in `branch` from byte
    /// `from` on: directly (`event["data"]["object"]["subscription"]`), or
    /// through names bound earlier in the function, as Stripe's Python
    /// samples do (`data = event["data"]`, `data_object = data["object"]`).
    fn event_object_reads(&self, branch: Node<'t>, from: usize, subject: &'a str) -> Vec<FieldUse> {
        let function = enclosing_scope(&self.tree, branch);
        // One walk of the function per branch.
        if !self.step(function.descendant_count()) {
            return Vec::new();
        }
        let data = prop("data");
        let object = prop("object");
        let mut names: Vec<(&'a str, FieldPath)> = vec![(subject, FieldPath::root())];
        for node in own_nodes(function) {
            if node.kind() != "assignment" || node.end_byte() > from {
                continue;
            }
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left")
                    .filter(|l| l.kind() == "identifier"),
                node.child_by_field_name("right"),
            ) else {
                continue;
            };
            let Some((base, path)) = self.read_path(right) else {
                continue;
            };
            let Some(prefix) = names
                .iter()
                .find(|(n, _)| *n == base)
                .map(|(_, p)| p.clone())
            else {
                continue;
            };
            let full = prefix.join(&path);
            let segments = full.segments();
            let holds = segments == [data.clone()] || segments == [data.clone(), object.clone()];
            if holds {
                names.push((self.text(left), full));
            }
        }
        let mut reads = Vec::new();
        for (name, prefix) in &names {
            self.follow_alias(name, prefix, branch, from, &mut reads, 1);
        }
        reads.retain(|r| r.span.bytes.start >= from && r.span.bytes.end <= branch.end_byte());
        let mut out = under(under(reads, &data), &object);
        out.sort_by(|a, b| (a.span.bytes.start, &a.path).cmp(&(b.span.bytes.start, &b.path)));
        out.dedup();
        out
    }

    /// The code that runs when `comparison` holds: the body of the `if` or
    /// `elif` it is the condition of, also through `and`, or through `or`
    /// with other type tests.
    fn guarded_branch(&self, comparison: Node<'t>) -> Option<Node<'t>> {
        let mut node = comparison;
        // Whether `node` is a type test or an `or` of them, once known. At
        // an `or` only the other side is then checked: checking the whole
        // `or` again at each level made long chains slow. An `and` of type
        // tests counts as one too, so after an `and` it is unknown again.
        let mut is_test = None;
        let mut tests = TypeTests {
            remaining: MAX_TYPE_TESTS,
            names: HashMap::new(),
        };
        while let Some(parent) = self.parent(node) {
            match parent.kind() {
                "parenthesized_expression" => node = parent,
                "boolean_operator" => {
                    let operator = parent.child_by_field_name("operator").map(|o| o.kind());
                    match operator {
                        Some("and") => {
                            node = parent;
                            is_test = None;
                        }
                        Some("or") => {
                            let node_is_test = match is_test {
                                Some(known) => known,
                                None => self.is_type_test(node, &mut tests),
                            };
                            if !(node_is_test
                                && named_children(parent)
                                    .iter()
                                    .filter(|side| **side != node)
                                    .all(|side| self.is_type_test(*side, &mut tests)))
                            {
                                return None;
                            }
                            node = parent;
                            is_test = Some(true);
                        }
                        _ => return None,
                    }
                }
                "if_statement" | "elif_clause" if is_field(parent, "condition", node) => {
                    return parent.child_by_field_name("consequence");
                }
                _ => return None,
            }
        }
        None
    }

    /// `x.type == "..."` or several joined by `or`. Each test looked at uses
    /// one of `tests.remaining`; when none are left the answer is no.
    fn is_type_test(&self, node: Node<'t>, tests: &mut TypeTests<'a>) -> bool {
        let node = unwrap_expr(node);
        match node.kind() {
            "boolean_operator" => named_children(node)
                .iter()
                .all(|side| self.is_type_test(*side, tests)),
            "comparison_operator" => {
                let Some(remaining) = tests.remaining.checked_sub(1) else {
                    return false;
                };
                tests.remaining = remaining;
                named_children(node)
                    .iter()
                    .any(|side| self.reads_type(*side, tests))
            }
            _ => false,
        }
    }

    /// Whether `side` of a test reads an event's type. A bare name is
    /// looked up once per chain (see [`TypeTests::names`]).
    fn reads_type(&self, side: Node<'t>, tests: &mut TypeTests<'a>) -> bool {
        let bare = unwrap_expr(side);
        if bare.kind() == "identifier" {
            *tests
                .names
                .entry(self.text(bare))
                .or_insert_with(|| self.type_subject(side).is_some())
        } else {
            self.type_subject(side).is_some()
        }
    }

    /// `if event.type != "x": return` with no `else`: the rest of the
    /// enclosing block runs only for "x".
    fn after_early_return(&self, comparison: Node<'t>) -> Option<(Node<'t>, usize)> {
        let mut node = comparison;
        while let Some(parent) = self.parent(node) {
            if parent.kind() == "parenthesized_expression" {
                node = parent;
            } else {
                break;
            }
        }
        let statement = self.parent(node).filter(|p| p.kind() == "if_statement")?;
        if !is_field(statement, "condition", node)
            || statement.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let last = named_children(statement.child_by_field_name("consequence")?)
            .into_iter()
            .last()?;
        if !matches!(
            last.kind(),
            "return_statement" | "raise_statement" | "continue_statement" | "break_statement"
        ) {
            return None;
        }
        Some((self.parent(statement)?, statement.end_byte()))
    }

    /// `event.type == "x.y"`, `event["type"] in ("x.y", "x.z")`.
    fn dispatch_comparison(&mut self, node: Node<'t>) {
        if !self.stripe_bound {
            return;
        }
        let operands = named_children(node);
        let [left, right] = operands.as_slice() else {
            return;
        };
        let mut cursor = node.walk();
        let operators: Vec<&str> = node
            .children_by_field_name("operators", &mut cursor)
            .map(|op| op.kind())
            .collect();
        let branch = match operators.as_slice() {
            ["!="] => self.after_early_return(node),
            _ => self.guarded_branch(node).map(|b| (b, b.start_byte())),
        };
        match operators.as_slice() {
            ["==" | "!="] => {
                if let Some(subject) = self.type_subject(*left) {
                    self.event_literal(*right, subject, branch);
                } else if let Some(subject) = self.type_subject(*right) {
                    self.event_literal(*left, subject, branch);
                }
            }
            ["in"] => {
                if let Some(subject) = self.type_subject(*left)
                    && matches!(right.kind(), "tuple" | "list" | "set")
                {
                    for element in named_children(*right) {
                        self.event_literal(element, subject, branch);
                    }
                }
            }
            _ => {}
        }
    }

    /// `match event.type: case "invoice.paid": ...`.
    fn dispatch_match(&mut self, node: Node<'t>) {
        if !self.stripe_bound {
            return;
        }
        let Some(subject) = node
            .child_by_field_name("subject")
            .and_then(|s| self.type_subject(s))
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        for clause in named_children(body) {
            if clause.kind() != "case_clause" {
                continue;
            }
            let branch = clause
                .child_by_field_name("consequence")
                .map(|b| (b, b.start_byte()));
            for pattern in named_children(clause) {
                if pattern.kind() != "case_pattern" {
                    continue;
                }
                for inner in preorder(pattern) {
                    if inner.kind() == "string" {
                        self.event_literal(inner, subject, branch);
                    }
                }
            }
        }
    }
}

/// The one type an annotation names once `Optional[...]`, `... | None`,
/// `typing.` and quotes are taken off; `None` for other unions.
fn py_unwrap(text: &str) -> Option<&str> {
    let mut ty = text.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    loop {
        ty = ty.strip_prefix("typing.").unwrap_or(ty);
        if let Some(inner) = ty
            .strip_prefix("Optional[")
            .and_then(|t| t.strip_suffix(']'))
        {
            ty = inner.trim();
            continue;
        }
        if !ty.contains('[') && ty.contains('|') {
            let mut parts = ty.split('|').map(str::trim).filter(|p| *p != "None");
            let one = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            ty = one;
            continue;
        }
        return Some(ty.trim_matches(|c| c == '"' || c == '\''));
    }
}

/// The element type of `list[X]`, `List[X]`, `Sequence[X]` or
/// `Iterable[X]`.
fn py_list(ty: &str) -> Option<&str> {
    [
        "list[",
        "List[",
        "Sequence[",
        "Iterable[",
        "collections.abc.Sequence[",
    ]
    .iter()
    .find_map(|open| ty.strip_prefix(open))
    .and_then(|inner| inner.strip_suffix(']'))
    .map(str::trim)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::parse;

    #[test]
    fn module_names_map_to_repository_files() {
        assert_eq!(
            module_candidates("api/views.py", "api.payments", 0),
            [
                "api/payments.py",
                "api/payments/__init__.py",
                "src/api/payments.py",
                "src/api/payments/__init__.py"
            ]
        );
        assert_eq!(
            module_candidates("api/payments/webhooks.py", "client", 1),
            ["api/payments/client.py", "api/payments/client/__init__.py"]
        );
        assert_eq!(
            module_candidates("api/payments/webhooks.py", "shop.catalog", 2),
            ["api/shop/catalog.py", "api/shop/catalog/__init__.py"]
        );
        assert_eq!(
            module_candidates("api/payments/webhooks.py", "", 1),
            ["api/payments/__init__.py"]
        );
    }

    #[test]
    fn unreachable_code_is_dead() {
        let src = "def f():\n    raise E\n    g()\n\nif False:\n    h()\nwhile 0:\n    k()\nm()\n";
        let tree = parse(Language::Python, src).unwrap();
        let parents = Tree::new(tree.root_node());
        let calls: Vec<(String, bool)> = preorder(tree.root_node())
            .into_iter()
            .filter(|n| n.kind() == "call")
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
}

#[cfg(test)]
mod supabase_tests {
    use gitgo_core::{Language, UsageKind};

    use crate::index::OperationIndex;

    /// `(kind, sdk_path)` of every Supabase usage in `src`.
    fn supabase(src: &str) -> Vec<(String, String)> {
        crate::detect::detect(
            Language::Python,
            "app/db.py",
            src,
            &OperationIndex::default(),
        )
        .into_iter()
        .filter(|u| u.vendor == "supabase")
        .map(|u| (format!("{:?}", u.kind), u.sdk_path))
        .collect()
    }

    fn pair(kind: UsageKind, path: &str) -> (String, String) {
        (format!("{kind:?}"), path.to_owned())
    }

    #[test]
    fn client_chains_across_lines_emit_table_rpc_auth_and_storage() {
        let src = "\
from supabase import create_client
import os

sb = create_client(os.environ['URL'], os.environ['KEY'])


def orders():
    return (
        sb.table('orders')
        .select('*')
        .eq('status', 'open')
        .execute()
    )


def save(row):
    sb.table('orders').insert(row).execute()
    sb.rpc('close_day', {}).execute()
    sb.auth.get_user()
    sb.storage.from_('avatars').upload('a.png', b'x')
";
        assert_eq!(
            supabase(src),
            vec![
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.orders.select"),
                pair(UsageKind::Call, "from.orders.insert"),
                pair(UsageKind::Call, "rpc.close_day"),
                pair(UsageKind::Call, "auth.get_user"),
                pair(UsageKind::Call, "storage.upload"),
            ]
        );
    }

    #[test]
    fn aliases_and_dynamic_table_names() {
        let src = "\
from supabase import create_client as make_client
import supabase as sbpkg

c = make_client(u, k)
d = sbpkg.create_client(u, k)


def run(name):
    c.table(name).upsert({})
    d.rpc(name)
    d.functions.invoke('hello')
";
        assert_eq!(
            supabase(src),
            vec![
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.upsert"),
                pair(UsageKind::Call, "rpc"),
                pair(UsageKind::Call, "functions.invoke"),
            ]
        );
    }

    #[test]
    fn client_held_on_self() {
        let src = "\
from supabase import create_client


class Repo:
    def __init__(self):
        self.db = create_client(u, k)

    def load(self):
        return self.db.table('t').delete().execute()
";
        assert_eq!(
            supabase(src),
            vec![
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.t.delete"),
            ]
        );
    }

    #[test]
    fn local_and_other_sdk_modules_are_not_supabase() {
        let src = "\
from app.supabase import create_client as local_make
from redis import create_client as redis_make
import supabase_utils

a = local_make(u, k)
b = redis_make(u, k)
a.table('x').select()
b.table('x').select()
supabase_utils.create_client(u, k).table('x').select()
";
        assert_eq!(supabase(src), Vec::<(String, String)>::new());
    }

    #[test]
    fn from_table_aliases_inline_constructors_storage_methods_and_chained_returns() {
        let src = "\
from supabase import create_client
import supabase as sbpkg

sb = create_client(u, k)
auth = sb.auth
storage = sb.storage


def get_client():
    return create_client(u, k)


def run():
    sb.from_('orders').select('*').execute()
    auth.get_user()
    auth.admin.delete_user('u1')
    storage.list_buckets()
    storage.create_bucket('avatars')
    storage.from_('avatars').download('a.png')
    create_client(u, k).table('logs').insert({'ok': True}).execute()
    sbpkg.create_client(u, k).from_('events').update({'seen': True}).execute()
    get_client().table('items').delete().execute()
    # Chained return-value methods must NOT emit bogus auth/functions calls.
    sb.auth.get_user().user.model_dump()
    sb.functions.invoke('notify').json()
";
        assert_eq!(
            supabase(src),
            vec![
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.orders.select"),
                pair(UsageKind::Call, "auth.get_user"),
                pair(UsageKind::Call, "auth.admin.delete_user"),
                pair(UsageKind::Call, "storage.list_buckets"),
                pair(UsageKind::Call, "storage.create_bucket"),
                pair(UsageKind::Call, "storage.download"),
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.logs.insert"),
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.events.update"),
                pair(UsageKind::Call, "from.items.delete"),
                pair(UsageKind::Call, "auth.get_user"),
                pair(UsageKind::Call, "functions.invoke"),
            ]
        );
    }

    #[test]
    fn cross_file_imported_client_and_module_access_work_without_vendor_marker() {
        use std::collections::HashSet;

        use crate::detect::{Modules, detect_parsed, module_exports};
        use crate::prefilter::prefilter;

        let db_src = "\
from supabase import create_client

sb = create_client(u, k)


def get_client():
    return create_client(u, k)
";
        let routes_src = "\
from app.db import sb, get_client
import app.db as db


def list_all():
    sb.table('orders').select('*').execute()
    db.sb.from_('invoices').select('*').execute()
    get_client().storage.list_buckets()
    db.get_client().auth.get_user().user.model_dump()
";
        // Confirm `routes_src` has no supabase prefilter marker of its own.
        let routes_vendors = prefilter(routes_src.as_bytes());
        assert!(!routes_vendors.supabase);

        let index = OperationIndex::default();
        let files: HashSet<String> = ["app/db.py".to_owned(), "app/routes.py".to_owned()]
            .into_iter()
            .collect();
        let mut modules = Modules::new(files);
        let db_exports = module_exports(
            Language::Python,
            "app/db.py",
            db_src,
            prefilter(db_src.as_bytes()),
            &index,
            &modules,
        )
        .unwrap();
        modules.set_exports("app/db.py", db_exports);

        let found: Vec<(String, String)> = detect_parsed(
            Language::Python,
            "app/routes.py",
            routes_src,
            routes_vendors,
            &index,
            &modules,
        )
        .unwrap()
        .finish()
        .usages
        .into_iter()
        .filter(|u| u.vendor == "supabase")
        .map(|u| (format!("{:?}", u.kind), u.sdk_path))
        .collect();
        assert_eq!(
            found,
            vec![
                pair(UsageKind::Call, "from.orders.select"),
                pair(UsageKind::Call, "from.invoices.select"),
                pair(UsageKind::Call, "storage.list_buckets"),
                pair(UsageKind::Call, "auth.get_user"),
            ]
        );
    }

    #[test]
    fn supabase_client_submodule_keyword_args_schema_and_parenthesized_callees() {
        let src = "\
from supabase.client import create_client

sb = create_client(u, k)
billing = sb.schema('billing')


def run():
    sb.table(table_name='orders').select('*').execute()
    sb.from_(table='invoices').insert({}).execute()
    sb.storage.from_(id='avatars').upload('a.png', b'x')
    sb.rpc(fn='close_day', params={}).execute()
    sb.schema('billing').table('ledgers').select('*').execute()
    sb.schema('billing').rpc('reconcile', {}).execute()
    billing.table('payouts').update({'paid': True}).execute()
    (sb.table)('parenthesized').select('*').execute()
    ((sb.table('nested')).delete)().execute()
";
        assert_eq!(
            supabase(src),
            vec![
                pair(UsageKind::ClientInit, "createClient"),
                pair(UsageKind::Call, "from.orders.select"),
                pair(UsageKind::Call, "from.invoices.insert"),
                pair(UsageKind::Call, "storage.upload"),
                pair(UsageKind::Call, "rpc.close_day"),
                pair(UsageKind::Call, "from.ledgers.select"),
                pair(UsageKind::Call, "rpc.reconcile"),
                pair(UsageKind::Call, "from.payouts.update"),
                pair(UsageKind::Call, "from.parenthesized.select"),
                pair(UsageKind::Call, "from.nested.delete"),
            ]
        );
    }
}
