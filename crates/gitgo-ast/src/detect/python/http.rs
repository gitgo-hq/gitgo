//! Plain HTTP requests in Python to an API the scan has an `OpenAPI`
//! description of (not Stripe's or Shopify's): `requests` and `httpx`
//! module calls, `requests.Session()` / `httpx.Client()` /
//! `httpx.AsyncClient()` instances (including `with` / `async with` context
//! managers, `self.client` attributes, and typed parameters), and functions
//! or methods wrapping them.
//!
//! URLs are read through string literals, f-strings, implicit string
//! concatenation, `+`, `.format(...)`, `%`, `urljoin(...)`, `os.environ.get`
//! / `os.getenv` defaults, `or` fallbacks, `.rstrip('/')`/`.lstrip('/')`,
//! constants, `self.<attr>` attributes, and wrapper parameters (matched by
//! keyword, position, or default value). What cannot be read becomes
//! `{name}`.
//!
//! Request payloads and query parameters are extracted from `json=`, `data=`
//! (unwrapping `json.dumps(...)`), `content=`, and `params=` dicts.
//!
//! Response reads follow `.json()` and `json.loads(resp.text/content)`
//! through variables, `raise_for_status()`, subscript/attribute/`.get()`
//! accesses, comprehensions, loops, and out of helper functions into their
//! same-file callers.

use std::collections::HashMap;

use gitgo_core::{FieldPath, FieldUse, HttpMethod, UsageKind};
use tree_sitter::Node;

use super::{
    Py, SCOPE_KINDS, call_arguments, enclosing_scope, in_class_body, is_dead, scope_of, unwrap_expr,
};
use crate::detect::Found;
use crate::source::{Tree, children, is_field, named_children, preorder, prop};

/// How many functions a returned response is followed out of.
const MAX_RETURN_DEPTH: u8 = 4;
/// How deep constants and expressions are followed when reading a URL.
const MAX_URL_DEPTH: u8 = 6;
/// Wrappers of wrappers: `get_order(id)` → `_request("GET", path)` → `requests.request`.
const WRAPPER_ROUNDS: usize = 3;
/// Most pieces one URL is read into. Past this cap the rest is one unknown piece.
const MAX_URL_PIECES: usize = 256;
/// Rounds of HTTP client propagation (factories, aliases, `self.client`).
const CLIENT_ROUNDS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpModule {
    Requests,
    Httpx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerbKind {
    Fixed(HttpMethod),
    /// `request(method, url, ...)` or `stream(method, url, ...)`.
    Dynamic,
}

/// Part of a URL as the code builds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    Text(String),
    /// Parameter of the function with node id `function`.
    Param {
        function: usize,
        index: usize,
        name: String,
    },
    /// A value GitGo could not read, by the name it has in the code.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Method {
    Known(HttpMethod),
    Param {
        function: usize,
        index: usize,
        name: String,
    },
    Unknown,
}

/// A parameter of a Python function, with its caller-side positional index
/// (after skipping leading `self`/`cls` on methods).
#[derive(Debug, Clone)]
struct ParamSpec<'t> {
    name: String,
    index: usize,
    default: Option<Node<'t>>,
}

/// Where a value's fields sit in the response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Mapping {
    prefix: FieldPath,
}

impl Mapping {
    fn body() -> Self {
        Self {
            prefix: FieldPath::root(),
        }
    }

    fn then(&self, part: &FieldPath) -> Self {
        Self {
            prefix: self.prefix.join(part),
        }
    }

    fn copies(&self) -> bool {
        !self.prefix.is_root()
    }

    fn apply(&self, read: FieldPath) -> Option<FieldPath> {
        if !self.copies() {
            return (!read.is_root()).then_some(read);
        }
        let path: FieldPath = self
            .prefix
            .segments()
            .iter()
            .chain(read.segments())
            .cloned()
            .collect();
        (!path.is_root()).then_some(path)
    }
}

/// A raw `requests`/`httpx` call as written.
struct Raw<'t> {
    url: Node<'t>,
    base: Vec<Piece>,
    method: Option<Node<'t>>,
    default_method: HttpMethod,
    /// `json=`, `data=`, `content=`, `params=` argument expressions.
    payload_args: Vec<Node<'t>>,
}

/// A request with its URL and method read.
struct Request<'t> {
    url: Vec<Piece>,
    method: Method,
    payload_args: Vec<Node<'t>>,
}

/// A named function or method that wraps an HTTP request using its parameters.
pub(super) struct Wrapper<'t> {
    function: Node<'t>,
    params: Vec<ParamSpec<'t>>,
    url: Vec<Piece>,
    method: Method,
    /// Wrapper parameters that flow into `json=` / `data=` / `params=`.
    payload_params: Vec<(usize, String)>,
    /// How the value it returns maps onto the response body, if it returns it.
    returns: Option<Mapping>,
    /// True when the request already resolves to an operation without caller
    /// substitution (`requests.get(f"{BASE}/orders/{order_id}")`).
    direct: bool,
}

#[derive(Default)]
pub(super) struct HttpState<'t> {
    /// Scope id → local name → `requests` or `httpx` module.
    modules: HashMap<usize, HashMap<String, HttpModule>>,
    /// Scope id → local name → imported verb function (`from requests import get`).
    direct_verbs: HashMap<usize, HashMap<String, VerbKind>>,
    /// Scope id → local name → imported client constructor (`Session`, `Client`, `AsyncClient`).
    client_ctors: HashMap<usize, HashMap<String, HttpModule>>,
    /// Scope id → local name → HTTP client/session variable and its `base_url` pieces.
    clients: HashMap<usize, HashMap<String, Vec<Piece>>>,
    /// `self.<attr>` / `cls.<attr>` HTTP client attributes and their `base_url` pieces.
    self_clients: HashMap<String, Vec<Piece>>,
    /// `self.<attr>` / `cls.<attr>` value nodes (e.g. `self.base_url = BASE`).
    self_values: HashMap<String, Node<'t>>,
    /// Functions in this file that return an HTTP client/session, with its `base_url`.
    client_factories: HashMap<String, Vec<Piece>>,
    /// Wrappers discovered in this file.
    wrappers: Vec<Wrapper<'t>>,
    /// Bare-name wrapper calls: `call(...)`.
    by_name: HashMap<String, usize>,
    /// Method wrapper calls: `self.call(...)` / `client.call(...)`.
    by_member: HashMap<String, usize>,
    /// The inner request call node id for each wrapper.
    by_request: HashMap<usize, usize>,
    ident_calls: HashMap<String, Vec<Node<'t>>>,
    member_calls: HashMap<String, Vec<Node<'t>>>,
}

/// `{name}` for what the code computes; `//` where a base URL ending in
/// `/` meets a path is collapsed to one `/`.
fn render(pieces: &[Piece]) -> String {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Text(text) => {
                if out.ends_with('/') && text.starts_with('/') {
                    out.push_str(&text[1..]);
                } else {
                    out.push_str(text);
                }
            }
            Piece::Param { name, .. } | Piece::Unknown(name) => {
                out.push('{');
                out.push_str(name);
                out.push('}');
            }
        }
    }
    out
}

fn capped(mut pieces: Vec<Piece>) -> Vec<Piece> {
    if pieces.len() > MAX_URL_PIECES {
        pieces.truncate(MAX_URL_PIECES);
        pieces.push(Piece::Unknown("value".to_owned()));
    }
    pieces
}

fn climb<'t>(tree: &Tree<'t>, mut node: Node<'t>) -> Node<'t> {
    while let Some(parent) = tree.parent(node) {
        if matches!(parent.kind(), "await" | "parenthesized_expression") {
            node = parent;
        } else {
            break;
        }
    }
    node
}

fn enclosing_function<'t>(tree: &Tree<'t>, node: Node<'_>) -> Option<Node<'t>> {
    let mut current = tree.parent(node);
    while let Some(n) = current {
        if SCOPE_KINDS.contains(&n.kind()) {
            return Some(n);
        }
        current = tree.parent(n);
    }
    None
}

fn parse_verb(name: &str) -> Option<VerbKind> {
    match name {
        "get" => Some(VerbKind::Fixed(HttpMethod::Get)),
        "post" => Some(VerbKind::Fixed(HttpMethod::Post)),
        "put" => Some(VerbKind::Fixed(HttpMethod::Put)),
        "patch" => Some(VerbKind::Fixed(HttpMethod::Patch)),
        "delete" => Some(VerbKind::Fixed(HttpMethod::Delete)),
        "head" => Some(VerbKind::Fixed(HttpMethod::Head)),
        "options" => Some(VerbKind::Fixed(HttpMethod::Options)),
        "request" | "stream" => Some(VerbKind::Dynamic),
        _ => None,
    }
}

fn is_client_ctor_name(module: HttpModule, name: &str) -> bool {
    match module {
        HttpModule::Requests => name == "Session",
        HttpModule::Httpx => matches!(name, "Client" | "AsyncClient"),
    }
}

/// Split call arguments into `(positional, keywords)`.
fn split_call_args<'a, 't>(
    py: &Py<'a, 't, '_>,
    call: Node<'t>,
) -> (Vec<Node<'t>>, Vec<(&'a str, Node<'t>)>) {
    let mut pos = Vec::new();
    let mut kw = Vec::new();
    for arg in call_arguments(call) {
        if arg.kind() == "keyword_argument" {
            if let (Some(name), Some(value)) = (
                arg.child_by_field_name("name"),
                arg.child_by_field_name("value"),
            ) {
                kw.push((py.text(name), value));
            }
        } else if !matches!(arg.kind(), "list_splat" | "dictionary_splat") {
            pos.push(arg);
        }
    }
    (pos, kw)
}

fn kw_arg<'t>(kw: &[(&str, Node<'t>)], name: &str) -> Option<Node<'t>> {
    kw.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

impl<'t> Py<'_, 't, '_> {
    /// Scan HTTP imports, clients, `self.*` bindings, calls, and wrappers.
    pub(super) fn init_http(&mut self, nodes: &[Node<'t>]) {
        for &node in nodes {
            match node.kind() {
                "import_statement" => self.http_import(node),
                "import_from_statement" => self.http_import_from(node),
                "call" => self.record_http_call_site(node),
                _ => {}
            }
        }
        // Collect `self.<attr> = <expr>` and class-level constant assignments,
        // plus typed HTTP client parameters.
        for &node in nodes {
            if is_dead(&self.tree, node, self.file.src) {
                continue;
            }
            match node.kind() {
                "assignment" => self.collect_self_value(node),
                "function_definition" => self.collect_typed_http_params(node),
                _ => {}
            }
        }
        // Propagate HTTP client instances across assignments, `with` context
        // managers, `self.<attr>`, and local factory functions.
        for _ in 0..CLIENT_ROUNDS {
            let mut changed = false;
            for &node in nodes {
                if is_dead(&self.tree, node, self.file.src) {
                    continue;
                }
                match node.kind() {
                    "assignment" => changed |= self.classify_http_assignment(node),
                    "with_item" => changed |= self.classify_http_with_item(node),
                    "return_statement" => changed |= self.classify_http_factory_return(node),
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
        self.find_http_wrappers(nodes);
    }

    fn record_http_call_site(&mut self, call: Node<'t>) {
        let Some(function) = call.child_by_field_name("function") else {
            return;
        };
        match function.kind() {
            "identifier" => {
                let name = self.text(function).to_owned();
                self.http.ident_calls.entry(name).or_default().push(call);
            }
            "attribute" => {
                if let Some(attr) = function.child_by_field_name("attribute") {
                    let name = self.text(attr).to_owned();
                    self.http.member_calls.entry(name).or_default().push(call);
                }
            }
            _ => {}
        }
    }

    fn http_import(&mut self, node: Node<'t>) {
        let scope = scope_of(&self.tree, node);
        for (module, local) in self.imported_names(node) {
            let top = module.split('.').next().unwrap_or(module);
            let aliased = module != local;
            let local_name = if aliased { local } else { top };
            let kind = match top {
                "requests" => HttpModule::Requests,
                "httpx" => HttpModule::Httpx,
                _ => continue,
            };
            self.http
                .modules
                .entry(scope.id())
                .or_default()
                .insert(local_name.to_owned(), kind);
        }
    }

    fn http_import_from(&mut self, node: Node<'t>) {
        let Some(module_node) = node.child_by_field_name("module_name") else {
            return;
        };
        if module_node.kind() == "relative_import" {
            return;
        }
        let module = self.text(module_node);
        let top = module.split('.').next().unwrap_or(module);
        let kind = match top {
            "requests" => HttpModule::Requests,
            "httpx" => HttpModule::Httpx,
            _ => return,
        };
        let scope = scope_of(&self.tree, node);
        for (imported, local) in self.imported_names(node) {
            if is_client_ctor_name(kind, imported) {
                self.http
                    .client_ctors
                    .entry(scope.id())
                    .or_default()
                    .insert(local.to_owned(), kind);
            } else if let Some(verb) = parse_verb(imported) {
                self.http
                    .direct_verbs
                    .entry(scope.id())
                    .or_default()
                    .insert(local.to_owned(), verb);
            }
        }
    }

    fn lookup_http_module(&self, name: &str, at: Node<'t>) -> Option<HttpModule> {
        let mut scope = Some(enclosing_scope(&self.tree, at));
        while let Some(s) = scope {
            if let Some(&m) = self.http.modules.get(&s.id()).and_then(|m| m.get(name)) {
                return Some(m);
            }
            scope = self.tree.scope_above(s, super::is_scope);
        }
        // Fallback for bare `requests.get(...)` / `httpx.get(...)` snippets
        // without an import line, unless shadowed by a local non-HTTP decl.
        match name {
            "requests" => Some(HttpModule::Requests),
            "httpx" => Some(HttpModule::Httpx),
            _ => None,
        }
    }

    fn lookup_direct_verb(&self, name: &str, at: Node<'t>) -> Option<VerbKind> {
        let mut scope = Some(enclosing_scope(&self.tree, at));
        while let Some(s) = scope {
            if let Some(&v) = self
                .http
                .direct_verbs
                .get(&s.id())
                .and_then(|m| m.get(name))
            {
                return Some(v);
            }
            scope = self.tree.scope_above(s, super::is_scope);
        }
        None
    }

    fn lookup_client_ctor(&self, name: &str, at: Node<'t>) -> Option<HttpModule> {
        let mut scope = Some(enclosing_scope(&self.tree, at));
        while let Some(s) = scope {
            if let Some(&m) = self
                .http
                .client_ctors
                .get(&s.id())
                .and_then(|m| m.get(name))
            {
                return Some(m);
            }
            scope = self.tree.scope_above(s, super::is_scope);
        }
        None
    }

    fn lookup_http_client(&self, name: &str, at: Node<'t>) -> Option<&Vec<Piece>> {
        let mut scope = Some(enclosing_scope(&self.tree, at));
        while let Some(s) = scope {
            if let Some(base) = self.http.clients.get(&s.id()).and_then(|m| m.get(name)) {
                return Some(base);
            }
            scope = self.tree.scope_above(s, super::is_scope);
        }
        None
    }

    fn collect_self_value(&mut self, assignment: Node<'t>) {
        let (Some(left), Some(right)) = (
            assignment.child_by_field_name("left"),
            assignment.child_by_field_name("right"),
        ) else {
            return;
        };
        if in_class_body(&self.tree, assignment) && left.kind() == "identifier" {
            let key = self.text(left).to_owned();
            self.http.self_values.entry(key).or_insert(right);
            return;
        }
        if left.kind() == "attribute"
            && let (Some(obj), Some(attr)) = (
                left.child_by_field_name("object"),
                left.child_by_field_name("attribute"),
            )
            && obj.kind() == "identifier"
            && matches!(self.text(obj), "self" | "cls")
        {
            let attr_name = self.text(attr).to_owned();
            // If `self.base_url = base_url` inside `__init__(self, base_url=BASE)`,
            // resolve `base_url` to its default expression if one exists so methods
            // reading `self.base_url` see the default URL.
            let value = if right.kind() == "identifier"
                && let Some(func) = enclosing_function(&self.tree, assignment)
                && let Some(default) = self
                    .param_specs(func)
                    .into_iter()
                    .find(|p| p.name == self.text(right))
                    .and_then(|p| p.default)
            {
                default
            } else {
                right
            };
            self.http.self_values.entry(attr_name).or_insert(value);
        }
    }

    fn collect_typed_http_params(&mut self, function: Node<'t>) {
        let Some(params) = function.child_by_field_name("parameters") else {
            return;
        };
        for param in named_children(params) {
            let (name, annotation) = match param.kind() {
                "typed_parameter" => (param.named_child(0), param.child_by_field_name("type")),
                "typed_default_parameter" => (
                    param.child_by_field_name("name"),
                    param.child_by_field_name("type"),
                ),
                _ => (None, None),
            };
            let (Some(name), Some(annotation)) = (name, annotation) else {
                continue;
            };
            if name.kind() != "identifier" {
                continue;
            }
            if self.is_http_client_annotation(annotation) {
                let param_name = self.text(name).to_owned();
                self.http
                    .clients
                    .entry(function.id())
                    .or_default()
                    .entry(param_name)
                    .or_default();
            }
        }
    }

    fn is_http_client_annotation(&self, annotation: Node<'t>) -> bool {
        let text = self.text(annotation);
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|t| !t.is_empty())
            .any(|token| {
                if let Some((module, ty)) = token.rsplit_once('.') {
                    if let Some(m) = self.lookup_http_module(module, annotation) {
                        return is_client_ctor_name(m, ty);
                    }
                    return matches!(
                        (module, ty),
                        ("requests", "Session") | ("httpx", "Client" | "AsyncClient")
                    );
                }
                self.lookup_client_ctor(token, annotation).is_some()
                    || matches!(token, "AsyncClient")
            })
    }

    fn classify_http_assignment(&mut self, assignment: Node<'t>) -> bool {
        let (Some(left), Some(right)) = (
            assignment.child_by_field_name("left"),
            assignment.child_by_field_name("right"),
        ) else {
            return false;
        };
        let Some(base) = self.http_client_expr(right) else {
            return false;
        };
        if in_class_body(&self.tree, assignment) && left.kind() == "identifier" {
            let key = self.text(left).to_owned();
            if self.http.self_clients.get(&key) == Some(&base) {
                return false;
            }
            self.http.self_clients.insert(key, base);
            return true;
        }
        match left.kind() {
            "identifier" => {
                let scope = scope_of(&self.tree, assignment);
                let name = self.text(left).to_owned();
                let entry = self.http.clients.entry(scope.id()).or_default();
                if entry.get(&name) == Some(&base) {
                    return false;
                }
                entry.insert(name, base);
                true
            }
            "attribute" => {
                if let (Some(obj), Some(attr)) = (
                    left.child_by_field_name("object"),
                    left.child_by_field_name("attribute"),
                ) && obj.kind() == "identifier"
                    && matches!(self.text(obj), "self" | "cls")
                {
                    let key = self.text(attr).to_owned();
                    if self.http.self_clients.get(&key) == Some(&base) {
                        return false;
                    }
                    self.http.self_clients.insert(key, base);
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    /// `with requests.Session() as s:` / `async with httpx.AsyncClient(base_url=BASE) as client:`.
    fn classify_http_with_item(&mut self, item: Node<'t>) -> bool {
        let Some(value) = item.child_by_field_name("value") else {
            return false;
        };
        if value.kind() != "as_pattern" {
            return false;
        }
        let expr = value.named_child(0);
        let alias = value.child_by_field_name("alias").and_then(|a| {
            if a.kind() == "as_pattern_target" {
                a.named_child(0)
            } else {
                Some(a)
            }
        });
        let (Some(expr), Some(alias)) = (expr, alias) else {
            return false;
        };
        if alias.kind() != "identifier" {
            return false;
        }
        let Some(base) = self.http_client_expr(expr) else {
            return false;
        };
        let scope = scope_of(&self.tree, item);
        let name = self.text(alias).to_owned();
        let entry = self.http.clients.entry(scope.id()).or_default();
        if entry.get(&name) == Some(&base) {
            return false;
        }
        entry.insert(name, base);
        true
    }

    fn classify_http_factory_return(&mut self, ret: Node<'t>) -> bool {
        let Some(expr) = ret.named_child(0) else {
            return false;
        };
        let Some(base) = self.http_client_expr(expr) else {
            return false;
        };
        let Some(func) = enclosing_function(&self.tree, ret) else {
            return false;
        };
        let Some((name, _)) = self.http_function_name(func) else {
            return false;
        };
        if self.http.client_factories.get(&name) == Some(&base) {
            return false;
        }
        self.http.client_factories.insert(name, base);
        true
    }

    /// If `expr` constructs or evaluates to an HTTP client/session, return its `base_url` pieces.
    fn http_client_expr(&self, expr: Node<'t>) -> Option<Vec<Piece>> {
        let expr = unwrap_expr(expr);
        match expr.kind() {
            "call" => self.constructed_http_client(expr),
            "identifier" => self.lookup_http_client(self.text(expr), expr).cloned(),
            "attribute" => {
                let obj = expr.child_by_field_name("object")?;
                let attr = expr.child_by_field_name("attribute")?;
                if obj.kind() == "identifier" && matches!(self.text(obj), "self" | "cls") {
                    return self.http.self_clients.get(self.text(attr)).cloned();
                }
                None
            }
            _ => None,
        }
    }

    /// `requests.Session()`, `httpx.Client(base_url=...)`, `httpx.AsyncClient(base_url=...)`,
    /// `Session()`, `Client(...)`, `AsyncClient(...)`, or a local factory call.
    fn constructed_http_client(&self, call: Node<'t>) -> Option<Vec<Piece>> {
        let function = call.child_by_field_name("function")?;
        let is_ctor = match function.kind() {
            "identifier" => {
                let name = self.text(function);
                if self.lookup_client_ctor(name, call).is_some() {
                    true
                } else if let Some(base) = self.http.client_factories.get(name) {
                    return Some(base.clone());
                } else {
                    false
                }
            }
            "attribute" => {
                let obj = function.child_by_field_name("object")?;
                let attr = self.text(function.child_by_field_name("attribute")?);
                if obj.kind() == "identifier" {
                    if let Some(m) = self.lookup_http_module(self.text(obj), call) {
                        is_client_ctor_name(m, attr)
                    } else if matches!(self.text(obj), "self" | "cls")
                        && let Some(base) = self.http.client_factories.get(attr)
                    {
                        return Some(base.clone());
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            _ => false,
        };
        if !is_ctor {
            return None;
        }
        let (_, kw) = split_call_args(self, call);
        let base = kw_arg(&kw, "base_url")
            .map(|b| self.url_pieces(b, 0))
            .unwrap_or_default();
        Some(base)
    }

    // ---- wrapper discovery -----------------------------------------------

    fn find_http_wrappers(&mut self, nodes: &[Node<'t>]) {
        for &node in nodes {
            if node.kind() != "call" || is_dead(&self.tree, node, self.file.src) {
                continue;
            }
            if let Some(raw) = self.raw_http_request(node) {
                let request = self.read_http_request(&raw);
                let values = self.raw_http_values(node);
                self.add_http_wrapper(node, &request, &values);
            }
        }
        for _ in 1..WRAPPER_ROUNDS {
            let before = self.http.wrappers.len();
            for &node in nodes {
                if node.kind() != "call"
                    || self.http.by_request.contains_key(&node.id())
                    || is_dead(&self.tree, node, self.file.src)
                {
                    continue;
                }
                let Some(w) = self.http_wrapper_called(node) else {
                    continue;
                };
                if self.http.wrappers[w].direct {
                    continue;
                }
                let request = self.substitute_http_wrapper(w, node);
                let values = self.returned_http_values(w, node);
                self.add_http_wrapper(node, &request, &values);
            }
            if self.http.wrappers.len() == before {
                break;
            }
        }
    }

    fn add_http_wrapper(
        &mut self,
        call: Node<'t>,
        request: &Request<'t>,
        values: &[(Node<'t>, Mapping)],
    ) {
        let Some(function) = enclosing_function(&self.tree, call) else {
            return;
        };
        let uses_parameter = request
            .url
            .iter()
            .any(|p| matches!(p, Piece::Param { function: f, .. } if *f == function.id()))
            || matches!(request.method, Method::Param { function: f, .. } if f == function.id());
        if !uses_parameter || self.http.by_request.contains_key(&call.id()) {
            return;
        }
        let Some((name, member)) = self.http_function_name(function) else {
            return;
        };
        let names = if member {
            &self.http.by_member
        } else {
            &self.http.by_name
        };
        if names.contains_key(&name) {
            return;
        }
        let returns = values.iter().find_map(|(value, mapping)| {
            let part = self.http_returned_part(*value, function)?;
            self.out
                .budget
                .joined(&mapping.prefix, &part)
                .then(|| mapping.then(&part))
        });
        let mut payload_params = Vec::new();
        for &arg in &request.payload_args {
            if let Some((idx, pname)) = self.http_parameter_in(arg, function)
                && !payload_params.iter().any(|(i, _)| *i == idx)
            {
                payload_params.push((idx, pname));
            }
        }
        let direct = match request.method {
            Method::Known(method) => self
                .index
                .resolve_http(method, &render(&request.url))
                .is_some(),
            _ => false,
        };
        let params = self.param_specs(function);
        let i = self.http.wrappers.len();
        self.http.wrappers.push(Wrapper {
            function,
            params,
            url: request.url.clone(),
            method: request.method.clone(),
            payload_params,
            returns,
            direct,
        });
        if member {
            self.http.by_member.insert(name, i);
        } else {
            self.http.by_name.insert(name, i);
        }
        self.http.by_request.insert(call.id(), i);
    }

    // ---- call reporting --------------------------------------------------

    /// Report `call` when it is an HTTP request to a described API, or a call
    /// of a wrapper whose arguments make it one. Returns `true` when `call`
    /// was recognised as an HTTP request or HTTP wrapper call.
    pub(super) fn http_call(&mut self, call: Node<'t>) -> bool {
        let (request, values) = if let Some(raw) = self.raw_http_request(call) {
            if let Some(&w) = self.http.by_request.get(&call.id())
                && !self.http.wrappers[w].direct
            {
                return true;
            }
            (self.read_http_request(&raw), self.raw_http_values(call))
        } else if let Some(w) = self.http_wrapper_called(call) {
            if self.http.wrappers[w].direct {
                return true;
            }
            if let Some(&own) = self.http.by_request.get(&call.id())
                && !self.http.wrappers[own].direct
            {
                return true;
            }
            let values = self.returned_http_values(w, call);
            (self.substitute_http_wrapper(w, call), values)
        } else {
            return false;
        };
        let Method::Known(method) = request.method else {
            return true;
        };
        let url = render(&request.url);
        let Some(operation) = self.index.resolve_http(method, &url) else {
            return true;
        };
        let mut found = Found::new(
            "http",
            UsageKind::Call,
            self.file.span(call),
            format!("{method} {url}"),
        );
        found.operation = Some(operation);
        found.method = Some(method);
        'reads: for (value, mapping) in &values {
            for read in self.http_reads(*value, 0) {
                if mapping.copies() && !self.out.budget.joined(&mapping.prefix, &read.path) {
                    break 'reads;
                }
                if let Some(path) = mapping.apply(read.path) {
                    found.response_fields.push(FieldUse {
                        path,
                        span: read.span,
                    });
                }
            }
        }
        for arg in request.payload_args {
            self.extract_http_payload(arg, &mut found.arguments);
        }
        self.out.push(found);
        true
    }

    // ---- raw request recognition -----------------------------------------

    /// Recognise `requests.*`, `httpx.*`, imported verb functions, and
    /// `Session` / `Client` / `AsyncClient` calls.
    fn raw_http_request(&self, call: Node<'t>) -> Option<Raw<'t>> {
        let function = call.child_by_field_name("function")?;
        let (verb, base) = match function.kind() {
            "identifier" => {
                let verb = self.lookup_direct_verb(self.text(function), call)?;
                (verb, Vec::new())
            }
            "attribute" => {
                let object = unwrap_expr(function.child_by_field_name("object")?);
                let attr = self.text(function.child_by_field_name("attribute")?);
                let verb = parse_verb(attr)?;
                let base = self.http_receiver_base(object, call)?;
                (verb, base)
            }
            _ => return None,
        };
        let (pos, kw) = split_call_args(self, call);
        let (method, default_method, url, pos_data_start) = match verb {
            VerbKind::Fixed(m) => {
                let url = pos.first().copied().or_else(|| kw_arg(&kw, "url"))?;
                (None, m, url, 1usize)
            }
            VerbKind::Dynamic => {
                let method = pos.first().copied().or_else(|| kw_arg(&kw, "method"))?;
                let url = pos.get(1).copied().or_else(|| kw_arg(&kw, "url"))?;
                (Some(method), HttpMethod::Get, url, 2usize)
            }
        };
        let mut payload_args = Vec::new();
        for key in ["json", "data", "content", "params"] {
            if let Some(v) = kw_arg(&kw, key) {
                payload_args.push(v);
            }
        }
        // `requests.post(url, data, json)` supports positional `data` and `json`.
        if matches!(
            verb,
            VerbKind::Fixed(HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch)
        ) {
            if kw_arg(&kw, "data").is_none()
                && let Some(&arg) = pos.get(pos_data_start)
            {
                payload_args.push(arg);
            }
            if matches!(verb, VerbKind::Fixed(HttpMethod::Post))
                && kw_arg(&kw, "json").is_none()
                && let Some(&arg) = pos.get(pos_data_start + 1)
            {
                payload_args.push(arg);
            }
        }
        Some(Raw {
            url,
            base,
            method,
            default_method,
            payload_args,
        })
    }

    /// If `object` is an HTTP module (`requests`/`httpx`) or client/session
    /// receiver (`s`, `self.client`, `httpx.Client(base_url=...)`), return its
    /// `base_url` pieces (empty when none).
    fn http_receiver_base(&self, object: Node<'t>, at: Node<'t>) -> Option<Vec<Piece>> {
        match object.kind() {
            "identifier" => {
                let name = self.text(object);
                if let Some(base) = self.lookup_http_client(name, at) {
                    return Some(base.clone());
                }
                if self.lookup_http_module(name, at).is_some() {
                    return Some(Vec::new());
                }
                None
            }
            "attribute" => {
                let obj = object.child_by_field_name("object")?;
                let attr = object.child_by_field_name("attribute")?;
                if obj.kind() == "identifier" && matches!(self.text(obj), "self" | "cls") {
                    return self.http.self_clients.get(self.text(attr)).cloned();
                }
                None
            }
            "call" => self.constructed_http_client(object),
            _ => None,
        }
    }

    fn read_http_request(&self, raw: &Raw<'t>) -> Request<'t> {
        let mut url = raw.base.clone();
        url.extend(self.url_pieces(raw.url, 0));
        let url = capped(url);
        let method = raw.method.map_or(Method::Known(raw.default_method), |m| {
            self.http_method_of(m, 0)
        });
        Request {
            url,
            method,
            payload_args: raw.payload_args.clone(),
        }
    }

    /// Resolve a wrapper call by matching each wrapper parameter against the
    /// call's keyword arguments, positional arguments, or parameter defaults.
    fn substitute_http_wrapper(&self, w: usize, call: Node<'t>) -> Request<'t> {
        let wrapper = &self.http.wrappers[w];
        let own = wrapper.function.id();
        let (pos, kw) = split_call_args(self, call);
        let arg_for = |index: usize, name: &str| -> Option<Node<'t>> {
            kw_arg(&kw, name)
                .or_else(|| pos.get(index).copied())
                .or_else(|| {
                    wrapper
                        .params
                        .iter()
                        .find(|p| p.index == index)
                        .and_then(|p| p.default)
                })
        };
        if !self.step(wrapper.url.len()) {
            return Request {
                url: vec![Piece::Unknown("value".to_owned())],
                method: Method::Unknown,
                payload_args: Vec::new(),
            };
        }
        let mut url = Vec::new();
        for piece in &wrapper.url {
            match piece {
                Piece::Param {
                    function,
                    index,
                    name,
                } if *function == own => match arg_for(*index, name) {
                    Some(arg) => url.extend(self.url_pieces(arg, 0)),
                    None => url.push(Piece::Unknown(name.clone())),
                },
                other => url.push(other.clone()),
            }
        }
        let url = capped(url);
        let method = match &wrapper.method {
            Method::Param {
                function,
                index,
                name,
            } if *function == own => {
                arg_for(*index, name).map_or(Method::Unknown, |arg| self.http_method_of(arg, 0))
            }
            other => other.clone(),
        };
        let payload_args = wrapper
            .payload_params
            .iter()
            .filter_map(|(idx, name)| arg_for(*idx, name))
            .collect();
        Request {
            url,
            method,
            payload_args,
        }
    }

    fn http_wrapper_called(&self, call: Node<'t>) -> Option<usize> {
        let function = call.child_by_field_name("function")?;
        match function.kind() {
            "identifier" => self.http.by_name.get(self.text(function)).copied(),
            "attribute" => {
                let attr = function.child_by_field_name("attribute")?;
                self.http.by_member.get(self.text(attr)).copied()
            }
            _ => None,
        }
    }

    fn http_function_name(&self, function: Node<'t>) -> Option<(String, bool)> {
        if function.kind() == "function_definition" {
            let name = self.text(function.child_by_field_name("name")?).to_owned();
            let member = in_class_body(&self.tree, function);
            return Some((name, member));
        }
        // `get_order = lambda id: requests.get(...)`
        let holder = climb(&self.tree, function);
        let parent = self.parent(holder)?;
        if parent.kind() == "assignment" && is_field(parent, "right", holder) {
            let left = parent
                .child_by_field_name("left")
                .filter(|n| n.kind() == "identifier")?;
            return Some((
                self.text(left).to_owned(),
                in_class_body(&self.tree, parent),
            ));
        }
        None
    }

    fn returned_http_values(&self, w: usize, call: Node<'t>) -> Vec<(Node<'t>, Mapping)> {
        self.http.wrappers[w]
            .returns
            .as_ref()
            .filter(|m| self.out.budget.path(&m.prefix))
            .map(|m| vec![(call, m.clone())])
            .unwrap_or_default()
    }

    fn http_callers(&self, function: Node<'t>) -> Vec<Node<'t>> {
        let Some((name, member)) = self.http_function_name(function) else {
            return Vec::new();
        };
        let calls = if member {
            &self.http.member_calls
        } else {
            &self.http.ident_calls
        };
        calls.get(&name).cloned().unwrap_or_default()
    }

    // ---- response tracking -----------------------------------------------

    /// Values that hold the decoded JSON response body of `call`:
    /// `call.json()`, `resp = call; ...; resp.json()`, `json.loads(resp.text)`,
    /// and `with call as resp: ... resp.json()`.
    fn raw_http_values(&self, call: Node<'t>) -> Vec<(Node<'t>, Mapping)> {
        self.py_json_values(call)
            .into_iter()
            .map(|value| (value, Mapping::body()))
            .collect()
    }

    fn py_json_values(&self, call: Node<'t>) -> Vec<Node<'t>> {
        let expr = climb(&self.tree, call);
        let Some(parent) = self.parent(expr) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if parent.kind() == "attribute" && is_field(parent, "object", expr) {
            if let Some(json_call) = self.py_json_or_loads_on_attr(parent) {
                out.push(json_call);
            }
            return out;
        }
        let (binding_name, after_byte, scope) = if parent.kind() == "assignment"
            && is_field(parent, "right", expr)
            && let Some(left) = parent
                .child_by_field_name("left")
                .filter(|n| n.kind() == "identifier")
        {
            (
                self.text(left),
                parent.end_byte(),
                enclosing_scope(&self.tree, parent),
            )
        } else if parent.kind() == "as_pattern"
            && parent.named_child(0) == Some(expr)
            && let Some(alias) = parent.child_by_field_name("alias").and_then(|a| {
                if a.kind() == "as_pattern_target" {
                    a.named_child(0)
                } else {
                    Some(a)
                }
            })
            && alias.kind() == "identifier"
        {
            (
                self.text(alias),
                alias.end_byte(),
                enclosing_scope(&self.tree, parent),
            )
        } else {
            return out;
        };
        if !self.step(scope.descendant_count()) {
            return out;
        }
        let mut stack = vec![scope];
        while let Some(node) = stack.pop() {
            if !self.step(1) {
                break;
            }
            if node.end_byte() <= after_byte {
                continue;
            }
            if node != scope
                && SCOPE_KINDS.contains(&node.kind())
                && self.declares_parameter(node, binding_name)
            {
                continue;
            }
            if node.kind() == "attribute"
                && node.start_byte() >= after_byte
                && node
                    .child_by_field_name("object")
                    .is_some_and(|o| o.kind() == "identifier" && self.text(o) == binding_name)
                && let Some(json_call) = self.py_json_or_loads_on_attr(node)
            {
                out.push(json_call);
            }
            for child in children(node).into_iter().rev() {
                stack.push(child);
            }
        }
        out
    }

    /// `resp.json()`, or `json.loads(resp.text)` / `json.loads(resp.content)` / `json.loads(resp.read())`.
    fn py_json_or_loads_on_attr(&self, attr: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(attr.child_by_field_name("attribute")?);
        if name == "json" {
            let call = self
                .parent(attr)
                .filter(|p| p.kind() == "call" && is_field(*p, "function", attr))?;
            return Some(call);
        }
        if matches!(name, "text" | "content" | "read") {
            let value_node = if name == "read" {
                self.parent(attr)
                    .filter(|p| p.kind() == "call" && is_field(*p, "function", attr))?
            } else {
                attr
            };
            let arg_list = self
                .parent(value_node)
                .filter(|p| p.kind() == "argument_list")?;
            let loads_call = self.parent(arg_list).filter(|p| p.kind() == "call")?;
            let func = loads_call.child_by_field_name("function")?;
            let is_loads = match func.kind() {
                "identifier" => self.text(func) == "loads",
                "attribute" => func
                    .child_by_field_name("attribute")
                    .is_some_and(|a| self.text(a) == "loads"),
                _ => false,
            };
            if is_loads {
                return Some(loads_call);
            }
        }
        None
    }

    /// Fields read from the response body at `value`, here and out through
    /// callers when the enclosing function returns it.
    fn http_reads(&self, value: Node<'t>, depth: u8) -> Vec<FieldUse> {
        if !self.step(1) {
            return Vec::new();
        }
        let mut out = self.response_fields(value);
        if depth >= MAX_RETURN_DEPTH {
            return out;
        }
        let Some(function) = enclosing_function(&self.tree, value) else {
            return out;
        };
        let Some(part) = self.http_returned_part(value, function) else {
            return out;
        };
        for caller in self.http_callers(function) {
            for read in self.http_reads(caller, depth + 1) {
                if !self.out.budget.joined(&part, &read.path) {
                    return out;
                }
                out.push(FieldUse {
                    path: part.join(&read.path),
                    span: read.span,
                });
            }
        }
        out
    }

    /// The part of `value` that `function` returns: `return value`,
    /// `return value["order"]`, `return value.get("order")`, `lambda: value`,
    /// or `x = value; ...; return x["order"]`.
    fn http_returned_part(&self, value: Node<'t>, function: Node<'t>) -> Option<FieldPath> {
        let (path, top) = self.access_chain(value, &FieldPath::root());
        if !self.out.budget.path(&path) {
            return None;
        }
        let holder = climb(&self.tree, top);
        let parent = self.parent(holder)?;
        if parent.kind() == "return_statement" {
            return (enclosing_function(&self.tree, parent)? == function).then_some(path);
        }
        if parent == function && is_field(parent, "body", holder) {
            return Some(path);
        }
        if parent.kind() != "assignment" || !is_field(parent, "right", holder) {
            return None;
        }
        let name = parent
            .child_by_field_name("left")
            .filter(|n| n.kind() == "identifier")?;
        let name = self.text(name);
        if !self.step(function.descendant_count()) {
            return None;
        }
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            if node != function && SCOPE_KINDS.contains(&node.kind()) {
                continue;
            }
            if node.kind() == "return_statement" {
                if let Some(rest) = node
                    .named_child(0)
                    .and_then(|v| self.py_member_path(v, name))
                {
                    return self
                        .out
                        .budget
                        .joined(&path, &rest)
                        .then(|| path.join(&rest));
                }
                continue;
            }
            stack.extend(children(node).into_iter().rev());
        }
        None
    }

    /// `x["a"]["b"]`, `x.get("a")`, or `x.a.b` → `a.b` when `x` is `name`.
    fn py_member_path(&self, mut expr: Node<'t>, name: &str) -> Option<FieldPath> {
        let mut props: Vec<String> = Vec::new();
        loop {
            expr = unwrap_expr(expr);
            match expr.kind() {
                "identifier" => {
                    if self.text(expr) != name {
                        return None;
                    }
                    return Some(props.iter().rev().map(|p| prop(p)).collect());
                }
                "attribute" => {
                    let attr = self.text(expr.child_by_field_name("attribute")?);
                    props.push(attr.to_owned());
                    expr = expr.child_by_field_name("object")?;
                }
                "subscript" => {
                    let key = expr
                        .child_by_field_name("subscript")
                        .and_then(|s| self.file.string_value(s))?;
                    props.push(key);
                    expr = expr.child_by_field_name("value")?;
                }
                "call" => {
                    let func = expr.child_by_field_name("function")?;
                    if func.kind() != "attribute" {
                        return None;
                    }
                    if self.text(func.child_by_field_name("attribute")?) != "get" {
                        return None;
                    }
                    let key = call_arguments(expr)
                        .first()
                        .and_then(|k| self.file.string_value(*k))?;
                    props.push(key);
                    expr = func.child_by_field_name("object")?;
                }
                _ => return None,
            }
        }
    }

    // ---- parameters & constants ------------------------------------------

    fn param_specs(&self, function: Node<'t>) -> Vec<ParamSpec<'t>> {
        let Some(params) = function.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let is_method = in_class_body(&self.tree, function);
        let mut raw = Vec::new();
        for param in named_children(params) {
            let (name, default) = match param.kind() {
                "identifier" => (Some(param), None),
                "typed_parameter" => (param.named_child(0), None),
                "default_parameter" | "typed_default_parameter" => (
                    param.child_by_field_name("name"),
                    param.child_by_field_name("value"),
                ),
                _ => (None, None),
            };
            if let Some(name) = name.filter(|n| n.kind() == "identifier") {
                raw.push((self.text(name).to_owned(), default));
            }
        }
        let skip_first = is_method
            && raw
                .first()
                .is_some_and(|(n, _)| matches!(n.as_str(), "self" | "cls"));
        raw.into_iter()
            .skip(usize::from(skip_first))
            .enumerate()
            .map(|(index, (name, default))| ParamSpec {
                name,
                index,
                default,
            })
            .collect()
    }

    fn http_parameter_of(&self, node: Node<'t>) -> Option<(usize, usize, String)> {
        let name = self.text(node);
        let mut current = self.parent(node);
        while let Some(n) = current {
            if !self.step(1) {
                return None;
            }
            if SCOPE_KINDS.contains(&n.kind()) {
                let specs = self.param_specs(n);
                if !self.step(specs.len()) {
                    return None;
                }
                if let Some(spec) = specs.into_iter().find(|p| p.name == name) {
                    return Some((n.id(), spec.index, spec.name));
                }
            }
            current = self.parent(n);
        }
        None
    }

    fn http_parameter_in(&self, expr: Node<'t>, function: Node<'t>) -> Option<(usize, String)> {
        if !self.step(expr.descendant_count()) {
            return None;
        }
        preorder(expr).into_iter().find_map(|node| {
            if node.kind() != "identifier" {
                return None;
            }
            let (f, index, name) = self.http_parameter_of(node)?;
            (f == function.id()).then_some((index, name))
        })
    }

    /// Look up the latest assignment to `ident` in enclosing scopes before `ident`.
    fn http_const_value(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(ident);
        let mut scope = self.parent(ident);
        while let Some(s) = scope {
            let mut found = None;
            if matches!(s.kind(), "block" | "module") {
                let stmts = named_children(s);
                if !self.step(stmts.len()) {
                    return None;
                }
                for child in stmts {
                    if child.end_byte() > ident.start_byte() {
                        break;
                    }
                    if child.kind() != "expression_statement" {
                        continue;
                    }
                    let Some(assignment) =
                        child.named_child(0).filter(|n| n.kind() == "assignment")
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
                        && right.kind() != "none"
                    {
                        found = Some(right);
                    }
                }
                if found.is_some() {
                    return found;
                }
            }
            if SCOPE_KINDS.contains(&s.kind()) && self.declares_parameter(s, name) {
                return None;
            }
            scope = self.parent(s);
        }
        None
    }

    // ---- URL and method reading ------------------------------------------

    /// Read the URL built by `node` into pieces.
    fn url_pieces(&self, node: Node<'t>, depth: u8) -> Vec<Piece> {
        let node = unwrap_expr(node);
        let unknown = || vec![Piece::Unknown("value".to_owned())];
        if depth > MAX_URL_DEPTH || !self.step(1) {
            return unknown();
        }
        match node.kind() {
            "string" => self.string_url_pieces(node, depth),
            "concatenated_string" => {
                let mut out = Vec::new();
                for part in named_children(node) {
                    if out.len() > MAX_URL_PIECES {
                        break;
                    }
                    out.extend(self.url_pieces(part, depth + 1));
                }
                capped(out)
            }
            "binary_operator" => self.binary_url_pieces(node, depth),
            "boolean_operator" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return unknown();
                };
                if node.child_by_field_name("operator").map(|o| self.text(o)) == Some("or") {
                    let left = self.url_pieces(left, depth + 1);
                    if left.iter().any(|p| matches!(p, Piece::Text(_))) {
                        left
                    } else {
                        self.url_pieces(right, depth + 1)
                    }
                } else {
                    unknown()
                }
            }
            "conditional_expression" => {
                let parts = named_children(node);
                if parts.len() == 3 {
                    let then_pieces = self.url_pieces(parts[0], depth + 1);
                    if then_pieces.iter().any(|p| matches!(p, Piece::Text(_))) {
                        then_pieces
                    } else {
                        self.url_pieces(parts[2], depth + 1)
                    }
                } else {
                    unknown()
                }
            }
            "identifier" => {
                let name = self.text(node);
                if let Some((function, index, param_name)) = self.http_parameter_of(node) {
                    vec![Piece::Param {
                        function,
                        index,
                        name: param_name,
                    }]
                } else if let Some(value) = self.http_const_value(node) {
                    self.url_pieces(value, depth + 1)
                } else {
                    vec![Piece::Unknown(name.to_owned())]
                }
            }
            "attribute" => {
                let attr = node
                    .child_by_field_name("attribute")
                    .map_or("value", |a| self.text(a));
                if let Some(obj) = node.child_by_field_name("object")
                    && obj.kind() == "identifier"
                    && matches!(self.text(obj), "self" | "cls")
                    && let Some(&val) = self.http.self_values.get(attr)
                {
                    return self.url_pieces(val, depth + 1);
                }
                vec![Piece::Unknown(attr.to_owned())]
            }
            "subscript" => vec![Piece::Unknown("env".to_owned())],
            "call" => self.call_url_pieces(node, depth),
            _ => unknown(),
        }
    }

    /// Plain strings and f-strings (`f"{BASE}/orders/{order_id}"`).
    fn string_url_pieces(&self, node: Node<'t>, depth: u8) -> Vec<Piece> {
        let mut out = Vec::new();
        for part in named_children(node) {
            if out.len() > MAX_URL_PIECES {
                break;
            }
            match part.kind() {
                "string_content" | "escape_sequence" => {
                    out.push(Piece::Text(self.text(part).to_owned()));
                }
                "escape_interpolation" => {
                    let t = self.text(part);
                    let decoded = match t {
                        "{{" => "{",
                        "}}" => "}",
                        other => other,
                    };
                    out.push(Piece::Text(decoded.to_owned()));
                }
                "interpolation" => {
                    let expr = part.child_by_field_name("expression").or_else(|| {
                        named_children(part)
                            .into_iter()
                            .find(|c| !matches!(c.kind(), "format_specifier" | "type_conversion"))
                    });
                    if let Some(expr) = expr {
                        out.extend(self.url_pieces(expr, depth + 1));
                    }
                }
                _ => {}
            }
        }
        capped(out)
    }

    /// `BASE + "/orders/" + order_id` and `"%s/orders/%s" % (BASE, order_id)`.
    fn binary_url_pieces(&self, node: Node<'t>, depth: u8) -> Vec<Piece> {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return vec![Piece::Unknown("value".to_owned())];
        };
        match node.child_by_field_name("operator").map(|o| self.text(o)) {
            Some("+") => {
                let mut out = self.url_pieces(left, depth + 1);
                if out.len() <= MAX_URL_PIECES {
                    out.extend(self.url_pieces(right, depth + 1));
                }
                capped(out)
            }
            Some("%") => {
                if let Some(template) = self.plain_string_of(left, depth + 1) {
                    return self.percent_format_pieces(&template, right, depth + 1);
                }
                vec![Piece::Unknown("value".to_owned())]
            }
            _ => vec![Piece::Unknown("value".to_owned())],
        }
    }

    /// `os.environ.get`, `os.getenv`, `urljoin`, `str`, `quote`/`quote_plus`,
    /// `.format(...)`, `.rstrip('/')`/`.lstrip('/')`/`.strip('/')`, `"/".join(...)`.
    #[allow(
        clippy::too_many_lines,
        reason = "one branch per Python URL-building call form"
    )]
    fn call_url_pieces(&self, call: Node<'t>, depth: u8) -> Vec<Piece> {
        let unknown = || vec![Piece::Unknown("value".to_owned())];
        let Some(function) = call.child_by_field_name("function") else {
            return unknown();
        };
        let (pos, kw) = split_call_args(self, call);
        let func_text = self.text(function);

        // `os.getenv("URL", "https://...")` / `os.environ.get("URL", "https://...")`
        if matches!(
            func_text,
            "os.getenv" | "getenv" | "os.environ.get" | "environ.get"
        ) {
            return pos
                .get(1)
                .copied()
                .or_else(|| kw_arg(&kw, "default"))
                .map_or_else(
                    || vec![Piece::Unknown("env".to_owned())],
                    |default| self.url_pieces(default, depth + 1),
                );
        }

        // `str(x)`, `quote(x)`, `quote_plus(x)`, `urllib.parse.quote(x)`
        if matches!(
            func_text,
            "str" | "quote" | "quote_plus" | "urllib.parse.quote" | "urllib.parse.quote_plus"
        ) {
            return pos
                .first()
                .map_or_else(unknown, |arg| self.url_pieces(*arg, depth + 1));
        }

        // `urljoin(base, path)` / `urllib.parse.urljoin(base, path)`
        if matches!(func_text, "urljoin" | "urllib.parse.urljoin") {
            let (Some(&base_arg), Some(&path_arg)) = (pos.first(), pos.get(1)) else {
                return unknown();
            };
            let mut out = self.url_pieces(base_arg, depth + 1);
            let path = self.url_pieces(path_arg, depth + 1);
            let base_ends_slash = out
                .last()
                .is_some_and(|p| matches!(p, Piece::Text(t) if t.ends_with('/')));
            let path_starts_slash = path
                .first()
                .is_some_and(|p| matches!(p, Piece::Text(t) if t.starts_with('/')));
            if !base_ends_slash && !path_starts_slash && !path.is_empty() {
                out.push(Piece::Text("/".to_owned()));
            }
            out.extend(path);
            return capped(out);
        }

        if function.kind() == "attribute"
            && let (Some(obj), Some(attr)) = (
                function.child_by_field_name("object"),
                function.child_by_field_name("attribute"),
            )
        {
            match self.text(attr) {
                "format" => {
                    if let Some(template) = self.plain_string_of(obj, depth + 1) {
                        return self.str_format_pieces(&template, &pos, &kw, depth + 1);
                    }
                }
                "rstrip" | "lstrip" | "strip" => {
                    let mut pieces = self.url_pieces(obj, depth + 1);
                    let chars = pos
                        .first()
                        .and_then(|a| self.file.string_value(*a))
                        .unwrap_or_default();
                    let trim_slash = chars.contains('/');
                    if trim_slash {
                        let method = self.text(attr);
                        if matches!(method, "rstrip" | "strip")
                            && let Some(Piece::Text(t)) = pieces.last_mut()
                        {
                            *t = t.trim_end_matches('/').to_owned();
                        }
                        if matches!(method, "lstrip" | "strip")
                            && let Some(Piece::Text(t)) = pieces.first_mut()
                        {
                            *t = t.trim_start_matches('/').to_owned();
                        }
                    }
                    return pieces;
                }
                "join" => {
                    if let Some(sep) = self.plain_string_of(obj, depth + 1)
                        && let Some(&iter_arg) = pos.first()
                    {
                        let list = unwrap_expr(iter_arg);
                        if matches!(list.kind(), "list" | "tuple") {
                            let mut out = Vec::new();
                            for (idx, elem) in named_children(list).into_iter().enumerate() {
                                if out.len() > MAX_URL_PIECES {
                                    break;
                                }
                                if idx > 0 {
                                    out.push(Piece::Text(sep.clone()));
                                }
                                out.extend(self.url_pieces(elem, depth + 1));
                            }
                            return capped(out);
                        }
                    }
                }
                _ => {}
            }
        }
        unknown()
    }

    fn plain_string_of(&self, node: Node<'t>, depth: u8) -> Option<String> {
        if depth > MAX_URL_DEPTH || !self.step(1) {
            return None;
        }
        let node = unwrap_expr(node);
        match node.kind() {
            "string" => self.file.string_value(node),
            "concatenated_string" => {
                let mut out = String::new();
                for child in named_children(node) {
                    out.push_str(&self.file.string_value(child)?);
                }
                Some(out)
            }
            "identifier" => self
                .http_const_value(node)
                .and_then(|v| self.plain_string_of(v, depth + 1)),
            _ => None,
        }
    }

    /// Parse Python `"{base}/orders/{id}".format(...)` / `"{}/orders/{}".format(BASE, id)`.
    fn str_format_pieces(
        &self,
        template: &str,
        pos: &[Node<'t>],
        kw: &[(&str, Node<'t>)],
        depth: u8,
    ) -> Vec<Piece> {
        let mut out = Vec::new();
        let mut lit = String::new();
        let mut auto_idx = 0usize;
        let bytes = template.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && out.len() <= MAX_URL_PIECES {
            if bytes[i] == b'{' {
                if bytes.get(i + 1) == Some(&b'{') {
                    lit.push('{');
                    i += 2;
                    continue;
                }
                if let Some(rel_end) = template[i + 1..].find('}') {
                    if !lit.is_empty() {
                        out.push(Piece::Text(std::mem::take(&mut lit)));
                    }
                    let field = &template[i + 1..i + 1 + rel_end];
                    // Strip conversion (`!s`) and format spec (`:02d`).
                    let field = field.split([':', '!']).next().unwrap_or("").trim();
                    let matched = if field.is_empty() {
                        let idx = auto_idx;
                        auto_idx += 1;
                        pos.get(idx).copied()
                    } else if let Ok(idx) = field.parse::<usize>() {
                        pos.get(idx).copied()
                    } else {
                        kw_arg(kw, field)
                    };
                    if let Some(arg) = matched {
                        out.extend(self.url_pieces(arg, depth));
                    } else {
                        let label = if field.is_empty() { "value" } else { field };
                        out.push(Piece::Unknown(label.to_owned()));
                    }
                    i += rel_end + 2;
                    continue;
                }
            } else if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
                lit.push('}');
                i += 2;
                continue;
            }
            if let Some(ch) = template[i..].chars().next() {
                lit.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        if !lit.is_empty() {
            out.push(Piece::Text(lit));
        }
        capped(out)
    }

    /// Parse Python `"%s/orders/%s" % (BASE, id)` and `"%(base)s/orders/%(id)s" % {...}`.
    fn percent_format_pieces(&self, template: &str, right: Node<'t>, depth: u8) -> Vec<Piece> {
        let right = unwrap_expr(right);
        let tuple_args: Vec<Node<'t>> = if right.kind() == "tuple" {
            named_children(right)
        } else {
            vec![right]
        };
        let dict_node = self.dict_of(right);
        let dict_lookup = |key: &str| -> Option<Node<'t>> {
            let dict = dict_node?;
            for pair in named_children(dict) {
                if pair.kind() != "pair" {
                    continue;
                }
                if pair
                    .child_by_field_name("key")
                    .and_then(|k| self.file.string_value(k))
                    .as_deref()
                    == Some(key)
                {
                    return pair.child_by_field_name("value");
                }
            }
            None
        };
        let mut out = Vec::new();
        let mut lit = String::new();
        let mut pos_idx = 0usize;
        let bytes = template.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && out.len() <= MAX_URL_PIECES {
            if bytes[i] == b'%' {
                if bytes.get(i + 1) == Some(&b'%') {
                    lit.push('%');
                    i += 2;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'(')
                    && let Some(close) = template[i + 2..].find(')')
                {
                    if !lit.is_empty() {
                        out.push(Piece::Text(std::mem::take(&mut lit)));
                    }
                    let key = &template[i + 2..i + 2 + close];
                    let mut j = i + 2 + close + 1;
                    while j < bytes.len()
                        && matches!(bytes[j], b'-' | b'+' | b' ' | b'#' | b'0'..=b'9' | b'.')
                    {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                        j += 1; // conversion specifier (`s`, `d`, `r`, ...)
                    }
                    match dict_lookup(key) {
                        Some(val) => out.extend(self.url_pieces(val, depth)),
                        None => out.push(Piece::Unknown(key.to_owned())),
                    }
                    i = j;
                    continue;
                }
                let mut j = i + 1;
                while j < bytes.len()
                    && matches!(bytes[j], b'-' | b'+' | b' ' | b'#' | b'0'..=b'9' | b'.')
                {
                    j += 1;
                }
                if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    if !lit.is_empty() {
                        out.push(Piece::Text(std::mem::take(&mut lit)));
                    }
                    match tuple_args.get(pos_idx) {
                        Some(&arg) => out.extend(self.url_pieces(arg, depth)),
                        None => out.push(Piece::Unknown("value".to_owned())),
                    }
                    pos_idx += 1;
                    i = j + 1;
                    continue;
                }
            }
            if let Some(ch) = template[i..].chars().next() {
                lit.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        if !lit.is_empty() {
            out.push(Piece::Text(lit));
        }
        capped(out)
    }

    fn http_method_of(&self, node: Node<'t>, depth: u8) -> Method {
        let node = unwrap_expr(node);
        if depth > MAX_URL_DEPTH || !self.step(1) {
            return Method::Unknown;
        }
        let parse = |text: &str| text.parse().map_or(Method::Unknown, Method::Known);
        match node.kind() {
            "string" => self
                .file
                .string_value(node)
                .map_or(Method::Unknown, |s| parse(&s)),
            "identifier" => {
                if let Some((function, index, name)) = self.http_parameter_of(node) {
                    Method::Param {
                        function,
                        index,
                        name,
                    }
                } else if let Some(value) = self.http_const_value(node) {
                    self.http_method_of(value, depth + 1)
                } else {
                    Method::Unknown
                }
            }
            "call" => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "attribute")
                .filter(|f| {
                    f.child_by_field_name("attribute")
                        .is_some_and(|a| matches!(self.text(a), "upper" | "lower" | "strip"))
                })
                .and_then(|f| f.child_by_field_name("object"))
                .map_or(Method::Unknown, |obj| self.http_method_of(obj, depth + 1)),
            _ => Method::Unknown,
        }
    }

    /// Extract fields from `json=`, `data=` (unwrapping `json.dumps(...)`),
    /// `content=`, and `params=` (dict literals, dict variables, `dict(...)`,
    /// or list of `(key, val)` pairs).
    fn extract_http_payload(&self, expr: Node<'t>, out: &mut Vec<FieldUse>) {
        let mut node = unwrap_expr(expr);
        // Unwrap `json.dumps(payload)` / `dumps(payload)` / `orjson.dumps(payload)`.
        if node.kind() == "call"
            && let Some(func) = node.child_by_field_name("function")
        {
            let is_dumps = match func.kind() {
                "identifier" => self.text(func) == "dumps",
                "attribute" => func
                    .child_by_field_name("attribute")
                    .is_some_and(|a| self.text(a) == "dumps"),
                _ => false,
            };
            if is_dumps {
                let (pos, kw) = split_call_args(self, node);
                if let Some(inner) = pos.first().copied().or_else(|| kw_arg(&kw, "obj")) {
                    node = unwrap_expr(inner);
                }
            }
        }
        if let Some(dict) = self.dict_of(node) {
            self.dict_fields(dict, &FieldPath::root(), out, 0);
            return;
        }
        // `dict(item="a", note="n")`
        if node.kind() == "call"
            && node
                .child_by_field_name("function")
                .is_some_and(|f| f.kind() == "identifier" && self.text(f) == "dict")
        {
            for arg in call_arguments(node) {
                if arg.kind() == "keyword_argument"
                    && let (Some(name), Some(value)) = (
                        arg.child_by_field_name("name"),
                        arg.child_by_field_name("value"),
                    )
                {
                    let path = FieldPath::root().child(prop(self.text(name)));
                    if !self.record(out, path.clone(), name) {
                        return;
                    }
                    self.value_fields(value, &path, out, 0);
                }
            }
            return;
        }
        // `params=[("status", "paid"), ("limit", 100)]`
        if matches!(node.kind(), "list" | "tuple") {
            let elems = named_children(node);
            if !self.step(elems.len()) {
                return;
            }
            for elem in elems {
                if matches!(elem.kind(), "tuple" | "list")
                    && let Some(key) = elem.named_child(0)
                    && let Some(key_name) = self.file.string_value(key)
                {
                    let path = FieldPath::root().child(prop(&key_name));
                    if !self.record(out, path, key) {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_python_url_pieces_and_collapses_double_slash() {
        let pieces = vec![
            Piece::Text("https://orders.internal.example.com/v2/".to_owned()),
            Piece::Text("/orders/".to_owned()),
            Piece::Param {
                function: 1,
                index: 0,
                name: "order_id".to_owned(),
            },
            Piece::Text("?status=paid".to_owned()),
        ];
        assert_eq!(
            render(&pieces),
            "https://orders.internal.example.com/v2/orders/{order_id}?status=paid"
        );
    }

    #[test]
    fn mapping_applies_nested_prefix_cleanly() {
        let path = |names: &[&str]| {
            names
                .iter()
                .fold(FieldPath::root(), |p, n| p.child(prop(n)))
        };
        assert_eq!(
            Mapping::body().apply(path(&["customer_email"])),
            Some(path(&["customer_email"]))
        );
        assert_eq!(Mapping::body().apply(FieldPath::root()), None);
        let nested = Mapping::body().then(&path(&["order"]));
        assert_eq!(
            nested.apply(path(&["customer_email"])),
            Some(path(&["order", "customer_email"]))
        );
        assert_eq!(nested.apply(FieldPath::root()), Some(path(&["order"])));
    }

    #[test]
    fn utf8_multibyte_percent_format_does_not_panic() {
        let spec = br#"{"openapi":"3.0.3","info":{"title":"Orders API","version":"1"},
            "servers":[{"url":"https://api.example.com"}],
            "paths":{"/orders/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
        let doc = gitgo_spec::Document::parse(spec).expect("spec parses");
        let index = crate::index::OperationIndex::from_document(&doc);
        // Exercises both multibyte UTF-8 bytes before `%s` and a multibyte
        // UTF-8 char immediately following `%(id)` where a naive `j += 1`
        // would slice inside a UTF-8 codepoint and panic.
        let src = concat!(
            "import requests\n",
            "requests.get('https://api.example.com/orders/%(id)é' % {'id': x})\n",
            "requests.get('https://api.example.com/orders/%s' % x)\n",
        );
        let found = crate::detect::detect_file(gitgo_core::Language::Python, "app.py", src, &index);
        assert!(
            !found.usages.is_empty(),
            "expected valid %s call to resolve cleanly without panicking on UTF-8 boundaries"
        );
    }
}
