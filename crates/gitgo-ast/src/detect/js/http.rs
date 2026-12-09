//! Plain HTTP requests to an API the scan has an `OpenAPI` description of
//! (not Stripe's or Shopify's): `fetch` and `axios` calls, and calls of
//! functions that wrap one and take the method, the path or part of it as
//! parameters (`call<Order>('GET', `/orders/${id}`)`).
//!
//! The URL is read as far as the code spells it: string and template
//! literals, `+`, constants (`const BASE = process.env.URL ?? 'https://…/v2'`
//! takes the literal fallback), and parameters, which a wrapper's callers
//! fill in. What cannot be read becomes `{name}`. The description's server
//! base path and the query string are dropped before matching
//! ([`crate::OperationIndex::resolve_http`]).
//!
//! Response reads follow the value the request returns: through variables,
//! through `.json()`, and out of the functions that return it into the
//! same-file code that calls them (`const order = await getOrder(id);
//! order.customer_email`).

use std::collections::HashMap;

use gitgo_core::{FieldPath, FieldSegment, FieldUse, HttpMethod, UsageKind};
use tree_sitter::Node;

use super::{FUNCTION_KINDS, Js, TRANSPARENT, arguments, is_dead, unwrap_expr};
use crate::detect::Found;
use crate::source::{Tree, children, is_field, named_children, preorder, prop};

/// How many functions a returned response is followed out of.
const MAX_RETURN_DEPTH: u8 = 4;
/// How deep constants are followed when reading a URL.
const MAX_URL_DEPTH: u8 = 6;
/// Wrappers of wrappers: `getOrder(id)` → `call('GET', path)` → `fetch`.
const WRAPPER_ROUNDS: usize = 3;
/// Most pieces one URL is read into. Real URLs have a handful; constants
/// that expand into each other (template literals of `${a}${a}...`) could
/// otherwise multiply into billions. Past it the rest of the URL is one unknown piece.
const MAX_URL_PIECES: usize = 256;

/// Part of a URL as the code builds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    Text(String),
    /// Parameter `index` of the function with node id `function`.
    Param {
        function: usize,
        index: usize,
        name: String,
    },
    /// A value GitGo could not read, by the name it has in the code.
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Known(HttpMethod),
    Param { function: usize, index: usize },
    Unknown,
}

/// Where a value's fields sit in the response body: `prefix` followed by
/// the path read from the value, less the leading `data` of an axios
/// response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Mapping {
    prefix: FieldPath,
    axios: bool,
}

impl Mapping {
    fn body() -> Self {
        Self {
            prefix: FieldPath::root(),
            axios: false,
        }
    }

    fn axios() -> Self {
        Self {
            prefix: FieldPath::root(),
            axios: true,
        }
    }

    /// The mapping of the part `part` of this value. Builds `prefix`
    /// joined to `part`: the caller charges it.
    fn then(&self, part: &FieldPath) -> Self {
        Self {
            prefix: self.prefix.join(part),
            axios: self.axios,
        }
    }

    /// Whether [`Self::apply`] builds a new path (at most `prefix` joined
    /// to the read, which the caller charges) rather than keep the read.
    fn copies(&self) -> bool {
        self.axios || !self.prefix.is_root()
    }

    /// Where `read`, read from the value, sits in the response body; `None`
    /// outside it.
    fn apply(&self, read: FieldPath) -> Option<FieldPath> {
        if !self.copies() {
            return (!read.is_root()).then_some(read);
        }
        let mut segments = self.prefix.segments().iter().chain(read.segments());
        if self.axios {
            match segments.next()? {
                FieldSegment::Property(name) if name == "data" => {}
                _ => return None,
            }
        }
        let path: FieldPath = segments.cloned().collect();
        (!path.is_root()).then_some(path)
    }
}

/// A request as the code writes it.
struct Raw<'x> {
    url: Node<'x>,
    /// An axios instance's `baseURL`.
    base: Vec<Piece>,
    method: Option<Node<'x>>,
    default_method: HttpMethod,
    body: Option<Node<'x>>,
    axios: bool,
}

/// A request with its URL and method read.
struct Request<'x> {
    url: Vec<Piece>,
    method: Method,
    body: Option<Node<'x>>,
}

/// A named function that makes a request built from its parameters.
pub(super) struct Wrapper<'t> {
    function: Node<'t>,
    url: Vec<Piece>,
    method: Method,
    /// The parameter that carries the request body.
    body_arg: Option<usize>,
    /// How the value it returns maps onto the response body, when it
    /// returns the body (or part of it).
    returns: Option<Mapping>,
    /// The request resolves to an operation whatever the arguments are
    /// (`fetch(`${BASE}/orders/${id}`)`): it is reported where it is made,
    /// and reads are followed out to its callers.
    direct: bool,
}

#[derive(Default)]
pub(super) struct Wrappers<'t> {
    list: Vec<Wrapper<'t>>,
    /// Functions called by name: `call(...)`.
    by_name: HashMap<String, usize>,
    /// Methods and object members: `api.call(...)`.
    by_member: HashMap<String, usize>,
    /// The call node (by id) each wrapper makes its request with.
    by_request: HashMap<usize, usize>,
    ident_calls: HashMap<String, Vec<Node<'t>>>,
    member_calls: HashMap<String, Vec<Node<'t>>>,
}

/// `{name}` for what the code computes; `//` where a base URL ending in
/// `/` meets a path is one `/`.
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

/// The function a call calls. tree-sitter reads `await call<T>(x)` as a
/// call of `await call`: the `await` applies to the call.
fn callee(call: Node<'_>) -> Option<Node<'_>> {
    let function = call.child_by_field_name("function")?;
    if function.kind() == "await_expression" {
        function.named_child(0)
    } else {
        Some(function)
    }
}

fn enclosing_function<'t>(tree: &Tree<'t>, node: Node<'_>) -> Option<Node<'t>> {
    let mut current = tree.parent(node);
    while let Some(n) = current {
        if FUNCTION_KINDS.contains(&n.kind()) {
            return Some(n);
        }
        current = tree.parent(n);
    }
    None
}

/// `pieces`, cut to [`MAX_URL_PIECES`] with the rest unknown.
fn capped(mut pieces: Vec<Piece>) -> Vec<Piece> {
    if pieces.len() > MAX_URL_PIECES {
        pieces.truncate(MAX_URL_PIECES);
        pieces.push(Piece::Unknown("value".to_owned()));
    }
    pieces
}

fn climb<'t>(tree: &Tree<'t>, mut node: Node<'t>) -> Node<'t> {
    while let Some(parent) = tree.parent(node) {
        if TRANSPARENT.contains(&parent.kind()) {
            node = parent;
        } else {
            break;
        }
    }
    node
}

impl<'t> Js<'_, 't, '_> {
    /// Record every call by name, then the functions that wrap a request.
    pub(super) fn find_wrappers(&mut self, nodes: &[Node<'t>]) {
        for &node in nodes {
            if node.kind() != "call_expression" {
                continue;
            }
            let Some(function) = callee(node) else {
                continue;
            };
            match function.kind() {
                "identifier" => {
                    let name = self.text(function).to_owned();
                    self.http.ident_calls.entry(name).or_default().push(node);
                }
                "member_expression" => {
                    if let Some(property) = function.child_by_field_name("property") {
                        let name = self.text(property).to_owned();
                        self.http.member_calls.entry(name).or_default().push(node);
                    }
                }
                _ => {}
            }
        }
        for &node in nodes {
            if node.kind() != "call_expression" || is_dead(&self.tree, node, self.file.src) {
                continue;
            }
            if let Some(raw) = self.raw_request(node) {
                let request = self.read_request(&raw);
                let values = self.raw_values(node, &raw);
                self.add_wrapper(node, &request, &values);
            }
        }
        for _ in 1..WRAPPER_ROUNDS {
            let before = self.http.list.len();
            for &node in nodes {
                if node.kind() != "call_expression"
                    || self.http.by_request.contains_key(&node.id())
                    || is_dead(&self.tree, node, self.file.src)
                {
                    continue;
                }
                let Some(w) = self.wrapper_called(node) else {
                    continue;
                };
                if self.http.list[w].direct {
                    continue;
                }
                let request = self.substitute(w, node);
                let values = self.returned_values(w, node);
                self.add_wrapper(node, &request, &values);
            }
            if self.http.list.len() == before {
                break;
            }
        }
    }

    /// Make the function `call` sits in a wrapper when the request's URL
    /// uses one of its parameters.
    fn add_wrapper(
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
        let Some((name, member)) = self.function_name(function) else {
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
            let part = self.returned_part(*value, function)?;
            self.out
                .budget
                .joined(&mapping.prefix, &part)
                .then(|| mapping.then(&part))
        });
        let body_arg = request.body.and_then(|b| self.parameter_in(b, function));
        let direct = match request.method {
            Method::Known(method) => self
                .index
                .resolve_http(method, &render(&request.url))
                .is_some(),
            _ => false,
        };
        let i = self.http.list.len();
        self.http.list.push(Wrapper {
            function,
            url: request.url.clone(),
            method: request.method,
            body_arg,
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

    /// Report `call` when it is a request to an operation of the described
    /// API, or a call of a wrapper whose arguments make it one.
    pub(super) fn http_call(&mut self, call: Node<'t>) {
        let (request, values) = if let Some(raw) = self.raw_request(call) {
            if let Some(&w) = self.http.by_request.get(&call.id())
                && !self.http.list[w].direct
            {
                return;
            }
            (self.read_request(&raw), self.raw_values(call, &raw))
        } else if let Some(w) = self.wrapper_called(call) {
            if self.http.list[w].direct {
                return;
            }
            if let Some(&own) = self.http.by_request.get(&call.id())
                && !self.http.list[own].direct
            {
                return;
            }
            let values = self.returned_values(w, call);
            (self.substitute(w, call), values)
        } else {
            return;
        };
        let Method::Known(method) = request.method else {
            return;
        };
        let url = render(&request.url);
        let Some(operation) = self.index.resolve_http(method, &url) else {
            return;
        };
        let mut found = Found::new(
            "http",
            UsageKind::Call,
            self.file.span(call),
            format!("{method} {url}"),
        );
        found.operation = Some(operation);
        found.method = Some(method);
        // Each path placed in the body is charged before it is built; once
        // the budget is spent the call keeps the fields it has.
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
        if let Some(body) = request.body {
            self.request_body(body, &mut found.arguments);
        }
        self.out.push(found);
    }

    /// `fetch(url, { method, body })`, `axios.get(url)`, `axios.post(url,
    /// data)`, `axios({ method, url, data })`, and the same on an instance
    /// from `axios.create({ baseURL })`.
    fn raw_request(&self, call: Node<'t>) -> Option<Raw<'t>> {
        let function = callee(call)?;
        let args = arguments(call);
        let fetch = || {
            let options = args.get(1).and_then(|o| self.object_of(*o));
            Some(Raw {
                url: *args.first()?,
                base: Vec::new(),
                method: options.and_then(|o| self.option(o, "method")),
                default_method: HttpMethod::Get,
                body: options.and_then(|o| self.option(o, "body")),
                axios: false,
            })
        };
        match function.kind() {
            "identifier" => match self.text(function) {
                "fetch" => fetch(),
                "axios" => self.axios_config(&args, Vec::new()),
                _ => None,
            },
            "member_expression" => {
                let object = unwrap_expr(function.child_by_field_name("object")?);
                let property = self.text(function.child_by_field_name("property")?);
                if property == "fetch"
                    && object.kind() == "identifier"
                    && matches!(self.text(object), "window" | "globalThis" | "self")
                {
                    return fetch();
                }
                let base = self.axios_base(object)?;
                let with_body = matches!(property, "post" | "put" | "patch");
                match property {
                    "get" | "delete" | "head" | "options" | "post" | "put" | "patch" => Some(Raw {
                        url: *args.first()?,
                        base,
                        method: None,
                        default_method: property.parse().ok()?,
                        body: if with_body {
                            args.get(1).copied()
                        } else {
                            None
                        },
                        axios: true,
                    }),
                    "request" => self.axios_config(&args, base),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// `axios({ url, method, data })` or `axios(url, { method, data })`.
    fn axios_config(&self, args: &[Node<'t>], mut base: Vec<Piece>) -> Option<Raw<'t>> {
        let first = *args.first()?;
        let (url, config) = match self.object_of(first) {
            Some(config) => (self.option(config, "url")?, Some(config)),
            None => (first, args.get(1).and_then(|c| self.object_of(*c))),
        };
        if let Some(base_url) = config.and_then(|c| self.option(c, "baseURL")) {
            base = self.url_pieces(base_url, 0);
        }
        Some(Raw {
            url,
            base,
            method: config.and_then(|c| self.option(c, "method")),
            default_method: HttpMethod::Get,
            body: config.and_then(|c| self.option(c, "data")),
            axios: true,
        })
    }

    /// `axios` itself, or a constant holding `axios.create({ baseURL })`:
    /// the base URL its requests start with.
    fn axios_base(&self, object: Node<'t>) -> Option<Vec<Piece>> {
        if object.kind() != "identifier" {
            return None;
        }
        if self.text(object) == "axios" {
            return Some(Vec::new());
        }
        let value = unwrap_expr(self.const_value(object)?);
        let function = value.child_by_field_name("function")?;
        let is_create = value.kind() == "call_expression"
            && function.kind() == "member_expression"
            && function
                .child_by_field_name("object")
                .is_some_and(|o| self.text(o) == "axios")
            && function
                .child_by_field_name("property")
                .is_some_and(|p| self.text(p) == "create");
        if !is_create {
            return None;
        }
        let base = arguments(value)
            .first()
            .and_then(|c| self.object_of(*c))
            .and_then(|c| self.option(c, "baseURL"))
            .map(|b| self.url_pieces(b, 0))
            .unwrap_or_default();
        Some(base)
    }

    /// The value of `key` in an object literal: `key: value` or `{ key }`.
    fn option(&self, object: Node<'t>, key: &str) -> Option<Node<'t>> {
        self.pair_value(object, key).or_else(|| {
            named_children(object)
                .into_iter()
                .find(|c| c.kind() == "shorthand_property_identifier" && self.text(*c) == key)
        })
    }

    fn read_request(&self, raw: &Raw<'t>) -> Request<'t> {
        let mut url = raw.base.clone();
        url.extend(self.url_pieces(raw.url, 0));
        let method = raw
            .method
            .map_or(Method::Known(raw.default_method), |m| self.method_of(m, 0));
        Request {
            url,
            method,
            body: raw.body,
        }
    }

    /// The values the response body can be read from: each `res.json()`
    /// of a fetch response, or the axios response itself.
    fn raw_values(&self, call: Node<'t>, raw: &Raw<'t>) -> Vec<(Node<'t>, Mapping)> {
        if raw.axios {
            return vec![(call, Mapping::axios())];
        }
        self.json_values(call)
            .into_iter()
            .map(|value| (value, Mapping::body()))
            .collect()
    }

    /// A wrapper's request with the arguments of `call` in place of its
    /// parameters.
    fn substitute(&self, w: usize, call: Node<'t>) -> Request<'t> {
        let wrapper = &self.http.list[w];
        let own = wrapper.function.id();
        let args = arguments(call);
        let mut url = Vec::new();
        if !self.step(wrapper.url.len()) {
            return Request {
                url: vec![Piece::Unknown("value".to_owned())],
                method: Method::Unknown,
                body: None,
            };
        }
        for piece in &wrapper.url {
            match piece {
                Piece::Param {
                    function,
                    index,
                    name,
                } if *function == own => match args.get(*index) {
                    Some(arg) => url.extend(self.url_pieces(*arg, 0)),
                    None => url.push(Piece::Unknown(name.clone())),
                },
                other => url.push(other.clone()),
            }
        }
        let url = capped(url);
        let method = match wrapper.method {
            Method::Param { function, index } if function == own => args
                .get(index)
                .map_or(Method::Unknown, |arg| self.method_of(*arg, 0)),
            method => method,
        };
        Request {
            url,
            method,
            body: wrapper.body_arg.and_then(|i| args.get(i).copied()),
        }
    }

    /// The wrapper `call` calls.
    fn wrapper_called(&self, call: Node<'t>) -> Option<usize> {
        let function = callee(call)?;
        match function.kind() {
            "identifier" => self.http.by_name.get(self.text(function)).copied(),
            "member_expression" => {
                let property = function.child_by_field_name("property")?;
                self.http.by_member.get(self.text(property)).copied()
            }
            _ => None,
        }
    }

    /// A function's name, and whether it is called as a member
    /// (`api.getOrder(...)`) rather than by name.
    fn function_name(&self, function: Node<'t>) -> Option<(String, bool)> {
        match function.kind() {
            "function_declaration" | "generator_function_declaration" => Some((
                self.text(function.child_by_field_name("name")?).to_owned(),
                false,
            )),
            "method_definition" => Some((
                self.text(function.child_by_field_name("name")?).to_owned(),
                true,
            )),
            _ => {
                let holder = climb(&self.tree, function);
                let parent = self.parent(holder)?;
                match parent.kind() {
                    "variable_declarator" if is_field(parent, "value", holder) => {
                        let name = parent
                            .child_by_field_name("name")
                            .filter(|n| n.kind() == "identifier")?;
                        Some((self.text(name).to_owned(), false))
                    }
                    "pair" if is_field(parent, "value", holder) => {
                        Some((self.key_name(parent.child_by_field_name("key")?)?, true))
                    }
                    _ => None,
                }
            }
        }
    }

    /// The value a call of wrapper `w` returns, with its mapping copied for
    /// `call`: charged, and nothing once the budget is spent.
    fn returned_values(&self, w: usize, call: Node<'t>) -> Vec<(Node<'t>, Mapping)> {
        self.http.list[w]
            .returns
            .as_ref()
            .filter(|m| self.out.budget.path(&m.prefix))
            .map(|m| vec![(call, m.clone())])
            .unwrap_or_default()
    }

    /// Calls of `function` in this file.
    fn callers(&self, function: Node<'t>) -> Vec<Node<'t>> {
        let Some((name, member)) = self.function_name(function) else {
            return Vec::new();
        };
        let calls = if member {
            &self.http.member_calls
        } else {
            &self.http.ident_calls
        };
        calls.get(&name).cloned().unwrap_or_default()
    }

    /// Fields read from the response body at `value`, here and, when the
    /// function it is in returns it, wherever that function's result is
    /// read in this file. Each path joined to what the function returns is
    /// charged before it is built; once the budget is spent the reads found
    /// so far are kept.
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
        let Some(part) = self.returned_part(value, function) else {
            return out;
        };
        for caller in self.callers(function) {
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

    /// The part of the value at `value` that `function` returns: `return
    /// value`, `return value.data`, `=> value`, or `const x = value; ...
    /// return x.data`. The paths it builds are charged; `None` once the
    /// budget is spent.
    fn returned_part(&self, value: Node<'t>, function: Node<'t>) -> Option<FieldPath> {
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
        if parent.kind() != "variable_declarator" || !is_field(parent, "value", holder) {
            return None;
        }
        let name = parent
            .child_by_field_name("name")
            .filter(|n| n.kind() == "identifier")?;
        let name = self.text(name);
        // The function is searched once per response stored in it: charged.
        // Functions nested in it return from themselves and are skipped.
        if !self.step(function.descendant_count()) {
            return None;
        }
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            if node != function && FUNCTION_KINDS.contains(&node.kind()) {
                continue;
            }
            if node.kind() == "return_statement" {
                if let Some(rest) = node
                    .named_child(0)
                    .and_then(|value| self.member_path(value, name))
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

    /// `x.a.b` → `a.b` when `x` is `name`.
    fn member_path(&self, expr: Node<'t>, name: &str) -> Option<FieldPath> {
        let mut props: Vec<&str> = Vec::new();
        let mut expr = expr;
        loop {
            match expr.kind() {
                "identifier" => {
                    if self.text(expr) != name {
                        return None;
                    }
                    // Built once: a `child` per name would copy the path
                    // so far each time.
                    return Some(props.iter().rev().map(|p| prop(p)).collect());
                }
                "member_expression" => {
                    props.push(self.text(expr.child_by_field_name("property")?));
                    expr = expr.child_by_field_name("object")?;
                }
                kind if TRANSPARENT.contains(&kind) => expr = expr.named_child(0)?,
                _ => return None,
            }
        }
    }

    /// The function and position of the parameter `node` names. Charged
    /// per enclosing node and per parameter looked at; `None` when the
    /// budget ran out.
    fn parameter_of(&self, node: Node<'t>) -> Option<(usize, usize)> {
        let name = self.text(node);
        let mut current = self.parent(node);
        while let Some(n) = current {
            if !self.step(1) {
                return None;
            }
            if FUNCTION_KINDS.contains(&n.kind()) {
                let names = self.parameter_names(n);
                if !self.step(names.len()) {
                    return None;
                }
                if let Some(index) = names.iter().position(|p| *p == Some(name)) {
                    return Some((n.id(), index));
                }
            }
            current = self.parent(n);
        }
        None
    }

    /// A parameter of `function` used in `expr` (the request body). Each
    /// name in it is looked up through [`Self::parameter_of`], which is
    /// charged.
    fn parameter_in(&self, expr: Node<'t>, function: Node<'t>) -> Option<usize> {
        if !self.step(expr.descendant_count()) {
            return None;
        }
        preorder(expr).into_iter().find_map(|node| {
            if !matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
                return None;
            }
            let (f, index) = self.parameter_of(node)?;
            (f == function.id()).then_some(index)
        })
    }

    /// The URL `node` builds.
    fn url_pieces(&self, node: Node<'t>, depth: u8) -> Vec<Piece> {
        let node = unwrap_expr(node);
        let unknown = || vec![Piece::Unknown("value".to_owned())];
        if depth > MAX_URL_DEPTH || !self.step(1) {
            return unknown();
        }
        match node.kind() {
            "string" => vec![Piece::Text(
                self.file.string_value(node).unwrap_or_default(),
            )],
            "template_string" => {
                let mut out = Vec::new();
                for part in named_children(node) {
                    if out.len() > MAX_URL_PIECES {
                        break;
                    }
                    match part.kind() {
                        "string_fragment" | "escape_sequence" => {
                            out.push(Piece::Text(self.text(part).to_owned()));
                        }
                        "template_substitution" => {
                            if let Some(expr) = part.named_child(0) {
                                out.extend(self.url_pieces(expr, depth + 1));
                            }
                        }
                        _ => {}
                    }
                }
                capped(out)
            }
            "binary_expression" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return unknown();
                };
                match node.child_by_field_name("operator").map(|o| self.text(o)) {
                    Some("+") => {
                        let mut out = self.url_pieces(left, depth + 1);
                        if out.len() <= MAX_URL_PIECES {
                            out.extend(self.url_pieces(right, depth + 1));
                        }
                        capped(out)
                    }
                    // `process.env.API_URL ?? 'https://…'`: the fallback is
                    // the only part the code spells out.
                    Some("??" | "||") => {
                        let left = self.url_pieces(left, depth + 1);
                        if left.iter().any(|p| matches!(p, Piece::Text(_))) {
                            left
                        } else {
                            self.url_pieces(right, depth + 1)
                        }
                    }
                    _ => unknown(),
                }
            }
            "identifier" | "shorthand_property_identifier" => {
                let name = self.text(node);
                if let Some((function, index)) = self.parameter_of(node) {
                    vec![Piece::Param {
                        function,
                        index,
                        name: name.to_owned(),
                    }]
                } else if let Some(value) = self.const_value(node) {
                    self.url_pieces(value, depth + 1)
                } else {
                    vec![Piece::Unknown(name.to_owned())]
                }
            }
            "member_expression" => {
                let name = node
                    .child_by_field_name("property")
                    .map_or("value", |p| self.text(p));
                vec![Piece::Unknown(name.to_owned())]
            }
            "call_expression" => {
                let function = node.child_by_field_name("function");
                let passes_through = function.is_some_and(|f| {
                    matches!(self.text(f), "encodeURIComponent" | "encodeURI" | "String")
                });
                match arguments(node).first() {
                    Some(arg) if passes_through => self.url_pieces(*arg, depth + 1),
                    _ => unknown(),
                }
            }
            _ => unknown(),
        }
    }

    fn method_of(&self, node: Node<'t>, depth: u8) -> Method {
        let node = unwrap_expr(node);
        if depth > MAX_URL_DEPTH {
            return Method::Unknown;
        }
        let parse = |text: &str| text.parse().map_or(Method::Unknown, Method::Known);
        match node.kind() {
            "string" => self
                .file
                .string_value(node)
                .map_or(Method::Unknown, |s| parse(&s)),
            "template_string"
                if named_children(node)
                    .iter()
                    .all(|c| c.kind() == "string_fragment") =>
            {
                parse(self.text(node).trim_matches('`'))
            }
            "identifier" | "shorthand_property_identifier" => {
                if let Some((function, index)) = self.parameter_of(node) {
                    Method::Param { function, index }
                } else if let Some(value) = self.const_value(node) {
                    self.method_of(value, depth + 1)
                } else {
                    Method::Unknown
                }
            }
            // `method.toUpperCase()`
            "call_expression" => node
                .child_by_field_name("function")
                .filter(|f| f.kind() == "member_expression")
                .filter(|f| {
                    f.child_by_field_name("property")
                        .is_some_and(|p| matches!(self.text(p), "toUpperCase" | "toLowerCase"))
                })
                .and_then(|f| f.child_by_field_name("object"))
                .map_or(Method::Unknown, |object| self.method_of(object, depth + 1)),
            _ => Method::Unknown,
        }
    }

    /// Fields of a request body: an object literal, possibly inside
    /// `JSON.stringify(...)`.
    fn request_body(&self, body: Node<'t>, out: &mut Vec<FieldUse>) {
        let mut node = unwrap_expr(body);
        let stringify = node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .is_some_and(|f| self.text(f) == "JSON.stringify");
        if stringify {
            let Some(arg) = arguments(node).first().copied() else {
                return;
            };
            node = arg;
        }
        if let Some(object) = self.object_of(node) {
            self.object_fields(object, &FieldPath::root(), out, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_what_the_code_computes_as_parameters() {
        let pieces = vec![
            Piece::Text("https://orders.example.com/v2/".to_owned()),
            Piece::Text("/orders/".to_owned()),
            Piece::Param {
                function: 1,
                index: 0,
                name: "orderId".to_owned(),
            },
            Piece::Text("?expand=".to_owned()),
            Piece::Unknown("value".to_owned()),
        ];
        assert_eq!(
            render(&pieces),
            "https://orders.example.com/v2/orders/{orderId}?expand={value}"
        );
    }

    #[test]
    fn axios_reads_start_at_data() {
        let path = |names: &[&str]| {
            names
                .iter()
                .fold(FieldPath::root(), |p, n| p.child(prop(n)))
        };
        let axios = Mapping::axios();
        assert_eq!(axios.apply(path(&["data", "id"])), Some(path(&["id"])));
        assert_eq!(axios.apply(path(&["status"])), None);
        assert_eq!(axios.apply(path(&["data"])), None);
        assert_eq!(axios.apply(FieldPath::root()), None);
        let returned = axios.then(&path(&["data"]));
        assert_eq!(returned.apply(path(&["id"])), Some(path(&["id"])));
        assert_eq!(Mapping::body().apply(path(&["id"])), Some(path(&["id"])));
        assert_eq!(Mapping::body().apply(FieldPath::root()), None);
        let nested = Mapping::body().then(&path(&["order"]));
        assert_eq!(nested.apply(path(&["id"])), Some(path(&["order", "id"])));
        assert_eq!(nested.apply(FieldPath::root()), Some(path(&["order"])));
    }
}
