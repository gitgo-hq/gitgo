//! SDK call → `OpenAPI` operation resolution.

use std::collections::{BTreeSet, HashMap, HashSet};

use gitgo_core::{HttpMethod, OperationRef};
use gitgo_spec::Document;
use serde_json::Value;

use crate::source::{pluralize, singularize, to_snake};

/// `/v1/charges/{charge}` → `/v1/charges/{}`: the form two templates share
/// when they differ only in path-parameter names.
pub fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_param = false;
    for c in path.chars() {
        match c {
            '{' => {
                in_param = true;
                out.push('{');
            }
            '}' => {
                in_param = false;
                out.push('}');
            }
            _ if in_param => {}
            _ => out.push(c),
        }
    }
    out
}

/// The key a template is indexed under: [`normalize_path`] without a
/// trailing `/`, so `/api/orders/` (Django REST Framework style) and the
/// `/api/orders` code sends to it meet.
fn template_key(path: &str) -> String {
    let key = normalize_path(path);
    match key.strip_suffix('/') {
        Some(trimmed) if !trimmed.is_empty() => trimmed.to_owned(),
        _ => key,
    }
}

/// Longest server URL read once its variables take their defaults.
const MAX_SERVER_URL: usize = 2048;

/// `url` with each `{name}` that `variables` gives a default for replaced
/// by it, in one pass over `url`: a default is never read again, so one
/// variable cannot expand another. `None` past [`MAX_SERVER_URL`].
fn server_url(url: &str, variables: Option<&serde_json::Map<String, Value>>) -> Option<String> {
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        out.push_str(&rest[..open]);
        let name = &rest[open + 1..open + close];
        let default = variables
            .and_then(|v| v.get(name))
            .and_then(|v| v.get("default"))
            .and_then(Value::as_str);
        out.push_str(default.unwrap_or(&rest[open..=open + close]));
        rest = &rest[open + close + 1..];
        if out.len() > MAX_SERVER_URL {
            return None;
        }
    }
    out.push_str(rest);
    (out.len() <= MAX_SERVER_URL).then_some(out)
}

/// True when both refer to the same operation, ignoring path-parameter names.
pub fn same_operation(a: &OperationRef, b: &OperationRef) -> bool {
    a.method == b.method && normalize_path(&a.path) == normalize_path(&b.path)
}

/// Maps Stripe SDK calls to operations.
///
/// Built from one or more API descriptions: every path template they define,
/// the `x-stripeOperations` lists Stripe attaches to resource schemas, and
/// the event names under the root `webhooks` key. An index built from a spec
/// only resolves calls to operations that spec defines.
/// [`OperationIndex::default`] holds nothing and resolves by naming
/// convention alone, unchecked.
#[derive(Debug, Clone, Default)]
pub struct OperationIndex {
    /// `(method, normalized path)` → the spec's own template.
    templates: HashMap<(HttpMethod, String), String>,
    /// `(resource key, snake-case method)` → operation, from `x-stripeOperations`.
    sdk: HashMap<(String, String), OperationRef>,
    /// Webhook event names (`OpenAPI` 3.1 root `webhooks` keys).
    events: BTreeSet<String>,
    /// Schema names defined under `/components/schemas`.
    schemas: HashSet<String>,
    /// A description of an API GitGo has no SDK support for was indexed:
    /// calls to it are plain HTTP requests (`fetch`, `axios`, wrappers).
    http: bool,
    /// The `servers` of those descriptions.
    servers: Vec<Server>,
}

/// One entry of a description's `servers`: the host (lower case, with any
/// port) when the URL names one, and the base path (`/v2`, or empty).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    host: Option<String>,
    base: String,
}

impl Server {
    /// `https://orders.example.com/v2/` → host `orders.example.com`, base
    /// `/v2`. Server variables take their defaults.
    fn parse(entry: &Value) -> Option<Self> {
        let variables = match entry.get("variables") {
            Some(Value::Object(variables)) => Some(variables),
            _ => None,
        };
        let url = server_url(entry.get("url")?.as_str()?, variables)?;
        let (host, path) = match url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .or_else(|| url.strip_prefix("//"))
        {
            Some(rest) => {
                let end = rest.find('/').unwrap_or(rest.len());
                (
                    Some(rest[..end].to_ascii_lowercase()),
                    rest[end..].to_owned(),
                )
            }
            None => (None, url),
        };
        Some(Self {
            host,
            base: path.trim_end_matches('/').to_owned(),
        })
    }

    /// `path` without this server's base path, when it starts with it.
    fn strip<'p>(&self, path: &'p str) -> Option<&'p str> {
        if self.base.is_empty() {
            return Some(path);
        }
        let rest = path.strip_prefix(self.base.as_str())?;
        if rest.is_empty() {
            Some("/")
        } else {
            rest.starts_with('/').then_some(rest)
        }
    }
}

/// Hosts of APIs GitGo matches through their SDKs, never as plain HTTP.
fn is_sdk_host(host: &str) -> bool {
    host == "stripe.com" || host.ends_with(".stripe.com") || host.contains("shopify")
}

impl OperationIndex {
    /// An index that resolves by convention only.
    pub fn new() -> Self {
        Self::default()
    }

    /// Index a parsed API description.
    pub fn from_document(doc: &Document) -> Self {
        let mut index = Self::default();
        if let Some(Value::Object(paths)) = doc.root().get("paths") {
            for (path, item) in paths {
                let Value::Object(item) = item else { continue };
                for method in HttpMethod::ALL {
                    if item.contains_key(method.openapi_key()) {
                        index
                            .templates
                            .entry((method, template_key(path)))
                            .or_insert_with(|| path.clone());
                    }
                }
            }
        }
        if let Some(Value::Object(schemas)) = doc.root().pointer("/components/schemas") {
            for (name, schema) in schemas {
                index.schemas.insert(name.clone());
                index.add_stripe_operations(schema);
            }
        }
        if let Some(Value::Object(hooks)) = doc.root().get("webhooks") {
            index.events.extend(hooks.keys().cloned());
        }
        let servers: Vec<Server> = match doc.root().get("servers") {
            Some(Value::Array(entries)) => entries.iter().filter_map(Server::parse).collect(),
            _ => Vec::new(),
        };
        let sdk_api = doc
            .title()
            .is_some_and(|t| t.starts_with("Stripe") || t.starts_with("Shopify"))
            || servers
                .iter()
                .any(|s| s.host.as_deref().is_some_and(is_sdk_host))
            || !index.sdk.is_empty();
        if !sdk_api {
            index.http = true;
            index.servers = servers;
        }
        index
    }

    fn add_stripe_operations(&mut self, schema: &Value) {
        let Some(Value::Array(operations)) = schema.get("x-stripeOperations") else {
            return;
        };
        let Some(resource) = resource_key(schema) else {
            return;
        };
        for op in operations {
            let (Some(name), Some(method), Some(path)) = (
                op.get("method_name").and_then(Value::as_str),
                op.get("operation").and_then(Value::as_str),
                op.get("path").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Ok(method) = method.parse::<HttpMethod>() else {
                continue;
            };
            self.sdk
                .entry((resource.clone(), normalize_method(name)))
                .or_insert_with(|| OperationRef {
                    method,
                    path: path.to_owned(),
                });
        }
    }

    /// Add everything `other` knows that `self` does not.
    pub fn merge(&mut self, other: Self) {
        for (k, v) in other.templates {
            self.templates.entry(k).or_insert(v);
        }
        for (k, v) in other.sdk {
            self.sdk.entry(k).or_insert(v);
        }
        self.events.extend(other.events);
        self.schemas.extend(other.schemas);
        self.http |= other.http;
        for server in other.servers {
            if !self.servers.contains(&server) {
                self.servers.push(server);
            }
        }
    }

    /// True when an indexed description is of an API called over plain
    /// HTTP (not Stripe's or Shopify's): `fetch` and `axios` calls are
    /// matched against its paths.
    pub fn matches_http(&self) -> bool {
        self.http && !self.templates.is_empty()
    }

    /// The operation a plain HTTP request to `url` reaches. `url` is what
    /// the code builds, with `{...}` where it inserts a value it computes:
    /// `https://orders.example.com/v2/orders/{orderId}?status=paid`,
    /// `{BASE}/orders/{id}` (a base URL GitGo could not read), or
    /// `/orders`. The query is ignored; a host must be one of the
    /// description's `servers`, whose base path (`/v2`) is removed before
    /// the path is matched against the description's templates.
    pub fn resolve_http(&self, method: HttpMethod, url: &str) -> Option<OperationRef> {
        if !self.matches_http() {
            return None;
        }
        let url = url.split(['?', '#']).next().unwrap_or(url);
        let mut candidates: Vec<&str> = Vec::new();
        if let Some(rest) = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
        {
            let end = rest.find('/').unwrap_or(rest.len());
            let (host, path) = (rest[..end].to_ascii_lowercase(), &rest[end..]);
            let path = if path.is_empty() { "/" } else { path };
            let named: Vec<&Server> = self
                .servers
                .iter()
                .filter(|s| s.host.as_deref() == Some(host.as_str()))
                .collect();
            if named.is_empty() {
                // A host the description does not name is another API
                // (`https://api.github.com/user` is not `/user` of a
                // description served from `/api`). Only a host the code
                // computes may be this one.
                if !host.starts_with('{') {
                    return None;
                }
                self.strip_all(path, &mut candidates);
                candidates.push(path);
            } else {
                candidates.extend(named.iter().filter_map(|s| s.strip(path)));
            }
        } else if url.starts_with('{') {
            // A base URL held in a value GitGo could not read
            // (`${process.env.API_URL}/orders`): it may or may not end in
            // the base path.
            let rest = &url[url.find('}')? + 1..];
            if !rest.starts_with('/') {
                return None;
            }
            candidates.push(rest);
            self.strip_all(rest, &mut candidates);
        } else if url.starts_with('/') {
            self.strip_all(url, &mut candidates);
            candidates.push(url);
        } else {
            return None;
        }
        candidates
            .into_iter()
            .find_map(|path| self.match_template(method, path))
    }

    /// `path`, less each server's base path it starts with.
    fn strip_all<'p>(&self, path: &'p str, out: &mut Vec<&'p str>) {
        for server in &self.servers {
            if let Some(rest) = server.strip(path) {
                out.push(rest);
            }
        }
    }

    /// The template `path` fits: the same path ignoring parameter names,
    /// else one whose `{param}` segments take the literal segments the
    /// code sends (`/orders/123` → `/orders/{orderId}`).
    fn match_template(&self, method: HttpMethod, path: &str) -> Option<OperationRef> {
        let path = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        if let Some(template) = self.template(method, path) {
            return Some(OperationRef {
                method,
                path: template.to_owned(),
            });
        }
        let segments: Vec<&str> = path.split('/').collect();
        let mut fits: Vec<&String> = self
            .templates
            .iter()
            .filter(|((m, _), _)| *m == method)
            .map(|(_, template)| template)
            .filter(|template| {
                let template = match template.strip_suffix('/') {
                    Some(trimmed) if !trimmed.is_empty() => trimmed,
                    _ => template.as_str(),
                };
                let wanted: Vec<&str> = template.split('/').collect();
                wanted.len() == segments.len()
                    && wanted.iter().zip(&segments).all(|(w, s)| {
                        w == s
                            || (w.starts_with('{')
                                && w.ends_with('}')
                                && !s.is_empty()
                                && !s.contains('{'))
                    })
            })
            .collect();
        fits.sort();
        let template = fits.first()?;
        Some(OperationRef {
            method,
            path: (*template).clone(),
        })
    }

    /// True when no spec was indexed: calls resolve by convention, unchecked.
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
            && self.sdk.is_empty()
            && self.events.is_empty()
            && self.schemas.is_empty()
    }

    /// Candidate `/components/schemas` names for a Stripe SDK object type name
    /// (such as `"Stripe.Discount"`, `"Stripe.InvoiceLineItem"`, `"Discount"`,
    /// or `"Stripe.Checkout.Session"`).
    pub fn stripe_schema_candidates(type_name: &str) -> Vec<String> {
        let rest = type_name
            .strip_prefix("Stripe.")
            .or_else(|| type_name.strip_prefix("stripe."))
            .unwrap_or(type_name);
        if rest.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if rest == "InvoiceLineItem" {
            out.push("line_item".to_owned());
            out.push("invoice_line_item".to_owned());
            return out;
        }
        let segments: Vec<String> = rest.split('.').map(to_snake).collect();
        if segments.iter().any(String::is_empty) {
            return Vec::new();
        }
        let dotted = segments.join(".");
        out.push(dotted);
        if segments.len() > 1 {
            out.push(segments.join("_"));
        }
        out
    }

    /// The `/components/schemas` name of an indexed Stripe object schema
    /// (including embedded/expandable-only schemas like `Stripe.Discount` or
    /// `Stripe.InvoiceLineItem` that have no standalone retrieve endpoint).
    pub fn resolve_stripe_schema(&self, type_name: &str) -> Option<String> {
        if self.schemas.is_empty() {
            return None;
        }
        Self::stripe_schema_candidates(type_name)
            .into_iter()
            .find(|candidate| self.schemas.contains(candidate))
    }

    /// True when an indexed spec lists `name` as a webhook event.
    pub fn knows_event(&self, name: &str) -> bool {
        self.events.contains(name)
    }

    /// Number of webhook event names the indexed specs list.
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Number of distinct operations the indexed specs define.
    pub fn operation_count(&self) -> usize {
        self.templates.len()
    }

    /// Number of SDK methods mapped through `x-stripeOperations`.
    pub fn sdk_method_count(&self) -> usize {
        self.sdk.len()
    }

    /// The indexed spec's own template for `op`, when a spec defines it.
    pub fn template(&self, method: HttpMethod, path: &str) -> Option<&str> {
        self.templates
            .get(&(method, template_key(path)))
            .map(String::as_str)
    }

    /// `op` with its path replaced by the indexed spec's template, when known.
    pub fn canonical(&self, op: OperationRef) -> OperationRef {
        match self.template(op.method, &op.path) {
            Some(path) => OperationRef {
                method: op.method,
                path: path.to_owned(),
            },
            None => op,
        }
    }

    /// Resolve a Stripe SDK member chain in any of the SDK spellings:
    /// Node `checkout.sessions.create`, Python `checkout.Session.create`,
    /// `StripeClient` `v1.checkout.sessions.create`.
    ///
    /// Tries the spec's `x-stripeOperations` first, then Stripe's naming
    /// convention. With a spec indexed, a conventional guess counts only when
    /// the spec defines that operation; otherwise the call does not resolve
    /// and `None` comes back. Without a spec ([`OperationIndex::is_empty`])
    /// the conventional guess is returned unchecked. Chains that are not
    /// plain member names (`customers.[]`) never resolve.
    pub fn resolve_stripe(&self, sdk_path: &str) -> Option<OperationRef> {
        let call = StripeCall::parse(sdk_path)?;
        if let Some(op) = self.sdk.get(&(call.resource_key(), call.method.clone())) {
            return Some(op.clone());
        }
        let guess = call.convention();
        if self.templates.is_empty() {
            return Some(guess);
        }
        std::iter::once(guess)
            .chain(call.collection_actions())
            .find_map(|candidate| {
                let path = self.template(candidate.method, &candidate.path)?.to_owned();
                Some(OperationRef {
                    method: candidate.method,
                    path,
                })
            })
    }

    /// Stripe's naming convention alone, never checked against a spec: the
    /// operation a call would send if it follows the usual REST layout.
    /// Used to guess targets for heuristic matches.
    pub fn stripe_convention(sdk_path: &str) -> Option<OperationRef> {
        StripeCall::parse(sdk_path).map(|call| call.convention())
    }

    /// Candidate operations for a Stripe SDK path without an indexed spec:
    /// the standard REST convention followed by collection-level actions
    /// (such as `invoices.retrieveUpcoming` -> `GET /v1/invoices/upcoming`).
    pub fn stripe_convention_candidates(sdk_path: &str) -> Vec<OperationRef> {
        let Some(call) = StripeCall::parse(sdk_path) else {
            return Vec::new();
        };
        let mut out = vec![call.convention()];
        for candidate in call.collection_actions() {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
        out
    }
}

/// The resource key of a schema carrying `x-stripeOperations`:
/// `x-resourceId` (`checkout.session`), else the `x-stripeResource` class.
fn resource_key(schema: &Value) -> Option<String> {
    if let Some(id) = schema.get("x-resourceId").and_then(Value::as_str) {
        return Some(id.to_owned());
    }
    let resource = schema.get("x-stripeResource")?;
    let class = resource.get("class_name").and_then(Value::as_str)?;
    let package = resource
        .get("in_package")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Some(if package.is_empty() {
        to_snake(class)
    } else {
        format!("{}.{}", to_snake(package), to_snake(class))
    })
}

/// SDK method name in the spec's snake-case form: `listLineItems` →
/// `list_line_items`, `del` → `delete`, Python `modify` → `update`,
/// `retrieve_async` → `retrieve`.
fn normalize_method(name: &str) -> String {
    let snake = to_snake(name);
    let snake = snake.strip_suffix("_async").unwrap_or(&snake);
    match snake {
        "del" => "delete".to_owned(),
        "modify" => "update".to_owned(),
        other => other.to_owned(),
    }
}

/// A Stripe SDK call split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StripeCall {
    version: &'static str,
    namespaces: Vec<String>,
    /// Snake-case plural, as the URL spells it.
    plural: String,
    /// Snake-case singular, as `x-resourceId` spells it.
    singular: String,
    method: String,
}

impl StripeCall {
    fn parse(sdk_path: &str) -> Option<Self> {
        let mut segments: Vec<&str> = sdk_path.split('.').collect();
        let mut version = "v1";
        if let Some(&first) = segments.first()
            && (first == "v1" || first == "v2")
        {
            version = if first == "v1" { "v1" } else { "v2" };
            segments.remove(0);
        }
        let method = segments.pop()?;
        let resource = segments.pop()?;
        let is_name = |s: &&str| {
            !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !s.starts_with(|c: char| c.is_ascii_digit())
        };
        if !is_name(&method) || !is_name(&resource) || !segments.iter().all(is_name) {
            return None;
        }
        let snake = to_snake(resource);
        let (plural, singular) = if resource.starts_with(|c: char| c.is_ascii_uppercase()) {
            (pluralize(&snake), snake)
        } else {
            let singular = singularize(&snake);
            (snake, singular)
        };
        Some(Self {
            version,
            namespaces: segments.into_iter().map(to_snake).collect(),
            plural,
            singular,
            method: normalize_method(method),
        })
    }

    fn resource_key(&self) -> String {
        let mut key = String::new();
        for ns in &self.namespaces {
            key.push_str(ns);
            key.push('.');
        }
        key.push_str(&self.singular);
        key
    }

    /// Stripe's REST naming convention: `create` → POST collection,
    /// `retrieve` → GET item, `update` → POST item, `list` → GET collection,
    /// `delete` → DELETE item, `search` → GET collection/search,
    /// `subscriptions.cancel` → DELETE item,
    /// `create_x` / `list_xs` / `retrieve_x` / `update_x` / `delete_x` →
    /// the nested collection, and any other verb → POST item/verb.
    fn convention(&self) -> OperationRef {
        let mut collection = format!("/{}", self.version);
        for ns in &self.namespaces {
            collection.push('/');
            collection.push_str(ns);
        }
        collection.push('/');
        collection.push_str(&self.plural);
        let item = format!("{collection}/{{id}}");
        let (method, path) = match self.method.as_str() {
            "create" => (HttpMethod::Post, collection),
            "list" => (HttpMethod::Get, collection),
            "search" => (HttpMethod::Get, format!("{collection}/search")),
            "retrieve" => (HttpMethod::Get, item),
            "update" => (HttpMethod::Post, item),
            "delete" => (HttpMethod::Delete, item),
            // The one verb Stripe maps to DELETE on the item.
            "cancel" if self.plural == "subscriptions" && self.namespaces.is_empty() => {
                (HttpMethod::Delete, item)
            }
            other => nested(other, &item)
                .unwrap_or_else(|| (HttpMethod::Post, format!("{item}/{other}"))),
        };
        OperationRef { method, path }
    }

    /// Methods on the collection rather than one object, tried only against
    /// a spec when [`StripeCall::convention`] names an operation the spec
    /// does not define: Node `invoices.retrieveUpcoming` and Python
    /// `Invoice.upcoming` are `GET /v1/invoices/upcoming`,
    /// `invoices.listUpcomingLines` and `Invoice.upcoming_lines` are
    /// `GET /v1/invoices/upcoming/lines`, `invoices.createPreview` is
    /// `POST /v1/invoices/create_preview`.
    fn collection_actions(&self) -> Vec<OperationRef> {
        let mut collection = format!("/{}", self.version);
        for ns in &self.namespaces {
            collection.push('/');
            collection.push_str(ns);
        }
        collection.push('/');
        collection.push_str(&self.plural);
        let method = self.method.as_str();
        let read = ["retrieve_", "list_", "get_"]
            .iter()
            .find_map(|verb| method.strip_prefix(verb))
            .filter(|rest| !rest.is_empty());
        let mut out = Vec::new();
        let mut push = |verb: HttpMethod, action: &str| {
            for path in [
                format!("{collection}/{action}"),
                format!("{collection}/{}", action.replace('_', "/")),
            ] {
                let candidate = OperationRef { method: verb, path };
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
            }
        };
        if let Some(rest) = read {
            push(HttpMethod::Get, rest);
        }
        if method.starts_with("create_") {
            push(HttpMethod::Post, method);
        } else {
            push(HttpMethod::Get, method);
            push(HttpMethod::Post, method);
        }
        out
    }
}

/// `create_balance_transaction` on `/v1/customers/{id}` →
/// `POST /v1/customers/{id}/balance_transactions`.
fn nested(method: &str, item: &str) -> Option<(HttpMethod, String)> {
    let (verb, rest) = method.split_once('_')?;
    if rest.is_empty() {
        return None;
    }
    let plural = pluralize(rest);
    Some(match verb {
        "create" => (HttpMethod::Post, format!("{item}/{plural}")),
        "list" => (HttpMethod::Get, format!("{item}/{rest}")),
        "retrieve" => (HttpMethod::Get, format!("{item}/{plural}/{{sub_id}}")),
        "update" => (HttpMethod::Post, format!("{item}/{plural}/{{sub_id}}")),
        "delete" => (HttpMethod::Delete, format!("{item}/{plural}/{{sub_id}}")),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(method: HttpMethod, path: &str) -> OperationRef {
        OperationRef {
            method,
            path: path.to_owned(),
        }
    }

    /// Eleven server variables, each defaulting to the next one ten times:
    /// substituting them one after another reached 10^11 bytes.
    #[test]
    fn server_variables_expand_once() {
        let names: Vec<String> = (0..11).map(|i| format!("v{i:02}")).collect();
        let mut variables = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let default = names
                .get(i + 1)
                .map_or_else(|| "x".to_owned(), |next| format!("{{{next}}}").repeat(10));
            variables.insert(name.clone(), serde_json::json!({ "default": default }));
        }
        let entry = serde_json::json!({
            "url": format!("https://{{{}}}.example.com/{{{}}}", names[0], names[10]),
            "variables": variables,
        });
        let server = Server::parse(&entry).expect("parses");
        assert_eq!(
            server.host.as_deref(),
            Some(&*format!("{}.example.com", "{v01}".repeat(10)))
        );
        assert_eq!(server.base, "/x");
        let long = serde_json::json!({
            "url": "{a}",
            "variables": { "a": { "default": "y".repeat(MAX_SERVER_URL + 1) } },
        });
        assert_eq!(Server::parse(&long), None);
    }

    /// Django REST Framework writes its paths with a trailing `/`.
    #[test]
    fn trailing_slash_templates_match() {
        let mut index = OperationIndex::new();
        index.http = true;
        for path in ["/api/items/", "/api/items/{id}/"] {
            index
                .templates
                .insert((HttpMethod::Get, template_key(path)), path.to_owned());
        }
        for (url, template) in [
            ("/api/items/", "/api/items/"),
            ("/api/items", "/api/items/"),
            ("/api/items/{id}/", "/api/items/{id}/"),
            ("/api/items/42/", "/api/items/{id}/"),
            ("/api/items/42", "/api/items/{id}/"),
        ] {
            assert_eq!(
                index.resolve_http(HttpMethod::Get, url),
                Some(op(HttpMethod::Get, template)),
                "{url}"
            );
        }
        assert_eq!(
            index.template(HttpMethod::Get, "/api/items"),
            Some("/api/items/")
        );
    }

    #[test]
    fn normalizes_parameter_names() {
        assert_eq!(
            normalize_path("/v1/charges/{charge}/refund"),
            "/v1/charges/{}/refund"
        );
        assert!(same_operation(
            &op(HttpMethod::Get, "/v1/payment_intents/{intent}"),
            &op(HttpMethod::Get, "/v1/payment_intents/{id}")
        ));
        assert!(!same_operation(
            &op(HttpMethod::Post, "/v1/payment_intents/{intent}"),
            &op(HttpMethod::Get, "/v1/payment_intents/{id}")
        ));
    }

    #[test]
    fn parses_every_sdk_spelling() {
        let node = StripeCall::parse("checkout.sessions.listLineItems").unwrap();
        let python = StripeCall::parse("checkout.Session.list_line_items").unwrap();
        let client = StripeCall::parse("v1.checkout.sessions.list_line_items").unwrap();
        assert_eq!(node, python);
        assert_eq!(node, client);
        assert_eq!(node.resource_key(), "checkout.session");
        assert_eq!(
            StripeCall::parse("PaymentIntent.modify").unwrap().method,
            "update"
        );
        assert_eq!(StripeCall::parse("customers.del").unwrap().method, "delete");
        assert_eq!(
            StripeCall::parse("PaymentIntent.retrieve_async")
                .unwrap()
                .method,
            "retrieve"
        );
        assert!(StripeCall::parse("create").is_none());
        assert!(StripeCall::parse("v1.create").is_none());
        assert!(StripeCall::parse("customers.[]").is_none());
        assert!(StripeCall::parse("[].create").is_none());
    }

    #[test]
    fn spec_indexes_resolve_only_defined_operations() {
        let convention = OperationIndex::new();
        assert!(convention.is_empty());
        assert_eq!(
            convention.resolve_stripe("customers.frobnicate"),
            Some(op(HttpMethod::Post, "/v1/customers/{id}/frobnicate"))
        );
        let mut index = OperationIndex::new();
        index.templates.insert(
            (HttpMethod::Get, normalize_path("/v1/customers/{customer}")),
            "/v1/customers/{customer}".to_owned(),
        );
        index.events.insert("invoice.paid".to_owned());
        assert!(!index.is_empty());
        assert_eq!(
            index.resolve_stripe("customers.retrieve"),
            Some(op(HttpMethod::Get, "/v1/customers/{customer}"))
        );
        assert_eq!(index.resolve_stripe("customers.frobnicate"), None);
        assert_eq!(index.resolve_stripe("customers.create"), None);
        assert_eq!(
            OperationIndex::stripe_convention("customers.create"),
            Some(op(HttpMethod::Post, "/v1/customers"))
        );
        assert!(index.knows_event("invoice.paid"));
        // Collection-level methods the per-object convention misses
        // (stripe-samples usage-based-subscriptions-legacy, removed in
        // 2025-03-31.basil): resolved only to operations the spec defines.
        for (method, path) in [
            (HttpMethod::Get, "/v1/invoices/upcoming"),
            (HttpMethod::Get, "/v1/invoices/upcoming/lines"),
            (HttpMethod::Post, "/v1/invoices/create_preview"),
        ] {
            index
                .templates
                .insert((method, normalize_path(path)), path.to_owned());
        }
        for (sdk_path, method, path) in [
            (
                "invoices.retrieveUpcoming",
                HttpMethod::Get,
                "/v1/invoices/upcoming",
            ),
            ("Invoice.upcoming", HttpMethod::Get, "/v1/invoices/upcoming"),
            (
                "v1.invoices.upcoming",
                HttpMethod::Get,
                "/v1/invoices/upcoming",
            ),
            (
                "invoices.listUpcomingLines",
                HttpMethod::Get,
                "/v1/invoices/upcoming/lines",
            ),
            (
                "Invoice.upcoming_lines",
                HttpMethod::Get,
                "/v1/invoices/upcoming/lines",
            ),
            (
                "invoices.createPreview",
                HttpMethod::Post,
                "/v1/invoices/create_preview",
            ),
        ] {
            assert_eq!(
                index.resolve_stripe(sdk_path),
                Some(op(method, path)),
                "{sdk_path}"
            );
        }
        assert_eq!(index.resolve_stripe("invoices.retrieveNothing"), None);
        assert!(!index.knows_event("checkout.opened"));
        assert_eq!(index.event_count(), 1);
    }

    /// gitgo-scenario-action-openapi: `servers: [{url: https://orders.internal.example.com/v2}]`.
    #[test]
    fn plain_http_urls_resolve_against_the_servers() {
        let spec = |servers: serde_json::Value| {
            let doc = Document::from_value(serde_json::json!({
                "openapi": "3.0.3",
                "info": {"title": "Orders API", "version": "2.3.0"},
                "servers": servers,
                "paths": {
                    "/orders": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/orders/{orderId}": {"get": {"responses": {"200": {"description": "ok"}}}}
                }
            }))
            .expect("valid");
            OperationIndex::from_document(&doc)
        };
        let index = spec(serde_json::json!([{"url": "https://orders.internal.example.com/v2"}]));
        assert!(index.matches_http());
        let get = |url: &str| index.resolve_http(HttpMethod::Get, url).map(|o| o.path);
        let one = Some("/orders/{orderId}".to_owned());
        assert_eq!(
            get("https://orders.internal.example.com/v2/orders/{orderId}"),
            one
        );
        assert_eq!(
            get("https://Orders.Internal.example.com/v2/orders?status=paid"),
            Some("/orders".to_owned())
        );
        assert_eq!(
            get("https://orders.internal.example.com/v2/orders/123"),
            one
        );
        assert_eq!(get("{ORDERS_URL}/orders/{id}"), one);
        assert_eq!(get("{ORDERS_URL}/v2/orders/{id}"), one);
        assert_eq!(get("/v2/orders"), Some("/orders".to_owned()));
        // Another host, a path without the base, another method.
        assert_eq!(get("https://api.example.org/v2/orders"), None);
        assert_eq!(get("https://orders.internal.example.com/orders"), None);
        assert_eq!(index.resolve_http(HttpMethod::Post, "/v2/orders"), None);
        // A description served from a relative URL: named hosts are other APIs.
        let relative = spec(serde_json::json!([{"url": "/api"}]));
        assert_eq!(
            relative
                .resolve_http(HttpMethod::Get, "/api/orders")
                .map(|o| o.path),
            Some("/orders".to_owned())
        );
        assert_eq!(
            relative.resolve_http(HttpMethod::Get, "https://api.github.com/orders"),
            None
        );
        // Stripe's description is matched through the SDK, not as plain HTTP.
        let stripe = spec(serde_json::json!([{"url": "https://api.stripe.com/"}]));
        assert!(!stripe.matches_http());
    }

    #[test]
    fn stripe_convention_candidates_cover_collection_actions() {
        let upcoming = OperationIndex::stripe_convention_candidates("invoices.retrieveUpcoming");
        assert!(
            upcoming.contains(&op(HttpMethod::Get, "/v1/invoices/upcoming")),
            "{upcoming:?}"
        );
        let lines = OperationIndex::stripe_convention_candidates("invoices.listUpcomingLines");
        assert!(
            lines.contains(&op(HttpMethod::Get, "/v1/invoices/upcoming/lines")),
            "{lines:?}"
        );
        let summaries = OperationIndex::stripe_convention_candidates(
            "subscriptionItems.listUsageRecordSummaries",
        );
        assert_eq!(
            summaries.first(),
            Some(&op(
                HttpMethod::Get,
                "/v1/subscription_items/{id}/usage_record_summaries"
            ))
        );
        let create_candidates = OperationIndex::stripe_convention_candidates("create");
        assert!(create_candidates.is_empty(), "{create_candidates:?}");
    }
}
