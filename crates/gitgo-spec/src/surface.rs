//! Flattens `paths` and `webhooks` into comparable operation records.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gitgo_core::{ChangeKind, HttpMethod, ParamLocation, Severity};
use serde_json::{Map, Value};

use crate::budget::Budget;
use crate::document::Document;
use crate::error::SpecError;
use crate::message::{escape_hidden, is_hidden};

/// Operation identity that survives path-parameter renames:
/// `/v1/customers/{customer}` and `/v1/customers/{id}` share a key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OperationKey {
    pub path: String,
    pub method: HttpMethod,
}

/// Parameter identity: header names are case-insensitive, path parameters
/// are matched by position in the template.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ParamKey {
    pub location: ParamLocation,
    pub name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ParamEntry<'a> {
    pub name: &'a str,
    pub required: bool,
    pub deprecated: bool,
    pub schema: Option<&'a Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct BodyEntry<'a> {
    pub required: bool,
    /// Normalized media type → schema.
    pub content: BTreeMap<String, Option<&'a Value>>,
}

#[derive(Debug, Clone)]
pub(crate) struct HeaderEntry<'a> {
    pub name: &'a str,
    pub required: bool,
    pub schema: Option<&'a Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResponseEntry<'a> {
    pub content: BTreeMap<String, Option<&'a Value>>,
    pub headers: BTreeMap<String, HeaderEntry<'a>>,
}

#[derive(Debug, Clone)]
pub(crate) struct OperationEntry<'a> {
    pub path: &'a str,
    pub operation_id: Option<&'a str>,
    pub deprecated: bool,
    pub parameters: BTreeMap<ParamKey, ParamEntry<'a>>,
    pub request_body: Option<BodyEntry<'a>>,
    pub responses: BTreeMap<String, ResponseEntry<'a>>,
    /// Accepted authentication alternatives; `{}` is anonymous access.
    pub security: BTreeSet<BTreeSet<&'a str>>,
    /// The same alternatives with the scopes each scheme requires.
    pub security_scopes: BTreeSet<Alternative<'a>>,
}

/// One accepted way to authenticate: each scheme it needs, with the scopes
/// (`OAuth2`, `OpenID Connect`) or roles the caller's credentials must carry.
pub(crate) type Alternative<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// A `security` list read once. A root `security` applies to every operation
/// without its own, so it is read once per document and charged to each
/// operation that copies it by its [`Security::size`].
#[derive(Debug, Clone)]
struct Security<'a> {
    schemes: BTreeSet<BTreeSet<&'a str>>,
    scoped: BTreeSet<Alternative<'a>>,
    /// Alternatives, scheme names and scopes kept: the work each copy and
    /// each comparison of these sets takes.
    size: usize,
}

impl<'a> Security<'a> {
    /// Read a `security` value, charging `budget` for every entry, scheme and
    /// scope it lists. A missing, empty or malformed list is anonymous access.
    fn read(security: Option<&'a Value>, budget: &Budget) -> Result<Self, SpecError> {
        let mut alternatives = BTreeSet::new();
        match security {
            Some(Value::Array(list)) if !list.is_empty() => {
                budget.spend(list.len())?;
                for requirement in list {
                    let Value::Object(schemes) = requirement else {
                        continue;
                    };
                    budget.spend(schemes.len())?;
                    let mut alternative = Alternative::new();
                    for (scheme, scopes) in schemes {
                        let scopes = scopes.as_array().map_or(&[][..], Vec::as_slice);
                        budget.spend(scopes.len())?;
                        alternative.insert(
                            scheme.as_str(),
                            scopes.iter().filter_map(Value::as_str).collect(),
                        );
                    }
                    alternatives.insert(alternative);
                }
            }
            _ => {
                alternatives.insert(Alternative::new());
            }
        }
        let schemes: BTreeSet<BTreeSet<&str>> = alternatives
            .iter()
            .map(|alternative| alternative.keys().copied().collect())
            .collect();
        let size = alternatives
            .iter()
            .map(|alternative| 1 + alternative.values().map(|s| 1 + s.len()).sum::<usize>())
            .sum::<usize>()
            + schemes.iter().map(|s| 1 + s.len()).sum::<usize>();
        Ok(Self {
            schemes,
            scoped: alternatives,
            size,
        })
    }
}

/// An operation, or a whole path item, that could not be read, and why.
#[derive(Debug, Clone)]
pub(crate) struct Unreadable<'a> {
    pub path: &'a str,
    pub operation_id: Option<&'a str>,
    pub error: SpecError,
}

/// The operations of one document, keyed by `K`.
///
/// An error confined to one operation (a parameter `$ref` that does not
/// resolve, a response that is not an object) leaves that operation out of
/// `entries` and records it in `unreadable`, so the rest of the document is
/// still compared. Running out of work budget stays fatal.
#[derive(Debug)]
pub(crate) struct Operations<'a, K> {
    pub entries: BTreeMap<K, OperationEntry<'a>>,
    pub unreadable: BTreeMap<K, Unreadable<'a>>,
    /// Path items (or webhook items) that could not be read at all, so their
    /// methods are unknown. Keyed by normalized path (or webhook name).
    pub unreadable_items: BTreeMap<String, Unreadable<'a>>,
}

impl<K> Operations<'_, K> {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            unreadable_items: BTreeMap::new(),
        }
    }
}

pub(crate) fn operations<'a>(
    doc: &'a Document,
    budget: &Budget,
) -> Result<Operations<'a, OperationKey>, SpecError> {
    let Some(Value::Object(paths)) = doc.root().get("paths") else {
        return Ok(Operations::new());
    };
    collect(doc, paths, budget, normalize_path, |path, method| {
        OperationKey {
            path: normalize_path(path),
            method,
        }
    })
}

pub(crate) fn webhooks<'a>(
    doc: &'a Document,
    budget: &Budget,
) -> Result<Operations<'a, (String, HttpMethod)>, SpecError> {
    let Some(Value::Object(hooks)) = doc.root().get("webhooks") else {
        return Ok(Operations::new());
    };
    collect(doc, hooks, budget, str::to_owned, |name, method| {
        (name.to_owned(), method)
    })
}

fn collect<'a, K: Ord>(
    doc: &'a Document,
    items: &'a Map<String, Value>,
    budget: &Budget,
    item_key: impl Fn(&str) -> String,
    key: impl Fn(&str, HttpMethod) -> K,
) -> Result<Operations<'a, K>, SpecError> {
    let mut out = Operations::new();
    let root_security = Security::read(doc.root().get("security"), budget)?;
    for (path, item) in items {
        // Paths and webhook names reach reports, logs and CI annotations,
        // where a line break in one starts a line (or a command) of its own
        // and a bidirectional control reorders what is shown.
        if path.chars().any(is_hidden) {
            return Err(invalid(
                path,
                "the name has a control or bidirectional formatting character",
            ));
        }
        let item = match confined(budget, path_item(doc, path, item))? {
            Ok(item) => item,
            Err(error) => {
                let unreadable = Unreadable {
                    path,
                    operation_id: None,
                    error,
                };
                out.unreadable_items.insert(item_key(path), unreadable);
                continue;
            }
        };
        let raw_template_params = template_parameters(path);
        budget.spend(raw_template_params.len())?;
        let mut template_params: HashMap<&str, usize> =
            HashMap::with_capacity(raw_template_params.len());
        for (idx, name) in raw_template_params.into_iter().enumerate() {
            template_params.entry(name).or_insert(idx);
        }
        let context = ItemContext {
            doc,
            path,
            template_params,
            shared: item.get("parameters"),
            root_security: &root_security,
        };
        for method in HttpMethod::ALL {
            let Some(op) = item.get(method.openapi_key()) else {
                continue;
            };
            // Two templates that normalize alike: the later one wins.
            match confined(budget, context.operation(op, budget))? {
                Ok(entry) => {
                    out.unreadable.remove(&key(path, method));
                    out.entries.insert(key(path, method), entry);
                }
                Err(error) => {
                    let unreadable = Unreadable {
                        path,
                        operation_id: op.get("operationId").and_then(Value::as_str),
                        error,
                    };
                    out.entries.remove(&key(path, method));
                    out.unreadable.insert(key(path, method), unreadable);
                }
            }
        }
    }
    Ok(out)
}

/// Keep an error that is confined to one operation or path item, and return
/// a fatal one. Once the work budget is spent every later step fails too, so
/// an error that leaves budget is the document's own error at that spot.
fn confined<T>(
    budget: &Budget,
    result: Result<T, SpecError>,
) -> Result<Result<T, SpecError>, SpecError> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(error) => {
            budget.spend(0)?;
            Ok(Err(error))
        }
    }
}

fn path_item<'a>(
    doc: &'a Document,
    path: &str,
    item: &'a Value,
) -> Result<&'a Map<String, Value>, SpecError> {
    let (item, _) = doc.resolve(item)?;
    let Value::Object(item) = item else {
        return Err(invalid(path, "path item is not an object"));
    };
    Ok(item)
}

/// What every operation of one path item shares.
struct ItemContext<'a, 'r> {
    doc: &'a Document,
    path: &'a str,
    template_params: HashMap<&'a str, usize>,
    shared: Option<&'a Value>,
    /// The document's `security`, read once.
    root_security: &'r Security<'a>,
}

impl<'a> ItemContext<'a, '_> {
    /// One operation. Path items, parameters and responses may all be shared
    /// `$ref`s, so each operation is charged for what it collects.
    fn operation(&self, op: &'a Value, budget: &Budget) -> Result<OperationEntry<'a>, SpecError> {
        let (doc, path) = (self.doc, self.path);
        let Value::Object(op) = op else {
            return Err(invalid(path, "operation is not an object"));
        };
        budget.spend(1)?;
        let mut parameters = BTreeMap::new();
        for list in [self.shared, op.get("parameters")].into_iter().flatten() {
            collect_parameters(
                doc,
                path,
                list,
                &self.template_params,
                &mut parameters,
                budget,
            )?;
        }
        let request_body = match op.get("requestBody") {
            Some(body) => Some(request_body(doc, path, body, budget)?),
            None => None,
        };
        let mut responses = BTreeMap::new();
        if let Some(Value::Object(map)) = op.get("responses") {
            budget.spend(map.len())?;
            for (status, response) in map {
                if status.starts_with("x-") {
                    continue;
                }
                let status = if status.eq_ignore_ascii_case("default") {
                    "default".to_owned()
                } else {
                    status.to_ascii_uppercase()
                };
                responses.insert(status, response_entry(doc, path, response, budget)?);
            }
        }
        // An operation's own list is read (and charged) here; the root list
        // was read once, and each copy is charged by its size.
        let security = if let Some(own) = op.get("security") {
            Security::read(Some(own), budget)?
        } else {
            budget.spend(self.root_security.size)?;
            self.root_security.clone()
        };
        Ok(OperationEntry {
            path,
            operation_id: op.get("operationId").and_then(Value::as_str),
            deprecated: op.get("deprecated") == Some(&Value::Bool(true)),
            parameters,
            request_body,
            responses,
            security: security.schemes,
            security_scopes: security.scoped,
        })
    }
}

fn collect_parameters<'a>(
    doc: &'a Document,
    path: &str,
    list: &'a Value,
    template_params: &HashMap<&str, usize>,
    out: &mut BTreeMap<ParamKey, ParamEntry<'a>>,
    budget: &Budget,
) -> Result<(), SpecError> {
    let Value::Array(list) = list else {
        return Err(invalid(path, "`parameters` is not an array"));
    };
    budget.spend(list.len())?;
    for raw in list {
        let (param, _) = doc.resolve(raw)?;
        let Value::Object(param) = param else {
            return Err(invalid(path, "parameter is not an object"));
        };
        let name = param
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(path, "parameter without `name`"))?;
        let location: ParamLocation = param
            .get("in")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(path, "parameter without `in`"))?
            .parse()
            .map_err(|e: gitgo_core::UnknownParamLocation| invalid(path, &e.to_string()))?;
        let key_name = match location {
            ParamLocation::Header => name.to_ascii_lowercase(),
            ParamLocation::Path => template_params
                .get(name)
                .map_or_else(|| name.to_owned(), |i| format!("{{{i}}}")),
            ParamLocation::Query | ParamLocation::Cookie => name.to_owned(),
        };
        let schema = param.get("schema").or_else(|| first_media_schema(param));
        out.insert(
            ParamKey {
                location,
                name: key_name,
            },
            ParamEntry {
                name,
                required: location == ParamLocation::Path
                    || param.get("required") == Some(&Value::Bool(true)),
                deprecated: param.get("deprecated") == Some(&Value::Bool(true)),
                schema,
            },
        );
    }
    Ok(())
}

fn request_body<'a>(
    doc: &'a Document,
    path: &str,
    body: &'a Value,
    budget: &Budget,
) -> Result<BodyEntry<'a>, SpecError> {
    let (body, _) = doc.resolve(body)?;
    let Value::Object(body) = body else {
        return Err(invalid(path, "requestBody is not an object"));
    };
    budget.spend(entries(body.get("content")))?;
    Ok(BodyEntry {
        required: body.get("required") == Some(&Value::Bool(true)),
        content: content_map(body.get("content")),
    })
}

fn response_entry<'a>(
    doc: &'a Document,
    path: &str,
    response: &'a Value,
    budget: &Budget,
) -> Result<ResponseEntry<'a>, SpecError> {
    let (response, _) = doc.resolve(response)?;
    let Value::Object(response) = response else {
        return Err(invalid(path, "response is not an object"));
    };
    budget.spend(entries(response.get("content")) + entries(response.get("headers")))?;
    let mut headers = BTreeMap::new();
    if let Some(Value::Object(map)) = response.get("headers") {
        for (name, header) in map {
            if name.eq_ignore_ascii_case("content-type") {
                continue;
            }
            let (header, _) = doc.resolve(header)?;
            let Value::Object(header) = header else {
                return Err(invalid(path, "response header is not an object"));
            };
            headers.insert(
                name.to_ascii_lowercase(),
                HeaderEntry {
                    name,
                    required: header.get("required") == Some(&Value::Bool(true)),
                    schema: header.get("schema").or_else(|| first_media_schema(header)),
                },
            );
        }
    }
    Ok(ResponseEntry {
        content: content_map(response.get("content")),
        headers,
    })
}

/// Keys of an object member, or zero.
fn entries(value: Option<&Value>) -> usize {
    value.and_then(Value::as_object).map_or(0, Map::len)
}

fn content_map(content: Option<&Value>) -> BTreeMap<String, Option<&Value>> {
    let Some(Value::Object(content)) = content else {
        return BTreeMap::new();
    };
    content
        .iter()
        .map(|(media, entry)| (normalize_media_type(media), entry.get("schema")))
        .collect()
}

fn first_media_schema(map: &Map<String, Value>) -> Option<&Value> {
    map.get("content")
        .and_then(Value::as_object)
        .and_then(|c| c.values().next())
        .and_then(|m| m.get("schema"))
}

/// Scope changes within alternatives whose schemes both versions accept;
/// an alternative whose scheme set appears or disappears is reported from
/// [`OperationEntry::security`] instead.
///
/// Classified as security changes are: an old alternative that no new one
/// with the same schemes accepts (a new one that requires a scope it did not)
/// is a [`ChangeKind::SecurityRequirementRemoved`], breaking for callers whose
/// credentials lack the scope; a new alternative that no old one with the
/// same schemes accepted (it requires fewer scopes) is a
/// [`ChangeKind::SecurityRequirementAdded`], informational. Each scheme is
/// named with the scopes the alternative requires: `oauth2 (read)`.
pub(crate) fn security_scope_changes(
    old: &OperationEntry<'_>,
    new: &OperationEntry<'_>,
    budget: &Budget,
) -> Result<Vec<(ChangeKind, Severity)>, SpecError> {
    let mut out = Vec::new();
    if old.security_scopes == new.security_scopes {
        return Ok(out);
    }
    let old_groups = by_schemes(&old.security_scopes);
    let new_groups = by_schemes(&new.security_scopes);
    // Testing one alternative against another reads the tested one's
    // schemes and scopes, so each pass over a group is charged by the
    // group's scopes, not by its length.
    let weight = |group: &[&Alternative<'_>]| -> usize {
        group
            .iter()
            .map(|a| 1 + a.values().map(|scopes| 1 + scopes.len()).sum::<usize>())
            .sum()
    };
    for (schemes, olds) in &old_groups {
        let Some(news) = new_groups.get(schemes) else {
            continue;
        };
        let (old_weight, new_weight) = (weight(olds), weight(news));
        for o in olds {
            budget.spend(new_weight)?;
            if !news.iter().any(|n| needs_no_more(n, o)) {
                out.push((
                    ChangeKind::SecurityRequirementRemoved {
                        schemes: scoped_names(o),
                    },
                    Severity::Breaking,
                ));
            }
        }
        for n in news {
            budget.spend(old_weight)?;
            if !olds.iter().any(|o| needs_no_more(o, n)) {
                out.push((
                    ChangeKind::SecurityRequirementAdded {
                        schemes: scoped_names(n),
                    },
                    Severity::Info,
                ));
            }
        }
    }
    Ok(out)
}

/// Alternatives grouped by the schemes they name.
fn by_schemes<'s, 'a>(
    set: &'s BTreeSet<Alternative<'a>>,
) -> BTreeMap<Vec<&'a str>, Vec<&'s Alternative<'a>>> {
    let mut grouped: BTreeMap<Vec<&'a str>, Vec<&'s Alternative<'a>>> = BTreeMap::new();
    for alternative in set {
        grouped
            .entry(alternative.keys().copied().collect())
            .or_default()
            .push(alternative);
    }
    grouped
}

/// True when every scope `required` asks for (same schemes) is among the
/// ones `held` asks for: credentials that satisfy `held` satisfy `required`.
fn needs_no_more(required: &Alternative<'_>, held: &Alternative<'_>) -> bool {
    required
        .iter()
        .all(|(scheme, scopes)| held.get(scheme).is_some_and(|h| scopes.is_subset(h)))
}

/// `oauth2 (read, write)`, or the bare name for a scheme without scopes.
fn scoped_names(alternative: &Alternative<'_>) -> Vec<String> {
    alternative
        .iter()
        .map(|(scheme, scopes)| {
            if scopes.is_empty() {
                (*scheme).to_owned()
            } else {
                let scopes: Vec<&str> = scopes.iter().copied().collect();
                format!("{scheme} ({})", scopes.join(", "))
            }
        })
        .collect()
}

/// `/v1/customers/{customer}/` → `/v1/customers/{}/`.
///
/// A trailing slash is kept: `/pets` and `/pets/` are different endpoints, and
/// a document may define both.
pub(crate) fn normalize_path(path: &str) -> String {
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

fn template_parameters(path: &str) -> Vec<&str> {
    path.split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
        .collect()
}

/// `Application/JSON; charset=utf-8` → `application/json`.
pub(crate) fn normalize_media_type(media: &str) -> String {
    media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn invalid(path: &str, reason: &str) -> SpecError {
    let path = escape_hidden(path);
    SpecError::Invalid {
        pointer: format!("#/paths/{}", path.replace('~', "~0").replace('/', "~1")),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_ignores_parameter_names_and_keeps_trailing_slash() {
        assert_eq!(
            normalize_path("/v1/customers/{customer}/sources/{id}"),
            "/v1/customers/{}/sources/{}"
        );
        assert_eq!(
            normalize_path("/v1/customers/{customer}/sources/{id}/"),
            "/v1/customers/{}/sources/{}/"
        );
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(
            template_parameters("/v1/customers/{customer}/sources/{id}"),
            ["customer", "id"]
        );
    }

    #[test]
    fn keys_with_control_characters_are_refused() {
        // Paths and webhook names end up in reports, logs and the GitHub
        // Action's workflow commands, where a line break or a unit separator
        // starts a command of its own.
        for key in ["/a\nstop-commands::x", "/a\rb", "/a\u{1f}b", "/a\u{7f}b"] {
            for section in ["paths", "webhooks"] {
                let mut items = Map::new();
                items.insert(
                    key.to_owned(),
                    serde_json::json!({"get": {"responses": {"200": {"description": "ok"}}}}),
                );
                let mut doc = Map::new();
                doc.insert("openapi".into(), "3.1.0".into());
                doc.insert(
                    "info".into(),
                    serde_json::json!({"title": "t", "version": "1"}),
                );
                doc.insert(section.into(), Value::Object(items));
                let bytes = serde_json::to_vec(&doc).unwrap();
                let error = crate::diff(&bytes, &bytes).unwrap_err();
                let shown = error.to_string();
                assert!(
                    !shown.chars().any(char::is_control),
                    "{section} {key:?}: {shown:?}"
                );
            }
        }
    }

    fn spec_with(
        security_root: Option<Value>,
        operations: usize,
        op_security: Option<&Value>,
    ) -> Value {
        let mut paths = Map::new();
        for i in 0..operations {
            let mut get = serde_json::json!({"responses": {"200": {"description": "ok"}}});
            if let Some(security) = op_security {
                get["security"] = security.clone();
            }
            paths.insert(format!("/r{i}"), serde_json::json!({ "get": get }));
        }
        let mut doc = serde_json::json!({
            "openapi": "3.1.0",
            "info": {"title": "t", "version": "1"},
            "paths": Value::Object(paths),
        });
        if let Some(security) = security_root {
            doc["security"] = security;
        }
        doc
    }

    #[test]
    fn a_long_root_security_list_is_read_once_and_charged_per_operation() {
        // 2,000 root alternatives over 8,000 operations: each operation built
        // its own 2,000 sets, 16 million per document, for one step each.
        let root: Vec<Value> = (0..2_000)
            .map(|i| serde_json::json!({ format!("scheme{i}"): [] }))
            .collect();
        let doc = spec_with(Some(Value::Array(root)), 8_000, None);
        let bytes = serde_json::to_vec(&doc).unwrap();
        let started = std::time::Instant::now();
        let error = crate::diff(&bytes, &bytes).unwrap_err().to_string();
        let elapsed = started.elapsed();
        assert!(error.contains("the comparison needs more than"), "{error}");
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "took {elapsed:?}"
        );
    }

    #[test]
    fn a_short_root_security_list_still_applies_to_every_operation() {
        let root = serde_json::json!([{"apiKey": []}, {"oauth2": ["read"]}]);
        let old = Document::from_value(spec_with(Some(root), 3, None)).unwrap();
        let new = Document::from_value(spec_with(
            Some(serde_json::json!([{"apiKey": []}])),
            3,
            Some(&serde_json::json!([])),
        ))
        .unwrap();
        let budget = Budget::with_limit(10_000);
        let (old_ops, new_ops) = (
            operations(&old, &budget).unwrap(),
            operations(&new, &budget).unwrap(),
        );
        for entry in old_ops.entries.values() {
            let names: Vec<Vec<&str>> = entry
                .security
                .iter()
                .map(|s| s.iter().copied().collect())
                .collect();
            assert_eq!(names, [vec!["apiKey"], vec!["oauth2"]]);
        }
        // An operation's own `security: []` is anonymous access.
        for entry in new_ops.entries.values() {
            assert_eq!(entry.security, BTreeSet::from([BTreeSet::new()]));
        }
    }

    /// The scope changes between an operation guarded by `old` and by `new`.
    fn scope_changes(old: &Value, new: &Value) -> Vec<(ChangeKind, Severity)> {
        let old = Document::from_value(spec_with(None, 1, Some(old))).unwrap();
        let new = Document::from_value(spec_with(None, 1, Some(new))).unwrap();
        let budget = Budget::with_limit(10_000);
        let (old_ops, new_ops) = (
            operations(&old, &budget).unwrap(),
            operations(&new, &budget).unwrap(),
        );
        let (a, b) = (
            old_ops.entries.values().next().unwrap(),
            new_ops.entries.values().next().unwrap(),
        );
        // The schemes alone did not change, so nothing else reports it.
        assert_eq!(a.security, b.security);
        security_scope_changes(a, b, &budget).unwrap()
    }

    #[test]
    fn scope_comparisons_are_charged_per_scope() {
        // 40 alternatives of one scheme on each side, each with 199 of the
        // same 200 scopes: it lacks one past the hundredth, so no alternative
        // holds another's scopes and telling so reads over a hundred of them.
        // Every old alternative is checked against every new one, both ways.
        let (alternatives, scopes) = (40, 200);
        let security = |first_skipped: usize| {
            let list: Vec<Value> = (first_skipped..first_skipped + alternatives)
                .map(|skip| {
                    let scopes: Vec<String> = (0..scopes)
                        .filter(|s| *s != skip)
                        .map(|s| format!("s{s:03}"))
                        .collect();
                    serde_json::json!({ "oauth2": scopes })
                })
                .collect();
            Value::Array(list)
        };
        let old = Document::from_value(spec_with(None, 1, Some(&security(100)))).unwrap();
        let new = Document::from_value(spec_with(None, 1, Some(&security(150)))).unwrap();
        let free = Budget::with_limit(u64::MAX);
        let (old_ops, new_ops) = (
            operations(&old, &free).unwrap(),
            operations(&new, &free).unwrap(),
        );
        let (a, b) = (
            old_ops.entries.values().next().unwrap(),
            new_ops.entries.values().next().unwrap(),
        );
        let budget = Budget::with_limit(u64::MAX);
        let changes = security_scope_changes(a, b, &budget).unwrap();
        assert_eq!(changes.len(), 2 * alternatives);
        let pairs = u64::try_from(2 * alternatives * alternatives).unwrap();
        assert!(budget.used() >= pairs * 100, "{} steps", budget.used());
    }

    #[test]
    fn an_added_oauth_scope_breaks_callers_and_a_removed_one_does_not() {
        let read = serde_json::json!([{"oauth2": ["read"]}]);
        let read_write = serde_json::json!([{"oauth2": ["read", "write"]}]);
        // A token granted only `read` is now refused.
        assert_eq!(
            scope_changes(&read, &read_write),
            [(
                ChangeKind::SecurityRequirementRemoved {
                    schemes: vec!["oauth2 (read)".into()]
                },
                Severity::Breaking
            )]
        );
        // Every token that worked still works; `read` alone now does too.
        assert_eq!(
            scope_changes(&read_write, &read),
            [(
                ChangeKind::SecurityRequirementAdded {
                    schemes: vec!["oauth2 (read)".into()]
                },
                Severity::Info
            )]
        );
        // Unchanged, reordered, or still offered as another alternative.
        assert_eq!(scope_changes(&read, &read), []);
        assert_eq!(
            scope_changes(
                &serde_json::json!([{"oauth2": ["a", "b"]}]),
                &serde_json::json!([{"oauth2": ["b", "a"]}])
            ),
            []
        );
        assert_eq!(
            scope_changes(
                &read,
                &serde_json::json!([{"oauth2": ["read", "write"]}, {"oauth2": ["read"]}])
            ),
            []
        );
        // A scope added to one scheme of a combined alternative.
        assert_eq!(
            scope_changes(
                &serde_json::json!([{"apiKey": [], "oauth2": []}]),
                &serde_json::json!([{"apiKey": [], "oauth2": ["admin"]}])
            ),
            [(
                ChangeKind::SecurityRequirementRemoved {
                    schemes: vec!["apiKey".into(), "oauth2".into()]
                },
                Severity::Breaking
            )]
        );
    }

    /// What the whole diff reports once `differ.rs` records
    /// [`security_scope_changes`] next to the scheme changes.
    #[test]
    fn an_added_oauth_scope_is_a_breaking_change_in_the_diff() {
        let old = spec_with(None, 1, Some(&serde_json::json!([{"oauth2": ["read"]}])));
        let new = spec_with(
            None,
            1,
            Some(&serde_json::json!([{"oauth2": ["read", "write"]}])),
        );
        let diff = crate::diff(
            &serde_json::to_vec(&old).unwrap(),
            &serde_json::to_vec(&new).unwrap(),
        )
        .unwrap();
        assert_eq!(diff.changes.len(), 1, "{:?}", diff.changes);
        assert_eq!(
            diff.changes[0].kind,
            ChangeKind::SecurityRequirementRemoved {
                schemes: vec!["oauth2 (read)".into()]
            }
        );
        assert_eq!(diff.changes[0].severity, Severity::Breaking);
    }

    #[test]
    fn media_types_are_case_and_parameter_insensitive() {
        assert_eq!(
            normalize_media_type("Application/JSON; charset=utf-8"),
            "application/json"
        );
    }
}
