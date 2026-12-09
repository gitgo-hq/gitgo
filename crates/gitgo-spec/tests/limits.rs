//! Hostile documents must fail fast with a clear error, and ordinary reuse
//! (shared `$ref`s, `allOf` inheritance, `&` in YAML text) must keep working.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use gitgo_spec::gitgo_core::SpecDiff;
use gitgo_spec::{DiffOptions, Document, SpecError, diff_documents};
use serde_json::{Map, Value, json};

/// A time bound for an optimised build. Plain `cargo test` builds this crate
/// without optimisation, which is several times slower (the `allOf` case takes
/// about 8 s there and about 1 s at opt-level 1), so debug builds get 10x the
/// bound. That still fails a comparison that runs away.
fn bound(optimised: Duration) -> Duration {
    if cfg!(debug_assertions) {
        optimised * 10
    } else {
        optimised
    }
}

fn diff_values(old: Value, new: Value) -> Result<SpecDiff, SpecError> {
    diff_documents(
        &Document::from_value(old)?,
        &Document::from_value(new)?,
        &DiffOptions::default(),
    )
}

fn count(diff: &SpecDiff, rule: &str) -> usize {
    diff.changes.iter().filter(|c| c.rule_id() == rule).count()
}

fn spec(paths: Value, schemas: Map<String, Value>) -> Value {
    let mut root = json!({
        "openapi": "3.0.3",
        "info": {"title": "Limits", "version": "1"},
        "components": {}
    });
    root["paths"] = paths;
    root["components"]["schemas"] = Value::Object(schemas);
    root
}

fn json_response(schema: &Value) -> Value {
    json!({"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}})
}

fn invalid_reason(error: SpecError) -> (String, String) {
    match error {
        SpecError::Invalid { pointer, reason } => (pointer, reason),
        other => panic!("expected SpecError::Invalid, got {other:?}"),
    }
}

fn yaml_reason(result: Result<Document, SpecError>) -> String {
    match result {
        Err(SpecError::Parse {
            format: "YAML",
            reason,
        }) => reason,
        Err(other) => panic!("expected a YAML parse error, got {other:?}"),
        Ok(_) => panic!("expected a YAML parse error, got a document"),
    }
}

/// `level0` lists `breadth` refs to `level1` in `allOf`, `level1` lists
/// `breadth` refs to `level2`, and so on: about 1 KB of JSON per few levels
/// that stands for `breadth^levels` schemas when written out.
fn all_of_bomb(levels: usize, breadth: usize, title: &str) -> Value {
    let mut schemas = Map::new();
    for level in 0..levels {
        let member = json!({"$ref": format!("#/components/schemas/level{}", level + 1)});
        schemas.insert(
            format!("level{level}"),
            json!({"allOf": vec![member; breadth]}),
        );
    }
    schemas.insert(
        format!("level{levels}"),
        json!({"type": "object", "properties": {"title": {"type": "string", "enum": [title]}}}),
    );
    let root = json!({"$ref": "#/components/schemas/level0"});
    spec(
        json!({"/bomb": {"get": {"responses": json_response(&root)}}}),
        schemas,
    )
}

#[test]
fn all_of_bomb_is_merged_once_per_node_and_diffed_quickly() {
    // 8^12 schemas when written out: no cap is needed, because each shared
    // node is merged once.
    let (old, new) = (all_of_bomb(12, 8, "a"), all_of_bomb(12, 8, "b"));
    let started = Instant::now();
    let diff = diff_values(old, new).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(count(&diff, "response-enum-value-removed"), 1);
    assert_eq!(count(&diff, "response-enum-value-added"), 1);
    assert_eq!(diff.changes.len(), 2);
    assert!(
        elapsed < bound(Duration::from_millis(250)),
        "took {elapsed:?}"
    );
}

#[test]
fn all_of_tower_is_merged_once_and_diffed() {
    // 8^5 = 32768 schemas written out; merged once per node it is a few hundred steps.
    let started = Instant::now();
    let diff = diff_values(all_of_bomb(5, 8, "a"), all_of_bomb(5, 8, "b")).unwrap();
    assert!(started.elapsed() < bound(Duration::from_millis(250)));
    assert_eq!(count(&diff, "response-enum-value-removed"), 1);
    assert_eq!(count(&diff, "response-enum-value-added"), 1);
    assert_eq!(diff.changes.len(), 2);
}

#[test]
fn quadratic_all_of_inheritance_hits_the_work_budget() {
    // 2000 schemas each inherit a 2000-property base: 4 million merged
    // entries from about 200 KB of JSON.
    let build = |extra: &str| {
        let mut base = Map::new();
        for i in 0..2000 {
            base.insert(format!("p{i}"), json!({"type": "string"}));
        }
        let mut schemas = Map::new();
        schemas.insert("base".into(), json!({"type": "object", "properties": base}));
        let mut fields = Map::new();
        for i in 0..2000 {
            schemas.insert(
                format!("item{i}"),
                json!({"allOf": [
                    {"$ref": "#/components/schemas/base"},
                    {"properties": {extra: {"type": "string"}}}
                ]}),
            );
            fields.insert(
                format!("item{i}"),
                json!({"$ref": format!("#/components/schemas/item{i}")}),
            );
        }
        let root = json!({"type": "object", "properties": fields});
        spec(
            json!({"/items": {"get": {"responses": json_response(&root)}}}),
            schemas,
        )
    };
    let started = Instant::now();
    let error = diff_values(build("a"), build("b")).unwrap_err();
    let (pointer, reason) = invalid_reason(error);
    assert_eq!(pointer, "#");
    assert!(
        reason.starts_with("the comparison needs more than ")
            && reason.ends_with(" steps, the work limit for documents of this size"),
        "{reason}"
    );
    assert!(started.elapsed() < bound(Duration::from_secs(5)));
}

#[test]
fn large_fan_out_diffs_are_reported_in_full() {
    // 999 enum values removed, reported on each of 101 operations: no fixed
    // cap on the number of changes.
    let build = |values: Vec<Value>| {
        let mut schemas = Map::new();
        schemas.insert("status".into(), json!({"type": "string", "enum": values}));
        let mut paths = Map::new();
        let root = json!({"$ref": "#/components/schemas/status"});
        for i in 0..101 {
            paths.insert(
                format!("/status/{i}"),
                json!({"get": {"responses": json_response(&root)}}),
            );
        }
        spec(Value::Object(paths), schemas)
    };
    let old = build((0..1000).map(|i| json!(format!("s{i}"))).collect());
    let new = build(vec![json!("s0")]);
    let diff = diff_values(old, new).unwrap();
    assert_eq!(count(&diff, "response-enum-value-removed"), 101 * 999);
    assert_eq!(
        diff.summary().operations_broken,
        0,
        "response changes are risky"
    );
}

/// Shared components reused everywhere: every operation reaching a changed
/// component reports the change once, and `allOf` children see the base.
fn shared_refs(new_version: bool) -> Value {
    let mut money = json!({
        "type": "object",
        "required": ["amount", "currency"],
        "properties": {"amount": {"type": "integer"}, "currency": {"type": "string"}}
    });
    let mut base = json!({
        "type": "object",
        "required": ["id"],
        "description": "Fees & taxes; see https://example.test/?a=1&b=2",
        "properties": {"id": {"type": "string"}, "created": {"type": "integer"}}
    });
    if new_version {
        money["properties"]
            .as_object_mut()
            .unwrap()
            .remove("currency");
        money["required"] = json!(["amount"]);
        base["properties"]["owner"] = json!({"type": "string"});
        base["required"] = json!(["id", "owner"]);
    }
    let mut schemas = Map::new();
    schemas.insert("money".into(), money);
    schemas.insert("base".into(), base);
    let mut paths = Map::new();
    for i in 0..30 {
        schemas.insert(
            format!("item{i}"),
            json!({"allOf": [
                {"$ref": "#/components/schemas/base"},
                {"type": "object", "properties": {
                    "price": {"$ref": "#/components/schemas/money"},
                    "fee": {"$ref": "#/components/schemas/money"},
                    "lines": {"type": "array", "items": {"$ref": "#/components/schemas/money"}}
                }}
            ]}),
        );
        let item = json!({"$ref": format!("#/components/schemas/item{i}")});
        let body = json!({"required": true, "content": {"application/json": {"schema": item}}});
        paths.insert(
            format!("/items/{i}"),
            json!({
                "get": {"responses": json_response(&item)},
                "post": {"requestBody": body, "responses": json_response(&item)}
            }),
        );
    }
    spec(Value::Object(paths), schemas)
}

#[test]
fn shared_refs_still_parse_and_diff_correctly() {
    let unchanged = diff_values(shared_refs(false), shared_refs(false)).unwrap();
    assert!(unchanged.changes.is_empty(), "{:?}", unchanged.changes);

    let diff = diff_values(shared_refs(false), shared_refs(true)).unwrap();
    // `money` is reached through `price`, `fee` and `lines[]`, but the pair
    // is reported once per root: 60 response roots and 30 request roots.
    assert_eq!(count(&diff, "response-property-removed"), 60);
    assert_eq!(count(&diff, "request-property-removed"), 30);
    // The base gained a required field, seen through every `allOf` child.
    assert_eq!(count(&diff, "request-required-property-added"), 30);
    assert_eq!(count(&diff, "response-required-property-added"), 60);
    assert_eq!(diff.changes.len(), 180, "{:#?}", diff.changes);
}

#[test]
fn shared_refs_parse_the_same_from_yaml() {
    for version in [false, true] {
        let value = shared_refs(version);
        let yaml = gitgo_spec::to_yaml_string(&value);
        assert!(yaml.contains('&'));
        let parsed = Document::parse(yaml.as_bytes()).unwrap();
        assert_eq!(parsed.root(), &value);
    }
}

/// Nested aliases: `l0` holds `width` strings, `l1` holds `width` aliases to `l0`, ...
fn billion_laughs(levels: usize, width: usize) -> String {
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    writeln!(yaml, "l0: &l0 [{}]", vec!["\"lol\""; width].join(", ")).unwrap();
    for level in 1..levels {
        let aliases = vec![format!("*l{}", level - 1); width].join(", ");
        writeln!(yaml, "l{level}: &l{level} [{aliases}]").unwrap();
    }
    yaml
}

const EXPANSION_LIMIT: &str = "aliases expand this document to more than 100000 values";

#[test]
fn yaml_alias_bomb_is_rejected() {
    let started = Instant::now();
    let reason = yaml_reason(Document::parse(billion_laughs(9, 10).as_bytes()));
    assert!(reason.starts_with(EXPANSION_LIMIT), "{reason}");

    // Quadratic form: one long anchored list referenced from a long list of aliases.
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    writeln!(yaml, "big: &big [{}]", vec!["x"; 5000].join(", ")).unwrap();
    writeln!(yaml, "refs: [{}]", vec!["*big"; 5000].join(", ")).unwrap();
    let reason = yaml_reason(Document::parse(yaml.as_bytes()));
    assert!(reason.starts_with(EXPANSION_LIMIT), "{reason}");
    assert!(started.elapsed() < bound(Duration::from_millis(500)));
}

#[test]
fn yaml_aliases_within_one_value_per_byte_are_expanded() {
    // 4000 entries share one 50-value anchored list: about 210,000 values from
    // about 500 KB, past the 100,000 floor but within the size-scaled bound.
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    writeln!(yaml, "x-big: &big [{}]", vec!["v"; 50].join(", ")).unwrap();
    yaml.push_str("x-uses:\n");
    let note = "n".repeat(100);
    for i in 0..4000 {
        writeln!(yaml, "  - {{id: {i}, note: {note}, values: *big}}").unwrap();
    }
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let uses = doc.root()["x-uses"].as_array().unwrap();
    assert_eq!(uses.len(), 4000);
    assert_eq!(uses[3999]["values"].as_array().unwrap().len(), 50);
}

/// `x-value` anchors `node`; `x-refs` lists `copies` aliases to it.
fn aliased_node(node: &str, copies: usize) -> String {
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    writeln!(yaml, "x-value: &v {node}").unwrap();
    writeln!(yaml, "x-refs: [{}]", vec!["*v"; copies].join(", ")).unwrap();
    yaml
}

fn aliased_string(value: &str, copies: usize) -> String {
    aliased_node(&format!("\"{value}\""), copies)
}

/// Start of the expansion error for a document of `len` bytes.
fn expansion_error(len: usize) -> String {
    format!(
        "aliases expand this document to more than {len} values (a string, or a number of at least 64 bytes, counts one more value per 8 bytes"
    )
}

#[test]
fn yaml_long_string_alias_bomb_is_rejected_before_expanding() {
    // About 550 KB of text: a 512 KB string and 8192 aliases to it, which the
    // parser would copy into 4 GB of strings. As a count of values it is only
    // about 8200, far under the limit; string bytes are what stop it.
    let yaml = aliased_string(&"s".repeat(512 * 1024), 8192);
    let started = Instant::now();
    let reason = yaml_reason(Document::parse(yaml.as_bytes()));
    let elapsed = started.elapsed();
    // Only the counting pass, which keeps no values, reports this error: the
    // copies were never made.
    assert!(reason.starts_with(&expansion_error(yaml.len())), "{reason}");
    assert!(elapsed < bound(Duration::from_secs(1)), "took {elapsed:?}");
}

#[test]
fn yaml_long_number_alias_bomb_is_rejected_before_reading_the_copies() {
    // A number takes no memory to copy, but the parser reads its literal again
    // for every alias: 32,768 copies of a 512 KB literal is 16 GB of reading.
    // The anchor can hold the number or a list around it.
    let digits = "1".repeat(512 * 1024);
    for node in [format!("0.{digits}"), format!("[0.{digits}]")] {
        let yaml = aliased_node(&node, 32 * 1024);
        let started = Instant::now();
        let reason = yaml_reason(Document::parse(yaml.as_bytes()));
        let elapsed = started.elapsed();
        assert!(reason.starts_with(&expansion_error(yaml.len())), "{reason}");
        assert!(elapsed < bound(Duration::from_secs(1)), "took {elapsed:?}");
    }
    // A `!!float` string that spells it over many lines with escaped line
    // breaks, any of libyaml's, is refused for its length before the count.
    for line_break in ["\n", "\r\n", "\u{85}", "\u{2028}", "\u{2029}"] {
        let wrapped = vec!["1".repeat(64); 8192].join(&format!("\\{line_break}    "));
        let yaml = aliased_node(&format!("!!float \"0.{wrapped}\""), 32 * 1024);
        let started = Instant::now();
        let reason = yaml_reason(Document::parse(yaml.as_bytes()));
        let elapsed = started.elapsed();
        assert_eq!(
            reason,
            "a number written with escapes is 524290 bytes long once decoded; the limit is 4096",
            "{line_break:?}"
        );
        assert!(elapsed < bound(Duration::from_secs(1)), "took {elapsed:?}");
    }
}

#[test]
fn yaml_long_number_anchors_libyaml_reads_anywhere_still_count() {
    // libyaml takes an anchor straight after a flow `?` and after a Unicode
    // line break (U+2028), where a scan for `&name` tokens found none and so
    // charged each copy of the number as one value.
    let digits = "1".repeat(512 * 1024);
    let shapes = |copies: usize| {
        let refs = vec!["*v"; copies].join(", ");
        let head = "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n";
        [
            format!("{head}x-value: {{? &v 0.{digits}: k}}\nx-refs: [{refs}]\n"),
            format!("{head}x-value: [\u{2028}&v 0.{digits}]\nx-refs: [{refs}]\n"),
        ]
    };
    // Valid YAML whose aliases do reach the number.
    for yaml in shapes(3) {
        let doc = Document::parse(yaml.as_bytes()).unwrap();
        let refs = doc.root()["x-refs"].as_array().unwrap();
        assert_eq!(refs.len(), 3);
        assert!(refs.iter().all(Value::is_f64), "{refs:?}");
    }
    for yaml in shapes(32 * 1024) {
        let started = Instant::now();
        let reason = yaml_reason(Document::parse(yaml.as_bytes()));
        let elapsed = started.elapsed();
        assert!(reason.starts_with(&expansion_error(yaml.len())), "{reason}");
        assert!(elapsed < bound(Duration::from_secs(1)), "took {elapsed:?}");
    }
}

#[test]
fn yaml_number_anchors_within_the_budget_are_expanded() {
    // Short numbers behind anchors and merge keys count once per copy, and a
    // long literal copied a few times stays well inside the budget.
    let long = format!("3.{}", "1".repeat(1000));
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    yaml.push_str("x-limits: &limits {min: &zero 0, max: 100, ratio: 0.5, mask: 0x00ff}\n");
    writeln!(yaml, "x-long: &long {long}").unwrap();
    yaml.push_str("x-longs: [*long, *long, *long]\n");
    for i in 0..20_000 {
        writeln!(yaml, "x-use{i}: {{<<: *limits, max: *zero}}").unwrap();
    }
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let root = doc.root();
    assert_eq!(
        root["x-use19999"],
        json!({"min": 0, "max": 0, "ratio": 0.5, "mask": 255})
    );
    let value: f64 = long.parse().unwrap();
    assert_eq!(root["x-longs"], json!([value, value, value]));
}

#[test]
fn yaml_string_aliases_within_the_byte_budget_are_expanded() {
    // Many aliases of a short string: 100,000 copies from about 400 KB.
    let doc = Document::parse(aliased_string("pending", 100_000).as_bytes()).unwrap();
    let refs = doc.root()["x-refs"].as_array().unwrap();
    assert_eq!(refs.len(), 100_000);
    assert!(refs.iter().all(|v| v == "pending"));

    // A few aliases of a long string: the 200 KB anchor and its 5 copies
    // count about 154,000 against a 200 KB document.
    let long = "l".repeat(200 * 1024);
    let doc = Document::parse(aliased_string(&long, 5).as_bytes()).unwrap();
    let refs = doc.root()["x-refs"].as_array().unwrap();
    assert_eq!(refs.len(), 5);
    assert!(refs.iter().all(|v| v.as_str() == Some(long.as_str())));
}

#[test]
fn yaml_long_explicit_keys_convert_in_linear_time() {
    // An explicit key (`? key`) has no length cap. 100,000 values under a
    // 512 KB key would cost 50 GB of copying if each value's JSON pointer were
    // written out; pointers are only built for errors.
    let key = format!("x-{}", "k".repeat(512 * 1024));
    let mut yaml = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    writeln!(yaml, "? {key}\n: [{}]", vec!["0"; 100_000].join(", ")).unwrap();
    let started = Instant::now();
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(doc.root()[&key].as_array().unwrap().len(), 100_000);
    assert!(elapsed < bound(Duration::from_secs(1)), "took {elapsed:?}");
}

#[test]
fn yaml_anchors_aliases_and_merge_keys_work() {
    let yaml = "\
openapi: 3.0.0
info: {title: t, version: '1'}
paths:
  /a:
    get:
      responses: &ok
        '200': {description: fine}
  /b:
    get:
      responses: *ok
components:
  schemas:
    base: &base {type: object, properties: {id: {type: string}}}
    child:
      <<: *base
      description: child
    tags: [&first one, *first]
";
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let root = doc.root();
    assert_eq!(
        root.pointer("/paths/~1b/get/responses"),
        root.pointer("/paths/~1a/get/responses")
    );
    assert_eq!(
        root["paths"]["/b"]["get"]["responses"]["200"]["description"],
        "fine"
    );
    let child = &root["components"]["schemas"]["child"];
    assert_eq!(child["type"], "object");
    assert_eq!(child["properties"]["id"]["type"], "string");
    assert_eq!(child["description"], "child");
    assert_eq!(root["components"]["schemas"]["tags"], json!(["one", "one"]));
}

#[test]
fn yaml_alias_without_anchor_is_rejected() {
    let yaml = b"openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: *missing\n";
    let reason = yaml_reason(Document::parse(yaml));
    assert!(reason.contains("unknown anchor"), "{reason}");
}

#[test]
fn yaml_ampersands_and_asterisks_in_text_still_parse() {
    let yaml = "\
openapi: 3.0.0
info:
  title: Q&A API
  version: '1'
  description: |
    &amp; is an entity
    * bullet & more
  summary: >-
    folded & text
  termsOfService: 'https://example.test/?a=1&b=2'
  x-plain: rock & roll
  x-multi: first line
    &second line *star
  x-flow: [a&b, \"c & d\", {k: v&w}]
  x-quoted: \"&lead\"
paths: {} # comments & such
";
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let info = &doc.root()["info"];
    assert_eq!(info["title"], "Q&A API");
    assert_eq!(info["description"], "&amp; is an entity\n* bullet & more\n");
    assert_eq!(info["summary"], "folded & text");
    assert_eq!(info["termsOfService"], "https://example.test/?a=1&b=2");
    assert_eq!(info["x-plain"], "rock & roll");
    assert_eq!(info["x-multi"], "first line &second line *star");
    assert_eq!(info["x-flow"], json!(["a&b", "c & d", {"k": "v&w"}]));
    assert_eq!(info["x-quoted"], "&lead");
}

#[test]
fn yaml_syntax_errors_keep_their_message() {
    let yaml = b"openapi: 3.0.0\ninfo: {title: a&b, version: '1'\npaths: {}\n";
    let reason = yaml_reason(Document::parse(yaml));
    assert!(!reason.contains("anchors"), "{reason}");
    assert!(!reason.contains('`'), "{reason}");
}

/// What `serde_yaml_ng` refuses too, but only after reading the whole text.
const NESTING_LIMIT: &str = "nesting deeper than 128 levels";

fn yaml_spec(rest: &str) -> String {
    format!("openapi: 3.0.0\ninfo: {{title: t, version: '1'}}\npaths: {{}}\n{rest}")
}

#[test]
fn deep_yaml_nesting_is_refused_before_parsing() {
    // The parser's work per token grows with the number of open `[` and `{`,
    // and its depth limit applies only once the whole text is read: 20,000
    // `[` took about 1 s in an optimised build and 80,000 took 26 s.
    let mut indented = String::from("x-deep:\n");
    for depth in 1..=200 {
        writeln!(indented, "{}k:", " ".repeat(depth)).unwrap();
    }
    let cases = [
        (
            "flow sequences",
            format!("x-deep: {}\n", "[".repeat(20_000)),
        ),
        (
            "flow mappings",
            format!("x-deep: {}\n", "{a: ".repeat(5_000)),
        ),
        (
            "flow over lines",
            format!("x-deep:\n{}", "  [ # c\n".repeat(5_000)),
        ),
        ("block mappings", indented),
        (
            "block sequences",
            format!("x-deep:\n{}x\n", "- ".repeat(200)),
        ),
        (
            "block then flow",
            format!("x-deep:\n{}[[[[\n", "- ".repeat(126)),
        ),
    ];
    for (name, rest) in cases {
        let yaml = yaml_spec(&rest);
        let started = Instant::now();
        let reason = yaml_reason(Document::parse(yaml.as_bytes()));
        let elapsed = started.elapsed();
        assert!(reason.starts_with(NESTING_LIMIT), "{name}: {reason}");
        assert!(
            elapsed < bound(Duration::from_millis(200)),
            "{name} took {elapsed:?}"
        );
    }
    // Lockfile readers call `parse_yaml` directly.
    let error = gitgo_spec::parse_yaml(&"[".repeat(20_000)).unwrap_err();
    assert!(error.to_string().contains(NESTING_LIMIT), "{error}");
}

#[test]
fn brackets_and_indentation_inside_yaml_scalars_are_not_nesting() {
    let open = "[".repeat(300);
    let braces = "{".repeat(300);
    // 200 lines that would each open one more level if they were structure.
    let mut stairs = String::new();
    for i in 1..=200 {
        writeln!(stairs, "{}- s{i}", " ".repeat(i + 1)).unwrap();
    }
    // 120 levels inside the root mapping: within the limit.
    let nested = format!("{}1{}", "[".repeat(120), "]".repeat(120));
    let yaml = yaml_spec(&format!(
        "x-single: '{open}''{braces}'\n\
         x-double: \"{braces}\\\"{open}\"\n\
         x-plain: a{open} b{braces} # {open}\n\
         # {open}\n\
         x-wrapped: first\n{stairs}\
         x-literal: |\n{stairs}\
         x-folded: >-\n  {braces}\n  {open}\n\
         x-quoted-lines: \"first\n{stairs}  last\"\n\
         x-flow: ['{open}', \"{braces}\", \"]]]\", {{k: '}}}}}}'}}, a b # {open}\n  ]\n\
         x-tagged: !!str '{open}'\n\
         x-anchored: &a '{open}'\n\
         x-alias: *a\n\
         x-nested: {nested}\n"
    ));
    let doc = Document::parse(yaml.as_bytes()).unwrap();
    let root = doc.root();
    assert_eq!(root["x-single"], format!("{open}'{braces}"));
    assert_eq!(root["x-double"], format!("{braces}\"{open}"));
    assert_eq!(root["x-plain"], format!("a{open} b{braces}"));
    let wrapped = root["x-wrapped"].as_str().unwrap();
    assert!(wrapped.starts_with("first - s1 - s2 "), "{wrapped}");
    let literal = root["x-literal"].as_str().unwrap();
    assert!(literal.starts_with("- s1\n - s2\n  - s3\n"), "{literal}");
    assert_eq!(root["x-folded"], format!("{braces} {open}"));
    let quoted = root["x-quoted-lines"].as_str().unwrap();
    assert!(quoted.starts_with("first - s1 - s2 "), "{quoted}");
    assert_eq!(
        root["x-flow"],
        json!([open, braces, "]]]", {"k": "}}}"}, "a b"])
    );
    assert_eq!(root["x-tagged"], open.as_str());
    assert_eq!(root["x-alias"], open.as_str());
    let mut depth = 0;
    let mut node = &root["x-nested"];
    while let Some(inner) = node.get(0) {
        depth += 1;
        node = inner;
    }
    assert_eq!(depth, 120);
}

#[test]
fn flow_question_mark_nesting_is_refused_before_parsing() {
    // In YAML flow context, `?` starts an explicit key even without trailing
    // whitespace (e.g. `[?" #":[[[...`). The pre-parser depth check must not
    // enter plain-scalar scanning and miss the nested brackets.
    let rest = format!("x-deep: [?\" #\":{}\n", "[".repeat(5_000));
    let yaml = yaml_spec(&rest);
    let started = Instant::now();
    let reason = yaml_reason(Document::parse(yaml.as_bytes()));
    assert!(reason.starts_with(NESTING_LIMIT), "{reason}");
    assert!(
        started.elapsed() < bound(Duration::from_millis(200)),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn many_template_parameters_stay_fast() {
    // Hundreds of `{pN}` segments on a path should resolve in O(N) via indexed
    // lookup rather than O(N^2) linear scans.
    let mut tmpl = String::new();
    let mut params = Vec::new();
    for i in 0..400 {
        let _ = write!(tmpl, "/{{p{i}}}");
        params.push(json!({"name": format!("p{i}"), "in": "path", "required": true, "schema": {"type": "string"}}));
    }
    let build = |extra_type: &str| {
        let mut p = params.clone();
        p[399]["schema"]["type"] = json!(extra_type);
        spec(
            json!({
                tmpl.clone(): {
                    "get": {
                        "parameters": p,
                        "responses": json_response(&json!({"type": "string"}))
                    }
                }
            }),
            Map::new(),
        )
    };
    let started = Instant::now();
    let diff = diff_values(build("string"), build("integer")).unwrap();
    assert_ne!(diff.changes.first(), None);
    assert!(
        started.elapsed() < bound(Duration::from_millis(500)),
        "took {:?}",
        started.elapsed()
    );
}
