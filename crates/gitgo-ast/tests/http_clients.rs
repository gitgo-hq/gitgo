//! Code that calls an API described by the repository's own `OpenAPI`
//! document over plain HTTP: `fetch`, `axios`, and functions wrapping them.
//!
//! * gitgo-scenario-action-openapi PR #1 (an internal test repository):
//!   `openapi.yaml` drops `Order.customer_email`; `client/orders.ts` builds
//!   its URLs from `BASE = process.env.ORDERS_API_URL ?? 'https://…/v2'`
//!   (the spec's server, with its `/v2` base path), calls a wrapper
//!   `call<T>(method, path)` that does ``fetch(`${BASE}${path}`)``, and
//!   reads `order.customer_email` from `getOrder()` at line 35. The scan
//!   reported no calls to the API.

mod common;

use common::TempDir;
use gitgo_ast::{OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_core::{Impact, SpecDiff, VecSink};
use gitgo_spec::Document;

const OLD: &str = include_str!("fixtures/openapi/orders/openapi.old.yaml");
const NEW: &str = include_str!("fixtures/openapi/orders/openapi.yaml");
const CLIENT: &str = include_str!("fixtures/openapi/orders/client/orders.ts");

fn scan(dir: &TempDir) -> ScanReport {
    let diff: SpecDiff = gitgo_spec::diff(OLD.as_bytes(), NEW.as_bytes()).expect("specs diff");
    let mut index = OperationIndex::from_document(&Document::parse(OLD.as_bytes()).expect("old"));
    index.merge(OperationIndex::from_document(
        &Document::parse(NEW.as_bytes()).expect("new"),
    ));
    let options = ScanOptions {
        scan_id: "http-clients".into(),
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    scan_repo(dir.path(), &options, &VecSink::new())
}

/// `file:line severity operation` for each impact on `field`.
fn on_field(impacts: &[Impact], field: &str) -> Vec<String> {
    let mut out: Vec<String> = impacts
        .iter()
        .filter(|i| i.change.message.contains(field))
        .map(|i| {
            let span = i.focus();
            format!(
                "{}:{} {} {}",
                span.file,
                span.start.line + 1,
                i.change.severity,
                i.change.location.surface
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn the_orders_client_read_of_a_removed_field_is_found() {
    let dir = TempDir::new("orders");
    dir.write("client/orders.ts", CLIENT);
    dir.write("openapi.yaml", NEW);
    let report = scan(&dir);
    let mut calls: Vec<String> = report
        .usages
        .iter()
        .map(|u| {
            let op = u.operation.as_ref().expect("resolved");
            format!("{}:{} {op}", u.span.file, u.span.start.line + 1)
        })
        .collect();
    calls.sort();
    assert_eq!(
        calls,
        [
            // `call<{ data: Order[] }>('GET', '/orders?status=paid&limit=100')`
            "client/orders.ts:24 GET /orders",
            // `call<Order>('GET', `/orders/${orderId}`)`
            "client/orders.ts:29 GET /orders/{orderId}",
            // `fetch(`${BASE}/orders/${orderId}/ship`, { method: 'POST' })`
            "client/orders.ts:39 POST /orders/{orderId}/ship",
        ]
    );
    assert_eq!(
        on_field(&report.impacts, "customer_email"),
        ["client/orders.ts:35 breaking GET /orders/{orderId}"],
        "{:#?}",
        report.impacts
    );
}

#[test]
fn axios_instances_methods_and_then_json_are_followed() {
    let dir = TempDir::new("http-shapes");
    dir.write(
        "src/orders.ts",
        "import axios from 'axios';
const api = axios.create({ baseURL: 'https://orders.internal.example.com/v2/' });

export async function listPaid() {
  const { data } = await api.get('/orders', { params: { status: 'paid' } });
  return data.data.map((o) => o.customer_email);
}

export const one = (id: string) =>
  fetch(`${process.env.ORDERS_URL}/orders/${encodeURIComponent(id)}`).then((r) => r.json());

export async function label(id: string) {
  const order = await one(id);
  return order.customer_email;
}

export class Orders {
  async request<T>(method: string, path: string): Promise<T> {
    const res = await axios.request({ method, url: path, baseURL: 'https://orders.internal.example.com/v2' });
    return res.data as T;
  }

  async email(id: string) {
    const o = await this.request<{ customer_email?: string }>('get', `/orders/${id}`);
    return o.customer_email;
  }
}

// Another API on another host.
export const other = async () =>
  (await fetch('https://api.example.org/orders/1').then((r) => r.json())).customer_email;
",
    );
    let report = scan(&dir);
    assert_eq!(
        on_field(&report.impacts, "customer_email"),
        [
            "src/orders.ts:14 breaking GET /orders/{orderId}",
            "src/orders.ts:25 breaking GET /orders/{orderId}",
            "src/orders.ts:6 breaking GET /orders",
        ],
        "{:#?}",
        report.usages
    );
}

#[test]
fn files_without_a_described_api_are_not_matched_as_http() {
    let dir = TempDir::new("http-none");
    dir.write("client/orders.ts", CLIENT);
    // A Stripe-only scan: plain fetch calls are not requests to it.
    let stripe =
        br#"{"openapi": "3.0.0", "info": {"title": "Stripe API", "version": "2025-03-31.basil"},
        "servers": [{"url": "https://api.stripe.com/"}],
        "paths": {"/orders/{orderId}": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#;
    let options = ScanOptions {
        scan_id: "http-none".into(),
        diff: Some(gitgo_spec::diff(stripe, stripe).expect("diff")),
        index: OperationIndex::from_document(&Document::parse(stripe).expect("parses")),
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    assert!(report.usages.is_empty(), "{:#?}", report.usages);
}

/// `note` becomes required: only the call that does not send it is
/// affected. A call that already sends it got an exact impact on `note`.
#[test]
fn a_field_that_becomes_required_spares_calls_that_send_it() {
    let spec = |required: bool| {
        let mut body = serde_json::json!({
            "type": "object",
            "properties": {"item": {"type": "string"}, "note": {"type": "string"}}
        });
        if required {
            body["required"] = serde_json::json!(["note"]);
        }
        serde_json::json!({
            "openapi": "3.0.3",
            "info": {"title": "Shop API", "version": "1"},
            "servers": [{"url": "https://shop.example.com"}],
            "paths": {"/orders": {"post": {
                "requestBody": {"content": {"application/json": {"schema": body}}},
                "responses": {"200": {"description": "ok"}}
            }}}
        })
        .to_string()
    };
    let (old, new) = (spec(false), spec(true));
    let diff = gitgo_spec::diff(old.as_bytes(), new.as_bytes()).expect("specs diff");
    let index = OperationIndex::from_document(&Document::parse(new.as_bytes()).expect("spec"));
    let dir = TempDir::new("required");
    dir.write(
        "src/orders.ts",
        "export async function withNote() {\n  \
         return fetch('https://shop.example.com/orders', { method: 'POST', body: JSON.stringify({ item: 'a', note: 'n' }) });\n}\n\
         export async function withoutNote() {\n  \
         return fetch('https://shop.example.com/orders', { method: 'POST', body: JSON.stringify({ item: 'a' }) });\n}\n",
    );
    let options = ScanOptions {
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    let lines: Vec<String> = report
        .impacts
        .iter()
        .map(|i| {
            format!(
                "{}:{} {:?}",
                i.focus().file,
                i.focus().start.line + 1,
                i.confidence
            )
        })
        .collect();
    assert_eq!(
        lines,
        ["src/orders.ts:5 Operation"],
        "{:#?}",
        report.impacts
    );
}

/// Django REST Framework style paths end in `/`; the code may or may not.
#[test]
fn trailing_slash_paths_resolve() {
    let spec = serde_json::json!({
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1"},
        "servers": [{"url": "https://items.example.com"}],
        "paths": {
            "/api/items/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/items/{id}/": {"get": {"responses": {"200": {"description": "ok"}}}}
        }
    })
    .to_string();
    let index = OperationIndex::from_document(&Document::parse(spec.as_bytes()).expect("spec"));
    let dir = TempDir::new("trailing");
    dir.write(
        "src/items.ts",
        "export const all = () => fetch('https://items.example.com/api/items/');\n\
         export const one = (id: string) => fetch(`https://items.example.com/api/items/${id}/`);\n\
         export const bare = () => fetch('https://items.example.com/api/items');\n",
    );
    let options = ScanOptions {
        index,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    let ops: Vec<String> = report
        .usages
        .iter()
        .filter_map(|u| u.operation.as_ref().map(ToString::to_string))
        .collect();
    assert_eq!(
        ops,
        ["GET /api/items/", "GET /api/items/{id}/", "GET /api/items/"],
        "{:#?}",
        report.usages
    );
}

#[test]
fn fetch_with_whitespace_or_newline_before_paren_is_scanned() {
    let spec = serde_json::json!({
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1"},
        "servers": [{"url": "https://items.example.com"}],
        "paths": {
            "/api/items/{id}": {
                "delete": {"responses": {"204": {"description": "deleted"}}}
            }
        }
    })
    .to_string();
    let index = OperationIndex::from_document(&Document::parse(spec.as_bytes()).expect("spec"));
    let dir = TempDir::new("fetch-ws");
    dir.write(
        "src/space.ts",
        "export const del = (id: string) => fetch (`https://items.example.com/api/items/${id}`, { method: 'DELETE' });\n",
    );
    dir.write(
        "src/newline.ts",
        "export const del = (id: string) => fetch\n(`https://items.example.com/api/items/${id}`, { method: 'DELETE' });\n",
    );
    let options = ScanOptions {
        index,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    let files: Vec<&str> = report
        .usages
        .iter()
        .filter(|u| {
            u.operation.as_ref().map(ToString::to_string).as_deref()
                == Some("DELETE /api/items/{id}")
        })
        .map(|u| u.span.file.as_str())
        .collect();
    assert_eq!(
        files,
        ["src/newline.ts", "src/space.ts"],
        "{:#?}",
        report.usages
    );
}

#[test]
fn python_requests_direct_fstring_format_concat_session_and_wrappers() {
    let dir = TempDir::new("py-requests");
    dir.write(
        "client/orders.py",
        r#"import os
import requests

BASE = os.environ.get("ORDERS_API_URL") or "https://orders.internal.example.com/v2"

def _call(method: str, path: str):
    resp = requests.request(method, f"{BASE}{path}")
    resp.raise_for_status()
    return resp.json()

def get_order_wrapped(order_id: str):
    return _call("GET", f"/orders/{order_id}")

def notify_wrapped(order_id: str):
    order = get_order_wrapped(order_id)
    return order["customer_email"]

def get_order_direct(order_id: str):
    resp = requests.get(f"{BASE}/orders/{order_id}")
    resp.raise_for_status()
    order = resp.json()
    return order.get("customer_email")

def list_orders_format():
    data = requests.get("{}/orders".format(BASE), params={"status": "paid"}).json()
    return [o["customer_email"] for o in data["data"]]

def ship_order_concat(order_id: str):
    return requests.post(BASE + "/orders/" + str(order_id) + "/ship")

def get_with_session(order_id: str):
    with requests.Session() as session:
        resp = session.get(url=f"{BASE}/orders/{order_id}")
        return resp.json()["customer_email"]

def other_host():
    return requests.get("https://api.example.org/orders/1").json()["customer_email"]
"#,
    );
    dir.write("openapi.yaml", NEW);
    let report = scan(&dir);
    let mut ops: Vec<String> = report
        .usages
        .iter()
        .map(|u| {
            let op = u.operation.as_ref().expect("resolved");
            format!("{}:{} {op}", u.span.file, u.span.start.line + 1)
        })
        .collect();
    ops.sort();
    assert_eq!(
        ops,
        [
            "client/orders.py:12 GET /orders/{orderId}",
            "client/orders.py:19 GET /orders/{orderId}",
            "client/orders.py:25 GET /orders",
            "client/orders.py:29 POST /orders/{orderId}/ship",
            "client/orders.py:33 GET /orders/{orderId}",
        ],
        "{:#?}",
        report.usages
    );
    assert_eq!(
        on_field(&report.impacts, "customer_email"),
        [
            "client/orders.py:16 breaking GET /orders/{orderId}",
            "client/orders.py:22 breaking GET /orders/{orderId}",
            "client/orders.py:26 breaking GET /orders",
            "client/orders.py:34 breaking GET /orders/{orderId}",
        ],
        "{:#?}",
        report.impacts
    );
}

#[test]
fn python_httpx_clients_async_class_urljoin_and_percent_format() {
    let dir = TempDir::new("py-httpx");
    dir.write(
        "client/httpx_orders.py",
        r#"import os
from urllib.parse import urljoin
import httpx
from httpx import get as http_get

BASE = os.getenv("ORDERS_API_URL", "https://orders.internal.example.com/v2")

def sync_client_order(order_id: str):
    with httpx.Client(base_url=BASE) as client:
        resp = client.get(url=f"/orders/{order_id}")
        resp.raise_for_status()
        return resp.json()["customer_email"]

async def async_client_list():
    async with httpx.AsyncClient(base_url="https://orders.internal.example.com/v2/") as client:
        resp = await client.get("/orders", params={"status": "paid"})
        payload = resp.json()
        emails = []
        for item in payload["data"]:
            emails.append(item["customer_email"])
        return emails

class OrdersClient:
    def __init__(self, base_url: str = BASE):
        self.base_url = base_url
        self.client = httpx.AsyncClient(base_url=self.base_url)

    async def get_email(self, order_id: str):
        resp = await self.client.get(f"/orders/{order_id}")
        return resp.json()["customer_email"]

def direct_import_and_percent(order_id: str):
    order = http_get("%s/orders/%s" % (BASE, order_id)).json()
    return order["customer_email"]

def typed_client_and_urljoin(client: httpx.Client, order_id: str):
    url = urljoin(BASE.rstrip("/") + "/", f"orders/{order_id}")
    return client.get(url).json()["customer_email"]
"#,
    );
    dir.write("openapi.yaml", NEW);
    let report = scan(&dir);
    assert_eq!(
        on_field(&report.impacts, "customer_email"),
        [
            "client/httpx_orders.py:12 breaking GET /orders/{orderId}",
            "client/httpx_orders.py:20 breaking GET /orders",
            "client/httpx_orders.py:30 breaking GET /orders/{orderId}",
            "client/httpx_orders.py:34 breaking GET /orders/{orderId}",
            "client/httpx_orders.py:38 breaking GET /orders/{orderId}",
        ],
        "{:#?}",
        report.usages
    );
}

#[test]
fn python_required_body_and_query_params_spare_calls_that_send_them() {
    let spec = |required: bool| {
        let mut body = serde_json::json!({
            "type": "object",
            "properties": {"item": {"type": "string"}, "note": {"type": "string"}}
        });
        if required {
            body["required"] = serde_json::json!(["note"]);
        }
        serde_json::json!({
            "openapi": "3.0.3",
            "info": {"title": "Shop API", "version": "1"},
            "servers": [{"url": "https://shop.example.com"}],
            "paths": {
                "/orders": {
                    "get": {
                        "parameters": [{
                            "name": "region",
                            "in": "query",
                            "required": required,
                            "schema": {"type": "string"}
                        }],
                        "responses": {"200": {"description": "ok"}}
                    },
                    "post": {
                        "requestBody": {"content": {"application/json": {"schema": body}}},
                        "responses": {"200": {"description": "ok"}}
                    }
                }
            }
        })
        .to_string()
    };
    let (old, new) = (spec(false), spec(true));
    let diff = gitgo_spec::diff(old.as_bytes(), new.as_bytes()).expect("specs diff");
    let index = OperationIndex::from_document(&Document::parse(new.as_bytes()).expect("spec"));
    let dir = TempDir::new("py-required");
    dir.write(
        "src/orders.py",
        r#"import json
import requests
import httpx

def post_with_json():
    return requests.post("https://shop.example.com/orders", json={"item": "a", "note": "n"})

def post_with_dumps():
    payload = {"item": "a", "note": "n"}
    return requests.post("https://shop.example.com/orders", data=json.dumps(payload))

def post_missing_note():
    return httpx.post("https://shop.example.com/orders", json={"item": "a"})

def get_with_region():
    return requests.get("https://shop.example.com/orders", params={"region": "eu"})

def get_missing_region():
    return httpx.get("https://shop.example.com/orders")
"#,
    );
    let options = ScanOptions {
        diff: Some(diff),
        index,
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    let mut lines: Vec<String> = report
        .impacts
        .iter()
        .map(|i| {
            format!(
                "{}:{} {:?} {}",
                i.focus().file,
                i.focus().start.line + 1,
                i.confidence,
                i.change.location.surface
            )
        })
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        [
            "src/orders.py:13 Operation POST /orders",
            "src/orders.py:19 Operation GET /orders",
        ],
        "{:#?}",
        report.impacts
    );
}

#[test]
fn python_http_files_without_described_api_are_not_matched() {
    let dir = TempDir::new("py-http-none");
    dir.write(
        "client/orders.py",
        "import requests\nresp = requests.get('https://orders.internal.example.com/v2/orders/1')\n",
    );
    let stripe =
        br#"{"openapi": "3.0.0", "info": {"title": "Stripe API", "version": "2025-03-31.basil"},
        "servers": [{"url": "https://api.stripe.com/"}],
        "paths": {"/orders/{orderId}": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#;
    let options = ScanOptions {
        scan_id: "py-http-none".into(),
        diff: Some(gitgo_spec::diff(stripe, stripe).expect("diff")),
        index: OperationIndex::from_document(&Document::parse(stripe).expect("parses")),
        ..ScanOptions::default()
    };
    let report = scan_repo(dir.path(), &options, &VecSink::new());
    assert!(report.usages.is_empty(), "{:#?}", report.usages);
}
