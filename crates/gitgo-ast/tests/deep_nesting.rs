//! Recursion in the detectors follows the syntax tree, which the scan
//! refuses past 1,000 levels. Each construct here is analysed at 100,000
//! levels (refused, so it must return) and at the deepest nesting still
//! analysed, on a thread with the 2 MiB stack Rust gives a spawned thread
//! (and rayon its workers): a stack overflow aborts the whole process, so
//! returning at all is the check.

use std::fmt::Write as _;

use gitgo_ast::{Detection, OperationIndex, detect_file, parse};
use gitgo_core::Language;

/// The scanner's depth limit (`MAX_TREE_DEPTH`).
const LIMIT: usize = 1000;

/// Depth of the syntax tree, counted as the scanner counts it.
fn depth(language: Language, source: &str) -> usize {
    let tree = parse(language, source).expect("parses");
    let mut cursor = tree.walk();
    let (mut depth, mut most) = (0, 0);
    loop {
        if cursor.goto_first_child() {
            depth += 1;
            most = most.max(depth);
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return most;
            }
            depth -= 1;
        }
    }
}

/// The largest `n` whose source the scanner still analyses.
fn deepest(language: Language, build: &dyn Fn(usize) -> String) -> usize {
    let (mut low, mut high) = (1, LIMIT + 1);
    assert!(depth(language, &build(low)) <= LIMIT);
    assert!(depth(language, &build(high)) > LIMIT);
    while high - low > 1 {
        let mid = usize::midpoint(low, high);
        if depth(language, &build(mid)) <= LIMIT {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

/// Detect `source` on a thread with a 2 MiB stack.
fn detect_on_small_stack(language: Language, file: &'static str, source: String) -> Detection {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || detect_file(language, file, &source, &OperationIndex::default()))
        .expect("spawn")
        .join()
        .expect("detection returns")
}

/// Analysed at 100,000 levels (refused) and at the deepest accepted, where
/// `found` must hold: the deep code was really analysed.
fn check(
    name: &str,
    language: Language,
    file: &'static str,
    build: &dyn Fn(usize) -> String,
    found: &dyn Fn(&Detection) -> bool,
) {
    let huge = build(100_000);
    let refused = detect_on_small_stack(language, file, huge);
    assert!(
        refused.usages.is_empty(),
        "{name}: 100,000 levels were analysed"
    );
    let n = deepest(language, build);
    let source = build(n);
    let tree_depth = depth(language, &source);
    let detection = detect_on_small_stack(language, file, source);
    println!("{name}: {n} levels, tree depth {tree_depth}: returned");
    assert!(
        found(&detection),
        "{name} at {n} levels: {:?}",
        detection.usages
    );
}

fn handlers(detection: &Detection) -> bool {
    detection
        .usages
        .iter()
        .any(|u| u.sdk_path.starts_with("charge."))
}

/// `js::is_type_test`: an `||` chain of event-type tests.
#[test]
fn js_or_chains_return() {
    let build = |terms: usize| {
        let condition = (0..terms)
            .map(|i| format!("event.type === 'charge.e{i}'"))
            .collect::<Vec<_>>()
            .join(" ||\n");
        format!(
            "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\n\
             export function handle(event: Stripe.Event) {{\n  if ({condition}) {{\n    \
             const o = event.data.object;\n    return o.amount;\n  }}\n}}\n"
        )
    };
    check("js ||", Language::TypeScript, "a.ts", &build, &handlers);
}

/// `js::destructure` and `bind_pattern`: nested destructuring of a result.
#[test]
fn js_nested_destructuring_returns() {
    let build = |levels: usize| {
        format!(
            "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n\n\
             export async function f() {{\n  const {}x{} = await stripe.customers.retrieve('c');\n  \
             return x;\n}}\n",
            "{ a:\n".repeat(levels),
            "\n}".repeat(levels)
        )
    };
    check(
        "js destructuring",
        Language::TypeScript,
        "a.ts",
        &build,
        &|d| {
            d.usages
                .iter()
                .any(|u| u.sdk_path == "customers.retrieve" && !u.response_fields.is_empty())
        },
    );
}

/// `python::is_type_test`: an `or` chain of event-type tests.
#[test]
fn py_or_chains_return() {
    let build = |terms: usize| {
        let condition = (0..terms)
            .map(|i| format!("event.type == 'charge.e{i}'"))
            .collect::<Vec<_>>()
            .join(" or\n");
        format!(
            "import stripe\n\n\ndef handle(payload, sig):\n    \
             event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n    \
             if ({condition}):\n        o = event.data.object\n        return o.amount\n"
        )
    };
    check("py or", Language::Python, "a.py", &build, &handlers);
}

/// `python::read_path`: a long attribute chain assigned before a handled
/// event branch; `python::binds`: a deeply nested `for` target.
#[test]
fn py_long_paths_and_patterns_return() {
    let attributes = |levels: usize| {
        format!(
            "import stripe\n\n\ndef handle(payload, sig):\n    \
             event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n    \
             x = event{}\n    \
             if event.type == 'charge.e0':\n        o = event.data.object\n        return o.amount\n",
            "\\\n.a".repeat(levels)
        )
    };
    check(
        "py attributes",
        Language::Python,
        "a.py",
        &attributes,
        &handlers,
    );
    let patterns = |levels: usize| {
        let mut target = "z".to_owned();
        for _ in 0..levels {
            target = format!("({target},)");
        }
        let mut source = "import stripe\n\n\ndef handle(payload, sig):\n    \
                          event = stripe.Webhook.construct_event(payload, sig, 'whsec')\n    \
                          t = event.type\n"
            .to_owned();
        let _ = write!(
            source,
            "    for {target} in []:\n        pass\n    \
             if t == 'charge.e0':\n        o = event.data.object\n        return o.amount\n"
        );
        source
    };
    check(
        "py patterns",
        Language::Python,
        "a.py",
        &patterns,
        &handlers,
    );
}

/// Analyses `source` and checks it finds `sdk_path`; how long that took.
fn timed(
    language: Language,
    file: &'static str,
    source: String,
    sdk_path: &str,
) -> std::time::Duration {
    let bytes = source.len();
    let started = std::time::Instant::now();
    let detection = detect_on_small_stack(language, file, source);
    let elapsed = started.elapsed();
    println!("{file}: {bytes} bytes, {} ms", elapsed.as_millis());
    assert!(
        detection.usages.iter().any(|u| u.sdk_path == sdk_path),
        "{file}: {:?}",
        detection.usages
    );
    elapsed
}

/// The analysis walks up the tree from each call (is it dead code, which
/// declaration does a name use). `Node::parent` searches down from the root
/// through every level's children on each call, so in 100 nested blocks of
/// 100 calls (61 KB) the walks took about 50 seconds in a debug build, and
/// grew with the square of the file. Parents are now looked up in a map
/// built once, and dead code is worked out once per block.
#[test]
fn js_deep_wide_blocks_take_linear_time() {
    let mut src = "import Stripe from 'stripe';\nconst stripe = new Stripe('k');\n".to_owned();
    for _ in 0..100 {
        src.push_str("if (a) {\n");
        src.push_str(&"f(x);\n".repeat(100));
    }
    src.push_str("stripe.customers.create({ a: 1 });\n");
    src.push_str(&"}\n".repeat(100));
    let elapsed = timed(Language::TypeScript, "blocks.ts", src, "customers.create");
    let limit = if cfg!(debug_assertions) {
        std::time::Duration::from_secs(30)
    } else {
        std::time::Duration::from_secs(5)
    };
    assert!(elapsed < limit, "{elapsed:?}");
}

/// The Python form: 100 nested lists of 100 calls (about 14 seconds before).
#[test]
fn py_deep_wide_lists_take_linear_time() {
    let mut src = "import stripe\n\nv = ".to_owned();
    for _ in 0..100 {
        src.push('[');
        src.push_str(&"f(x),".repeat(100));
    }
    src.push_str("stripe.Customer.create(a=1)");
    src.push_str(&"]".repeat(100));
    src.push('\n');
    let elapsed = timed(Language::Python, "lists.py", src, "Customer.create");
    let limit = if cfg!(debug_assertions) {
        std::time::Duration::from_secs(30)
    } else {
        std::time::Duration::from_secs(5)
    };
    assert!(elapsed < limit, "{elapsed:?}");
}
